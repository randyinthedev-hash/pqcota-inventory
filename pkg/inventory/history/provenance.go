// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"time"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"google.golang.org/protobuf/proto"
)

// 관측의 출처(v0.21.0, pqcota#9, 계획 2026-12-04-observation-provenance).
//
//   - 관측 하나 = 한 적재에서 한 노드가 받은 결과 묶음. 그 묶음은 (hash_rule, result_hash)로 중복을 뺀 집합이다.
//   - 관측 키 = 원천 결과 묶음 요약(sources key) + 처리 조건(processing key). 같은 키의 관측이 이미 있으면 새
//     관측을 만들지 않고 그것을 돌려준다(재적재의 멱등성). 그래서 옛 결과를 다시 적재해도 현재 스냅샷이 움직이지 않는다.
//   - 처리 조건이 다르면(규칙 판·자산 스코프 정책) 새 관측이고, 같은 묶음의 가장 이른 관측을 reprocess_of로 가리킨다.
//   - 서명 검증 사실은 원천 결과가 아니라 **적재 시도마다** 남긴다. 같은 내용은 서명이 달라도 같은 원천 결과다.
//   - 멱등성은 보존 중인 관측에만 적용된다. 보존 정리로 지운 관측의 결과를 다시 적재하면 새 관측이 생긴다.

// ResultHashRule — 원천 결과 해시의 정준화 규칙. result_hash = sha256(sign.Canonical(result)). sign.Canonical이
// 덮는 범위가 바뀌면(계약에 필드가 더해지면) 같은 결과의 정준 바이트가 달라질 수 있으므로 판을 올린다.
const ResultHashRule = "pqcota-result-canonical/v1"

// 검증 사실의 값.
const (
	VerificationVerified  = "verified"
	VerificationUnchecked = "unchecked" // 검증 키 없이 받았다

	VerifyModeKeyList        = "key-list"        // PQCOTA_VERIFY_KEY 옛 꼴(어느 키든)
	VerifyModeCollectorBound = "collector-bound" // 수집기 ID에 묶은 키
	VerifyModeNodeBound      = "node-bound"      // 키 파일(노드에 묶은 키)
	VerifyModeNone           = "none"

	OutcomeCreated = "created"
	OutcomeReused  = "reused"
)

// SourceResult — 원천 결과 하나(최초 수신본).
type SourceResult struct {
	HashRule    string
	Hash        string
	NodeID      string
	CollectorID string    // 적히지 않았으면 ""
	CollectedAt time.Time // 원래 관측 시각. 적히지 않았으면 zero
	Result      *discoveryv1.CollectionResult
	StoredAt    time.Time // 처음 저장한 시각(조회 때 채워진다)
}

// Receipt — 한 적재 시도에서 원천 결과 하나를 받은 한 가지 꼴: 받은 서명과 그 검증 사실. 같은 내용이라도 서명이
// 다르면(키 교체 중 옛 키와 새 키로 서명한 두 사본 등) 다른 Receipt다. 관측·정규화는 원천 결과 하나로 보지만, 시도
// 기록은 서로 다른 서명과 검증 사실을 모두 남긴다.
type Receipt struct {
	Signature      string // 받은 서명 값(원천 결과의 최초 수신본과 다를 수 있다)
	Verification   string // VerificationVerified | VerificationUnchecked
	VerifyMode     string // VerifyMode*
	KeyFingerprint string // 서명이 맞은 공개 키의 지문("sha256:" + 16진). 키 값은 저장하지 않는다
	Copies         int    // 그 시도의 묶음에 이 꼴로 몇 번 있었나
}

func (r Receipt) key() string {
	return r.Signature + "\x00" + r.Verification + "\x00" + r.VerifyMode + "\x00" + r.KeyFingerprint
}

// ReceivedSource — 한 적재 시도가 받은 원천 결과 하나와, 그것을 받은 꼴들(서명·검증 사실마다 하나).
type ReceivedSource struct {
	SourceResult
	Receipts []Receipt // 서로 다른 서명·검증 사실. [NormalizeSources]가 정렬한다
}

// Copies — 그 시도의 묶음에 이 결과가 모두 몇 번 있었나.
func (r ReceivedSource) Copies() int {
	n := 0
	for _, rc := range r.Receipts {
		n += rc.Copies
	}
	return n
}

// ObservationInput — 원천 결과 묶음(중복 없이 정렬된 것)과 처리 조건.
type ObservationInput struct {
	Sources       []ReceivedSource
	ProcessingKey string
}

// ObservationRef — 적재가 만든(또는 돌려준) 관측.
type ObservationRef struct {
	Seq            int64
	Reused         bool // 같은 관측 키의 관측이 이미 있어 그것을 돌려줬다
	ObservationKey string
}

// ObservationRecorder — 원천 결과와 함께 관측을 기록한다. **Store와 별개다**(Store를 넓히면 그것을 구현한 외부 코드가
// 깨진다). 원천 결과 저장·스냅샷·관측 기록·연결·적재 시도를 한 트랜잭션에서 쓴다. 같은 관측 키의 관측이 이미
// 있으면 아무것도 새로 만들지 않고(적재 시도 기록만 더하고) 그것을 돌려준다. 그때 s에는 그 관측의 스냅샷이 담긴다.
type ObservationRecorder interface {
	AppendObservation(s *Snapshot, in ObservationInput) (ObservationRef, error)
}

// Observation — 관측 기록 한 행과 그 출처의 요약.
type Observation struct {
	Seq            int64
	NodeID         string
	SnapshotID     string
	RulesetVersion string
	LoadedAt       time.Time // 적재 시각(observed_at 열). 관측 시각이 아니다
	ObservationKey string    // 출처 없이 쓴 옛 행이면 ""
	ProcessingKey  string
	ReprocessOf    int64     // 0이면 없음
	Sources        int       // 이어진 원천 결과 수
	CollectedMin   time.Time // 이어진 원천 결과들의 원래 관측 시각 범위(적힌 것만)
	CollectedMax   time.Time
	Attempts       int // 적재 시도 수
}

// LoadAttempt — 적재 시도 하나.
type LoadAttempt struct {
	ID             int64
	NodeID         string
	ObservationSeq int64
	At             time.Time
	Outcome        string // OutcomeCreated | OutcomeReused
	Sources        []ReceivedSource
}

// ObservationLedger — 관측과 그 출처의 조회. Store와 별개다.
type ObservationLedger interface {
	Observations(nodeID string) ([]Observation, error)         // seq 오름차순
	Observation(seq int64) (*Observation, error)               // 없으면 (nil, nil)
	ObservationSources(seq int64) ([]SourceResult, error)      // 원천 결과(Result 없이). (hash_rule, hash) 순
	ObservationAttempts(seq int64) ([]LoadAttempt, error)      // id 오름차순
	SourceResult(hashRule, hash string) (*SourceResult, error) // 없으면 (nil, nil)
}

// SourcesKey — 원천 결과 묶음의 요약. 묶음은 중복 없이 (hash_rule, hash) 순으로 정렬돼 있어야 한다
// ([NormalizeSources]가 그렇게 만든다).
func SourcesKey(sources []ReceivedSource) string {
	h := sha256.New()
	h.Write([]byte("pqcota-observation-sources/v1\n"))
	for _, s := range sources {
		fmt.Fprintf(h, "%s\x00%s\n", s.HashRule, s.Hash)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ObservationKey — 관측 키. 같은 원천 결과 묶음이라도 처리 조건이 다르면 다른 키다.
func ObservationKey(sourcesKey, processingKey string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("pqcota-observation/v1\n"+sourcesKey+"\x00"+processingKey)))
}

// NormalizeSources — 받은 결과들을 (hash_rule, hash)로 중복 없이 모으고 정렬한다. 정규화와 관측 키가 이 같은 목록을
// 쓴다. 같은 결과가 여러 번 있으면 원천 결과는 처음 것(최초 수신본)을 남기되, **받은 꼴(Receipt)은 모두 모은다** —
// 같은 서명·검증 사실이면 Copies를 더하고, 다르면 따로 둔다. Receipt는 정렬하므로 입력 순서와 무관하다.
// duplicates = 같은 결과가 처음 것 뒤로 더 나온 수.
func NormalizeSources(in []ReceivedSource) (out []ReceivedSource, duplicates int) {
	at := map[string]int{}
	for _, s := range in {
		k := s.HashRule + "\x00" + s.Hash
		i, ok := at[k]
		if ok {
			duplicates++
		} else {
			at[k] = len(out)
			i = len(out)
			cp := s
			cp.Receipts = nil
			out = append(out, cp)
		}
		for _, rc := range s.Receipts {
			if rc.Copies < 1 {
				rc.Copies = 1
			}
			merged := false
			for j := range out[i].Receipts {
				if out[i].Receipts[j].key() == rc.key() {
					out[i].Receipts[j].Copies += rc.Copies
					merged = true
					break
				}
			}
			if !merged {
				out[i].Receipts = append(out[i].Receipts, rc)
			}
		}
	}
	for i := range out {
		rs := out[i].Receipts
		sort.Slice(rs, func(a, b int) bool { return rs[a].key() < rs[b].key() })
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HashRule != out[j].HashRule {
			return out[i].HashRule < out[j].HashRule
		}
		return out[i].Hash < out[j].Hash
	})
	return out, duplicates
}

// obsProvenance — 관측 행에 함께 쓰는 출처 열.
type obsProvenance struct {
	observationKey, processingKey, sourcesKey string
	reprocessOf                               *int64
}

// errObservationExists — 같은 관측 키의 관측이 이미 있다(유일 인덱스).
var errObservationExists = errors.New("an observation with the same key already exists")

func checkInput(s *Snapshot, in ObservationInput) error {
	if len(in.Sources) == 0 {
		return errors.New("an observation needs at least one source result")
	}
	for i, src := range in.Sources {
		if src.HashRule == "" || src.Hash == "" || src.Result == nil {
			return fmt.Errorf("source %d: hash rule, hash and result are required", i)
		}
		if src.NodeID != s.NodeID {
			return fmt.Errorf("source %d belongs to node %q, not %q", i, src.NodeID, s.NodeID)
		}
		if i > 0 {
			p := in.Sources[i-1]
			if p.HashRule > src.HashRule || (p.HashRule == src.HashRule && p.Hash >= src.Hash) {
				return errors.New("sources must be distinct and sorted (use NormalizeSources)")
			}
		}
	}
	return nil
}

// ── 메모리 저장소 ───────────────────────────────────────────────────────────

type memObservation struct {
	Observation
	sourcesKey string
	links      []string // hash_rule \x00 hash
}

type memLedger struct {
	seq      int64
	rows     []*memObservation
	sources  map[string]*SourceResult // hash_rule \x00 hash
	attempts []*LoadAttempt
	attSeq   int64
}

func (l *memLedger) init() {
	if l.sources == nil {
		l.sources = map[string]*SourceResult{}
	}
}

// AppendObservation — ObservationRecorder.
func (m *MemStore) AppendObservation(s *Snapshot, in ObservationInput) (ObservationRef, error) {
	if err := checkInput(s, in); err != nil {
		return ObservationRef{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ledger.init()
	now := time.Now().UTC()
	skey := SourcesKey(in.Sources)
	okey := ObservationKey(skey, in.ProcessingKey)

	for _, r := range m.ledger.rows {
		if r.NodeID == s.NodeID && r.ObservationKey == okey {
			m.attemptLocked(s.NodeID, r.Seq, now, OutcomeReused, in.Sources)
			if snap := m.snapshotLocked(s.NodeID, r.SnapshotID); snap != nil {
				*s = *snap
			}
			s.Created = false
			return ObservationRef{Seq: r.Seq, Reused: true, ObservationKey: okey}, nil
		}
	}

	for _, src := range in.Sources {
		k := src.HashRule + "\x00" + src.Hash
		if _, ok := m.ledger.sources[k]; !ok {
			cp := src.SourceResult
			cp.Result = proto.Clone(src.Result).(*discoveryv1.CollectionResult)
			cp.StoredAt = now
			m.ledger.sources[k] = &cp
		}
	}
	m.appendLocked(s, now)

	var reprocessOf int64
	for _, r := range m.ledger.rows {
		if r.NodeID == s.NodeID && r.sourcesKey == skey && r.ProcessingKey != in.ProcessingKey {
			reprocessOf = r.Seq
			break // 가장 이른 것(rows는 seq 오름차순)
		}
	}
	m.ledger.seq++
	row := &memObservation{Observation: Observation{
		Seq: m.ledger.seq, NodeID: s.NodeID, SnapshotID: s.ID, RulesetVersion: s.RulesetVersion, LoadedAt: now,
		ObservationKey: okey, ProcessingKey: in.ProcessingKey, ReprocessOf: reprocessOf,
	}, sourcesKey: skey}
	for _, src := range in.Sources {
		row.links = append(row.links, src.HashRule+"\x00"+src.Hash)
	}
	m.ledger.rows = append(m.ledger.rows, row)
	m.attemptLocked(s.NodeID, row.Seq, now, OutcomeCreated, in.Sources)
	return ObservationRef{Seq: row.Seq, ObservationKey: okey}, nil
}

func (m *MemStore) attemptLocked(node string, seq int64, at time.Time, outcome string, sources []ReceivedSource) {
	m.ledger.attSeq++
	a := &LoadAttempt{ID: m.ledger.attSeq, NodeID: node, ObservationSeq: seq, At: at, Outcome: outcome}
	for _, src := range sources {
		cp := src
		cp.Result = nil // 시도 기록에는 결과 본문을 두지 않는다(원천 결과에 있다)
		a.Sources = append(a.Sources, cp)
	}
	m.ledger.attempts = append(m.ledger.attempts, a)
}

func (m *MemStore) snapshotLocked(node, id string) *Snapshot {
	for _, sn := range m.byNode[node] {
		if sn.ID == id {
			return sn
		}
	}
	return nil
}

// Observations — ObservationLedger. 메모리 저장소는 출처를 가진 관측만 행으로 든다(출처 없는 Append는 횟수만 센다).
func (m *MemStore) Observations(nodeID string) ([]Observation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Observation
	for _, r := range m.ledger.rows {
		if r.NodeID != nodeID {
			continue
		}
		o := r.Observation
		o.Sources = len(r.links)
		for _, k := range r.links {
			if src := m.ledger.sources[k]; src != nil && !src.CollectedAt.IsZero() {
				if o.CollectedMin.IsZero() || src.CollectedAt.Before(o.CollectedMin) {
					o.CollectedMin = src.CollectedAt
				}
				if src.CollectedAt.After(o.CollectedMax) {
					o.CollectedMax = src.CollectedAt
				}
			}
		}
		for _, a := range m.ledger.attempts {
			if a.ObservationSeq == r.Seq {
				o.Attempts++
			}
		}
		out = append(out, o)
	}
	return out, nil
}

func (m *MemStore) Observation(seq int64) (*Observation, error) {
	m.mu.RLock()
	node := ""
	for _, r := range m.ledger.rows {
		if r.Seq == seq {
			node = r.NodeID
		}
	}
	m.mu.RUnlock()
	if node == "" {
		return nil, nil
	}
	all, err := m.Observations(node)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Seq == seq {
			return &all[i], nil
		}
	}
	return nil, nil
}

func (m *MemStore) ObservationSources(seq int64) ([]SourceResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.ledger.rows {
		if r.Seq != seq {
			continue
		}
		var out []SourceResult
		for _, k := range r.links {
			if src := m.ledger.sources[k]; src != nil {
				cp := *src
				cp.Result = nil
				out = append(out, cp)
			}
		}
		return out, nil
	}
	return nil, nil
}

func (m *MemStore) ObservationAttempts(seq int64) ([]LoadAttempt, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []LoadAttempt
	for _, a := range m.ledger.attempts {
		if a.ObservationSeq == seq {
			out = append(out, *a)
		}
	}
	return out, nil
}

func (m *MemStore) SourceResult(hashRule, hash string) (*SourceResult, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if src := m.ledger.sources[hashRule+"\x00"+hash]; src != nil {
		cp := *src
		cp.Result = proto.Clone(src.Result).(*discoveryv1.CollectionResult)
		return &cp, nil
	}
	return nil, nil
}

// pruneLedgerLocked — 보존 정리가 지우는 스냅샷(dead)을 가리키는 관측의 출처를 함께 정리한다. 지울 관측의 연결·적재
// 시도를 지우고, 남는 관측의 reprocess_of가 지울 관측이면 0(없음)으로 두고, 어디에서도 참조하지 않는 원천 결과를
// 지운다. apply가 거짓이면 세기만 한다.
func (m *MemStore) pruneLedgerLocked(node string, dead map[string]bool, apply bool) (sources, links, attempts int) {
	gone := map[int64]bool{}
	for _, r := range m.ledger.rows {
		if r.NodeID == node && dead[r.SnapshotID] {
			gone[r.Seq] = true
			links += len(r.links)
		}
	}
	if len(gone) == 0 {
		return 0, 0, 0
	}
	for _, a := range m.ledger.attempts {
		if gone[a.ObservationSeq] {
			attempts++
		}
	}
	// 남는 행과 남는 시도가 참조하는 원천 결과.
	keep := map[string]bool{}
	for _, r := range m.ledger.rows {
		if !gone[r.Seq] {
			for _, k := range r.links {
				keep[k] = true
			}
		}
	}
	for _, a := range m.ledger.attempts {
		if !gone[a.ObservationSeq] {
			for _, src := range a.Sources {
				keep[src.HashRule+"\x00"+src.Hash] = true
			}
		}
	}
	for k := range m.ledger.sources {
		if !keep[k] {
			sources++
		}
	}
	if !apply {
		return sources, links, attempts
	}
	var rows []*memObservation
	for _, r := range m.ledger.rows {
		if gone[r.Seq] {
			continue
		}
		if gone[r.ReprocessOf] {
			r.ReprocessOf = 0
		}
		rows = append(rows, r)
	}
	m.ledger.rows = rows
	var atts []*LoadAttempt
	for _, a := range m.ledger.attempts {
		if !gone[a.ObservationSeq] {
			atts = append(atts, a)
		}
	}
	m.ledger.attempts = atts
	for k := range m.ledger.sources {
		if !keep[k] {
			delete(m.ledger.sources, k)
		}
	}
	return sources, links, attempts
}

// KeyFingerprint — 공개 키 바이트의 지문("sha256:" + SHA-256 16진 전체). 키 값을 저장하지 않고 키를 가리킬 때 쓴다.
func KeyFingerprint(pub []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(pub))
}
