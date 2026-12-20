// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
	"google.golang.org/protobuf/proto"
)

// 보존한 관측으로 이력을 복원한다(v0.28.0, pqcota#11, 계획 2026-12-19-history-restore).
//
//   - 관측 하나를 원래 값 그대로 쓴다. 관측 키는 다시 정하지 않고 받은 키를 쓰되, 계산할 수 있는 것(원천 해시, 묶음 키,
//     관측 키, 스냅샷 내용 지문, 재처리 관계)은 맞는지 본다. 관측 번호(seq)와 시도 id는 새로 매긴다.
//   - 시각 넷(원천 결과의 최초 저장, 스냅샷 생성, 관측 적재, 적재 시도)은 받은 원래 값으로 쓴다. 복원한 시각은
//     pqcota_observation_restores에 따로 남는다. 시각은 마이크로초까지 둔다(PostgreSQL의 정밀도).
//   - 순서는 원래 관측 번호로 본다. 시각은 같을 수 있으므로(clock_timestamp는 엄격하게 늘어나는 순번이 아니다) 시각으로
//     거절하지 않는다.
//   - 같은 관측을 다시 복원하면(같은 관측 키, 같은 내용) 아무것도 쓰지 않고 AlreadyPresent다. 이 확인이 노드 조건·순서보다
//     먼저다. 같은 키에 다른 내용이면 거절한다.
//   - 보존 정리가 복원한 관측을 지워도 복원 기록(pqcota_observation_restores)은 감사 정보로 남는다. 그 관측은 다시
//     복원하지 않는다. 정리가 복원 뒤 보통 적재의 흔적을 지우면 노드를 닫는다(pqcota_restore_closures). 흔적이 지워져도
//     차단이 풀리지 않게 하려는 것이다. 정리 경계와 같거나 앞선 관측은 AllowBeforeRetention일 때만 복원한다.
//   - 새 관측은 관측도 스냅샷도 없는 노드, 또는 복원한 관측만 있고 그 뒤 보통 적재가 없은 노드에만 복원한다. 보통 적재는
//     새 관측을 만들었든(created) 기존 관측을 돌려줬든(reused) 시도를 남기므로, 한 번이라도 있었으면 막힌다.
//
// **신뢰하는 보존본을 받는 경로다.** 해시·키·지문 대조는 보존본 안의 값들이 서로 맞는지 보는 일관성 검사이고, 보존본이
// 진짜인지(원래 이력에서 왔는지, 바뀌지 않았는지)는 보증하지 않는다. 원문과 해시를 함께 바꾸면 통과한다. 적재 시도의 서명
// 검증 사실(검증 여부, 방식, 키 지문)도 다시 검증하지 않고 받은 그대로 쓰며, 복원한 기록으로 표시된다. 쓸 수 있는 권한은
// 저장소 쓰기 권한과 같다.

// ErrRestoreRefused — 복원 입력이 맞지 않거나 이 노드에 복원할 수 없다. 아무것도 쓰지 않았다. [errors.Is]로 가른다.
var ErrRestoreRefused = errors.New("restore refused")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRestoreRefused, fmt.Sprintf(format, a...))
}

// RestoreAttempt — 복원할 적재 시도 하나. Sources는 그 시도가 받은 원천 결과(관측의 원천과 같은 목록, 같은 순서)와
// 받은 꼴(Receipt)이다. 원천 결과의 본문(Result)은 보지 않는다.
type RestoreAttempt struct {
	At      time.Time
	Outcome string // OutcomeCreated(맨 앞 하나) | OutcomeReused
	Sources []ReceivedSource
}

// RestoreInput — 복원할 관측 하나. 원래 이력에서 읽은 값을 그대로 넣는다.
type RestoreInput struct {
	NodeID         string
	RulesetVersion string
	ObservationKey string
	ProcessingKey  string
	SourcesKey     string
	OriginalSeq    int64     // 원래 이력의 관측 번호. 노드마다 이 순서로 복원한다
	LoadedAt       time.Time // 원래 적재 시각(observed_at)

	// ReprocessOfKey — 원래 관측의 재처리 관계(가리킨 관측의 관측 키). 없으면 "". 정리로 그 대상이 지워져 비었던
	// 경우도 ""다.
	ReprocessOfKey string

	// 되돌림 관측의 근거. 관측 키가 [ReturnObservationKey]이면 FromSeq(원래 이력의 직전 관측 번호),
	// [ReturnObservationKeyV2]이면 FromKey(직전 관측의 키). 기본 키면 둘 다 비운다.
	FromSeq int64
	FromKey string

	// Sources — 관측의 원천 결과. (hash_rule, hash) 순이고 중복이 없다. Result(원문)와 StoredAt(최초 저장 시각)이 있어야 한다.
	Sources []SourceResult

	// Snapshot — 관측이 가리킨 스냅샷(ID, CreatedAt, 내용). ContentHashV1은 그 내용 지문([ContentHashV1])이다.
	Snapshot      *Snapshot
	ContentHashV1 string
	// ContentHashV2 — 원래 저장소가 그 스냅샷에 저장한 v2 지문(content_hash_v2). v0.29.0 전에 쓴 행이면 ""다.
	// 값이 있으면 [ContentHashV2](Snapshot)와 같아야 한다. 복원은 이 값을 그대로 쓴다(""이면 비운다).
	//
	// 같은 내용의 스냅샷이 이미 있는지를 이 값으로 가른다. 원래 저장소는 v0.29.0부터 v2로 접었고 그 전에는 v1으로
	// 접었다. 그래서 값이 있으면 v2가 같은 스냅샷, ""이면 v1이 같은 스냅샷이 이미 있을 때 거절한다. v1만 같고 v2가
	// 다른 스냅샷 둘은 원래 이력에 따로 있을 수 있고, 따로 복원된다. 업그레이드 뒤 첫 적재가 만든 같은 내용의
	// 스냅샷(앞 행은 v2가 비었다)도 그렇다.
	ContentHashV2 string

	Attempts []RestoreAttempt

	// AllowBeforeRetention — 노드의 정리 기록(RetentionEvent.PrunedUpTo)보다 오래된 관측도 복원한다. 다음 정리가 다시 지울 수 있다.
	AllowBeforeRetention bool
}

// RestoreRecord — 복원 기록 한 줄. 정리가 관측을 지워도 남는다(Pruned가 참). 관측 번호는 다시 쓰지 않는다.
type RestoreRecord struct {
	ObservationSeq                             int64
	ObservationKey                             string
	OriginalSeq, FirstAttemptID, LastAttemptID int64
	RestoredAt                                 time.Time
	BeforeRetention                            bool // 정리 기록의 경계 이전(또는 같음)이라 명시적으로 허용해 복원했다
	Pruned                                     bool // 그 관측을 정리가 지웠다
}

// RestoreState — 한 노드의 복원 상태. ClosedAt이 있으면 그 노드에는 더 복원하지 않는다.
type RestoreState struct {
	Records      []RestoreRecord // 원래 번호 순
	ClosedAt     time.Time
	ClosedReason string
}

// closeReasonPruned — 닫힘 사유. 정리가 보통 적재의 흔적을 지웠다.
const closeReasonPruned = "pruning removed records of a normal load made after the restore"

// RestoreRef — 복원한(또는 이미 있던) 관측.
type RestoreRef struct {
	Seq            int64
	AlreadyPresent bool // 같은 관측이 이미 복원돼 있어 아무것도 쓰지 않았다
}

// ObservationRestorer — 보존한 관측을 원래 값으로 쓴다. Store·ObservationRecorder와 별개다.
type ObservationRestorer interface {
	RestoreObservation(in RestoreInput) (RestoreRef, error)
	RestoreState(nodeID string) (RestoreState, error)
}

// SnapshotFingerprints — 보존본 쪽에서 스냅샷에 **저장된** 지문을 읽는다(v0.29.0). 복원 입력의
// [RestoreInput.ContentHashV2]는 내용으로 다시 계산한 값이 아니라 이 값이다 — v0.29.0 전에 쓴 행은 v2가 비었고,
// 그 빈칸이 원래 저장소가 그 행을 무엇으로 접었는지를 말한다. 두 저장소가 구현한다.
type SnapshotFingerprints interface {
	StoredFingerprints(id string) (v1, v2 string, ok bool, err error)
}

func micro(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// normalizeRestore — 시각을 UTC·마이크로초로 맞춘 사본. 두 저장소가 같은 값을 쓰고 같은 값으로 비교한다.
func normalizeRestore(in RestoreInput) RestoreInput {
	in.LoadedAt = micro(in.LoadedAt)
	srcs := make([]SourceResult, len(in.Sources))
	for i, s := range in.Sources {
		s.StoredAt = micro(s.StoredAt)
		if !s.CollectedAt.IsZero() {
			s.CollectedAt = micro(s.CollectedAt)
		}
		srcs[i] = s
	}
	in.Sources = srcs
	if in.Snapshot != nil {
		cp := *in.Snapshot
		cp.CreatedAt = micro(cp.CreatedAt)
		in.Snapshot = &cp
	}
	atts := make([]RestoreAttempt, len(in.Attempts))
	for i, a := range in.Attempts {
		a.At = micro(a.At)
		atts[i] = a
	}
	in.Attempts = atts
	return in
}

// checkRestoreInput — 저장소를 보지 않는 검사(계획 3.3 가). 틀리면 ErrRestoreRefused.
func checkRestoreInput(in RestoreInput) error {
	switch {
	case in.NodeID == "" || in.RulesetVersion == "":
		return refuse("node and ruleset are required")
	case in.ObservationKey == "" || in.ProcessingKey == "" || in.SourcesKey == "":
		return refuse("observation key, processing key and sources key are required")
	case in.OriginalSeq <= 0:
		return refuse("the original observation number is required")
	case in.LoadedAt.IsZero():
		return refuse("the original load time is required")
	case in.Snapshot == nil || in.Snapshot.ID == "":
		return refuse("the snapshot and its id are required")
	case in.Snapshot.NodeID != in.NodeID || in.Snapshot.RulesetVersion != in.RulesetVersion:
		return refuse("snapshot %s is for node %q under ruleset %q, not %q under %q",
			in.Snapshot.ID, in.Snapshot.NodeID, in.Snapshot.RulesetVersion, in.NodeID, in.RulesetVersion)
	case in.Snapshot.CreatedAt.IsZero():
		return refuse("the snapshot's original creation time is required")
	case len(in.Sources) == 0:
		return refuse("an observation needs at least one source result")
	}
	if got := ContentHashV1(in.Snapshot); got != in.ContentHashV1 {
		return refuse("snapshot %s: content fingerprint is %s, the record says %s", in.Snapshot.ID, got, in.ContentHashV1)
	}
	if in.ContentHashV2 != "" {
		if got := ContentHashV2(in.Snapshot); got != in.ContentHashV2 {
			return refuse("snapshot %s: v2 content fingerprint is %s, the record says %s", in.Snapshot.ID, got, in.ContentHashV2)
		}
	}
	recv := make([]ReceivedSource, len(in.Sources))
	for i, s := range in.Sources {
		if s.HashRule == "" || s.Hash == "" || s.Result == nil {
			return refuse("source %d: hash rule, hash and result are required", i)
		}
		if s.NodeID != in.NodeID {
			return refuse("source %d belongs to node %q, not %q", i, s.NodeID, in.NodeID)
		}
		if s.StoredAt.IsZero() {
			return refuse("source %d: the original first-stored time is required", i)
		}
		if i > 0 {
			p := in.Sources[i-1]
			if p.HashRule > s.HashRule || (p.HashRule == s.HashRule && p.Hash >= s.Hash) {
				return refuse("sources must be distinct and sorted by hash rule and hash")
			}
		}
		h, err := ResultHash(s.HashRule, s.Result)
		if err != nil {
			return refuse("source %d: %v", i, err)
		}
		if h != s.Hash {
			return refuse("source %d: the result hashes to %s under %s, the record says %s", i, h, s.HashRule, s.Hash)
		}
		// v1 정준형은 경계가 하나로 정해지지 않는 꼴이 있어, 다른 결과가 같은 v1 해시를 가질 수 있다. 그런 결과는 받지 않는다.
		if s.HashRule == ResultHashRuleV1 {
			if err := sign.CheckV1(s.Result); err != nil {
				return refuse("source %d: %v", i, err)
			}
		}
		recv[i] = ReceivedSource{SourceResult: s}
	}
	if got := SourcesKey(recv); got != in.SourcesKey {
		return refuse("the sources key of the linked results is %s, the record says %s", got, in.SourcesKey)
	}
	base := ObservationKey(in.SourcesKey, in.ProcessingKey)
	var want string
	switch {
	case in.FromSeq != 0 && in.FromKey != "":
		return refuse("give FromSeq or FromKey, not both")
	case in.FromKey != "":
		want = ReturnObservationKeyV2(base, in.FromKey)
	case in.FromSeq != 0:
		want = ReturnObservationKey(base, in.FromSeq)
	default:
		want = base
	}
	if want != in.ObservationKey {
		return refuse("the observation key does not follow from its sources, processing key and return basis")
	}
	if len(in.Attempts) == 0 {
		return refuse("an observation needs its load attempts")
	}
	for i, a := range in.Attempts {
		want := OutcomeReused
		if i == 0 {
			want = OutcomeCreated
		}
		if a.Outcome != want {
			return refuse("attempt %d: outcome %q, want %q (the first attempt created the observation, the rest reused it)", i, a.Outcome, want)
		}
		if a.At.IsZero() {
			return refuse("attempt %d: the original time is required", i)
		}
		if len(a.Sources) != len(in.Sources) {
			return refuse("attempt %d: %d sources, the observation has %d", i, len(a.Sources), len(in.Sources))
		}
		for j, s := range a.Sources {
			if s.HashRule != in.Sources[j].HashRule || s.Hash != in.Sources[j].Hash {
				return refuse("attempt %d: source %d is not the observation's source %d", i, j, j)
			}
			if len(s.Receipts) == 0 {
				return refuse("attempt %d: source %d has no receipt", i, j)
			}
			for _, rc := range s.Receipts {
				if rc.Verification == "" || rc.VerifyMode == "" || rc.Copies < 1 {
					return refuse("attempt %d: source %d: a receipt needs its verification, mode and copies", i, j)
				}
			}
		}
	}
	return nil
}

// restoredView — 같은 관측을 다시 복원할 때 견주는 내용(계획 3.3의 6). 시각은 마이크로초 정수로 둔다.
type restoredView struct {
	OriginalSeq                                int64
	ProcessingKey, SourcesKey, Ruleset, SnapID string
	LoadedAt                                   int64
	Links                                      []string
	Attempts                                   []attemptView
}

type attemptView struct {
	At       int64
	Outcome  string
	Receipts []string
}

func viewAttempt(at time.Time, outcome string, sources []ReceivedSource) attemptView {
	v := attemptView{At: micro(at).UnixMicro(), Outcome: outcome}
	for _, s := range sources {
		for _, rc := range s.Receipts {
			v.Receipts = append(v.Receipts, fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d",
				s.HashRule, s.Hash, rc.Signature, rc.Verification, rc.VerifyMode, rc.KeyFingerprint, rc.Copies))
		}
	}
	return v
}

func viewOfInput(in RestoreInput) restoredView {
	v := restoredView{OriginalSeq: in.OriginalSeq, ProcessingKey: in.ProcessingKey, SourcesKey: in.SourcesKey,
		Ruleset: in.RulesetVersion, SnapID: in.Snapshot.ID, LoadedAt: in.LoadedAt.UnixMicro()}
	for _, s := range in.Sources {
		v.Links = append(v.Links, s.HashRule+"\x00"+s.Hash)
	}
	for _, a := range in.Attempts {
		v.Attempts = append(v.Attempts, viewAttempt(a.At, a.Outcome, a.Sources))
	}
	return v
}

// sameStoredSource — 이미 있는 원천 결과가 복원하려는 것과 같은가(원문·노드·수집기·관측 시각·최초 저장 시각).
func sameStoredSource(have *SourceResult, want SourceResult) bool {
	return have.NodeID == want.NodeID && have.CollectorID == want.CollectorID &&
		micro(have.CollectedAt).Equal(want.CollectedAt) && micro(have.StoredAt).Equal(want.StoredAt) &&
		proto.Equal(have.Result, want.Result)
}

// ── 메모리 저장소 ───────────────────────────────────────────────────────────

// memRestore — 복원 기록 한 줄. 정리가 관측을 지워도 남는다(감사 정보, 계획 9.1).
type memRestore struct {
	node, observationKey                   string
	originalSeq, firstAttempt, lastAttempt int64
	restoredAt                             time.Time
	beforeRetention                        bool
}

// memClosure — 노드의 복원 닫힘. 정리가 보통 적재의 흔적을 지울 때 남긴다(계획 9.2).
type memClosure struct {
	at     time.Time
	reason string
}

// RestoreObservation — ObservationRestorer.
func (m *MemStore) RestoreObservation(in RestoreInput) (RestoreRef, error) {
	in = normalizeRestore(in)
	if err := checkRestoreInput(in); err != nil {
		return RestoreRef{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ledger.init()
	node := in.NodeID

	// 6 멱등: 노드 조건·순서보다 먼저.
	for _, r := range m.ledger.rows {
		if r.NodeID != node || r.ObservationKey != in.ObservationKey {
			continue
		}
		rs := m.ledger.restores[r.Seq]
		if rs == nil {
			return RestoreRef{}, refuse("node %s already has observation %d with this key from a normal load", node, r.Seq)
		}
		if !reflect.DeepEqual(m.restoredViewLocked(r, rs), viewOfInput(in)) {
			return RestoreRef{}, refuse("node %s already has restored observation %d with this key and different content", node, r.Seq)
		}
		if _, err := m.existingLocked(in); err != nil {
			return RestoreRef{}, err
		}
		return RestoreRef{Seq: r.Seq, AlreadyPresent: true}, nil
	}

	// 7 노드 조건, 8 순서, 9 되돌림 근거. 순서·근거·시도 범위는 복원 기록으로 본다(관측이 정리로 지워져도 남는다).
	if c, ok := m.ledger.closed[node]; ok {
		return RestoreRef{}, refuse("restoring is closed on node %s since %s: %s", node, c.at.Format(time.RFC3339), c.reason)
	}
	var maxRestoredAttempt, lastOriginal int64
	lastKey := ""
	for _, rs := range m.ledger.restores {
		if rs.node != node {
			continue
		}
		if rs.observationKey == in.ObservationKey {
			return RestoreRef{}, refuse("observation %d of node %s was restored and later removed by pruning", rs.originalSeq, node)
		}
		if rs.lastAttempt > maxRestoredAttempt {
			maxRestoredAttempt = rs.lastAttempt
		}
		if rs.originalSeq > lastOriginal {
			lastOriginal, lastKey = rs.originalSeq, rs.observationKey
		}
	}
	referenced := map[string]bool{}
	for _, r := range m.ledger.rows {
		if r.NodeID != node {
			continue
		}
		if m.ledger.restores[r.Seq] == nil {
			return RestoreRef{}, refuse("node %s has observations from normal loads; only a node with restored observations alone can take more", node)
		}
		referenced[r.SnapshotID] = true
	}
	for _, a := range m.ledger.attempts {
		if a.NodeID == node && a.ID > maxRestoredAttempt {
			return RestoreRef{}, refuse("a normal load was recorded on node %s after the restore (attempt %d); no more observations can be restored there", node, a.ID)
		}
	}
	for _, s := range m.byNode[node] {
		if !referenced[s.ID] {
			return RestoreRef{}, refuse("node %s has snapshot %s that no restored observation points to", node, s.ID)
		}
	}
	if lastOriginal != 0 && in.OriginalSeq <= lastOriginal {
		return RestoreRef{}, refuse("observation %d comes after observation %d on node %s; restore each node in its original order", in.OriginalSeq, lastOriginal, node)
	}
	if in.FromKey != "" && in.FromKey != lastKey {
		return RestoreRef{}, refuse("the return basis is not the observation restored just before on node %s", node)
	}

	// 10 정리 기록.
	before := false
	for _, ev := range m.events {
		if ev.NodeID == node && !in.LoadedAt.After(ev.PrunedUpTo) {
			before = true
		}
	}
	if before && !in.AllowBeforeRetention {
		return RestoreRef{}, refuse("observation %d of node %s is older than a retention cut; allow it explicitly to restore it", in.OriginalSeq, node)
	}

	// 11 재처리 관계.
	var reprocessOf int64
	if in.ReprocessOfKey != "" {
		for _, r := range m.ledger.rows {
			if r.NodeID == node && r.sourcesKey == in.SourcesKey && r.ProcessingKey != in.ProcessingKey {
				if r.ObservationKey == in.ReprocessOfKey {
					reprocessOf = r.Seq
				}
				break // 가장 이른 것
			}
		}
		if reprocessOf == 0 {
			return RestoreRef{}, refuse("the reprocessing relation does not match the earliest observation of the same sources under other conditions")
		}
	}

	// 12 이미 있는 원천 결과와 스냅샷.
	snap, err := m.existingLocked(in)
	if err != nil {
		return RestoreRef{}, err
	}

	// 쓰기.
	for _, s := range in.Sources {
		k := s.HashRule + "\x00" + s.Hash
		if m.ledger.sources[k] == nil {
			cp := s
			cp.Result = proto.Clone(s.Result).(*discoveryv1.CollectionResult)
			m.ledger.sources[k] = &cp
		}
	}
	if snap == nil {
		cp := *in.Snapshot
		m.seq++
		cp.Seq, cp.Created = m.seq, true
		m.hash[cp.ID] = ContentHash(&cp)
		m.hashV1[cp.ID] = in.ContentHashV1
		m.hashV2[cp.ID] = in.ContentHashV2
		m.byNode[node] = append(m.byNode[node], &cp)
	}
	m.observeLocked(node, in.Snapshot.ID, in.LoadedAt)
	m.ledger.seq++
	row := &memObservation{Observation: Observation{
		Seq: m.ledger.seq, NodeID: node, SnapshotID: in.Snapshot.ID, RulesetVersion: in.RulesetVersion, LoadedAt: in.LoadedAt,
		ObservationKey: in.ObservationKey, ProcessingKey: in.ProcessingKey, ReprocessOf: reprocessOf,
	}, sourcesKey: in.SourcesKey}
	for _, s := range in.Sources {
		row.links = append(row.links, s.HashRule+"\x00"+s.Hash)
	}
	m.ledger.rows = append(m.ledger.rows, row)
	rs := &memRestore{node: node, observationKey: in.ObservationKey, originalSeq: in.OriginalSeq, restoredAt: time.Now().UTC(), beforeRetention: before}
	for i, a := range in.Attempts {
		m.attemptLocked(node, row.Seq, a.At, a.Outcome, a.Sources)
		if i == 0 {
			rs.firstAttempt = m.ledger.attSeq
		}
		rs.lastAttempt = m.ledger.attSeq
	}
	m.ledger.restores[row.Seq] = rs
	return RestoreRef{Seq: row.Seq}, nil
}

// existingLocked — 이미 있는 원천 결과·스냅샷이 복원하려는 것과 같은지 본다(계획 3.3의 12). 스냅샷이 이미 있으면 돌려준다.
func (m *MemStore) existingLocked(in RestoreInput) (*Snapshot, error) {
	for _, s := range in.Sources {
		if have := m.ledger.sources[s.HashRule+"\x00"+s.Hash]; have != nil && !sameStoredSource(have, s) {
			return nil, refuse("source result %s:%s is already stored with other content or times", s.HashRule, s.Hash)
		}
	}
	for n, snaps := range m.byNode {
		for _, s := range snaps {
			if s.ID != in.Snapshot.ID {
				continue
			}
			if n != in.NodeID || m.hashV1[s.ID] != in.ContentHashV1 || m.hashV2[s.ID] != in.ContentHashV2 || s.RulesetVersion != in.RulesetVersion || !micro(s.CreatedAt).Equal(in.Snapshot.CreatedAt) {
				return nil, refuse("snapshot %s is already stored with other content, node or creation time", s.ID)
			}
			return s, nil
		}
	}
	// 원래 저장소가 접었을 스냅샷([RestoreInput.ContentHashV2]).
	prev := m.sameContentV1Locked(in.Snapshot)
	if in.ContentHashV2 != "" {
		prev = m.sameHashLocked(in.Snapshot, m.hashV2, in.ContentHashV2)
	}
	if prev != nil {
		return nil, refuse("node %s already has snapshot %s with the same content; the record says %s", in.NodeID, prev.ID, in.Snapshot.ID)
	}
	return nil, nil
}

// restoredViewLocked — 복원한 관측의 견줄 내용. 시도는 그 복원이 쓴 것(id 범위 안)만 본다. 복원 뒤 보통 적재가 이
// 관측을 재사용해 시도가 늘어도 같은 관측의 재요청이 받아들여지게 하려는 것이다.
func (m *MemStore) restoredViewLocked(r *memObservation, rs *memRestore) restoredView {
	v := restoredView{OriginalSeq: rs.originalSeq, ProcessingKey: r.ProcessingKey, SourcesKey: r.sourcesKey,
		Ruleset: r.RulesetVersion, SnapID: r.SnapshotID, LoadedAt: micro(r.LoadedAt).UnixMicro(), Links: append([]string(nil), r.links...)}
	for _, a := range m.ledger.attempts {
		if a.ObservationSeq == r.Seq && a.ID >= rs.firstAttempt && a.ID <= rs.lastAttempt {
			v.Attempts = append(v.Attempts, viewAttempt(a.At, a.Outcome, a.Sources))
		}
	}
	return v
}

// RestoreState — 노드의 복원 기록(원래 번호 순)과 닫힘.
func (m *MemStore) RestoreState(nodeID string) (RestoreState, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	present := map[int64]bool{}
	for _, r := range m.ledger.rows {
		present[r.Seq] = true
	}
	var st RestoreState
	for seq, rs := range m.ledger.restores {
		if rs.node != nodeID {
			continue
		}
		st.Records = append(st.Records, RestoreRecord{ObservationSeq: seq, ObservationKey: rs.observationKey, OriginalSeq: rs.originalSeq,
			FirstAttemptID: rs.firstAttempt, LastAttemptID: rs.lastAttempt, RestoredAt: rs.restoredAt,
			BeforeRetention: rs.beforeRetention, Pruned: !present[seq]})
	}
	sort.Slice(st.Records, func(i, j int) bool { return st.Records[i].OriginalSeq < st.Records[j].OriginalSeq })
	if c, ok := m.ledger.closed[nodeID]; ok {
		st.ClosedAt, st.ClosedReason = c.at, c.reason
	}
	return st, nil
}

// closeRestoresLocked — 정리가 지울 관측(gone) 가운데 보통 적재의 흔적이 있고 그 노드에 복원 기록이 있으면 노드를 닫는다.
// 흔적 = 복원 기록이 없는 관측, 또는 복원한 시도 범위 밖의 적재 시도. 지우기 전에 부른다(계획 9.2).
func (m *MemStore) closeRestoresLocked(node string, gone map[int64]bool, now time.Time) {
	if _, ok := m.ledger.closed[node]; ok {
		return
	}
	has := false
	for _, rs := range m.ledger.restores {
		if rs.node == node {
			has = true
			break
		}
	}
	if !has {
		return
	}
	normal := false
	for seq := range gone {
		if m.ledger.restores[seq] == nil {
			normal = true
		}
	}
	for _, a := range m.ledger.attempts {
		if !gone[a.ObservationSeq] {
			continue
		}
		if rs := m.ledger.restores[a.ObservationSeq]; rs == nil || a.ID < rs.firstAttempt || a.ID > rs.lastAttempt {
			normal = true
		}
	}
	if normal {
		m.ledger.init()
		m.ledger.closed[node] = memClosure{at: now, reason: closeReasonPruned}
	}
}
