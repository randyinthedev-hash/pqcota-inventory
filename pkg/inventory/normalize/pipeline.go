// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/scope"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"google.golang.org/protobuf/proto"
)

// Normalize — 정규화 파이프라인 후단(§2.4 ③~⑥). 한 노드에 대한 CollectionResult들을
// 강화(Finding 파생) → 동일성 해소(dedup) → **자산 스코프 게이트** → 완전성 병합 → 스냅샷 →
// 히스토리 append 한다.
//
// policy가 nil이면 전부 관리 대상이다. 제외분은 버려지되 **세어서 스냅샷에 남긴다** —
// 표시 없이 사라지면 인벤토리가 "그런 자산은 없다"고 거짓말한다(§2.6 제외 ≠ 부재).
//
// 결정론적: 같은 입력 + 같은 rulesetVersion → 같은 finding id(§1.2 재현성).
// RulesetVersion — **이 리포의 강화 규칙 판**이다. 파생값(`evidence_strength`·`pqc_readiness`·
// 등급·성숙도)을 만드는 규칙이 바뀔 때만 올린다.
//
// **릴리스 버전과 같지 않다.** 문구를 고치거나 CLI를 더한다고 파생 결과가 달라지지 않는다.
// 반대로 같은 관측에서 나오는 값이 달라지면 그것은 규칙이 바뀐 것이고, 그때 스냅샷을 가르는
// 근거가 이 문자열이다(§1.2 파생은 원본에서 재계산). 이력 비교가 「규칙이 달라 파생값이
// 움직인 것인지 실제 변화인지」를 이 값으로 가른다.
//
// 소비하는 쪽은 자기 규칙 판을 여기에 이어 붙인다 — 대조·계획 변환은 이 리포의 규칙이 아니다.
//
// v2 — 노드별 병합이 결정론적이 됐다. 결과를 시각·수집기·내용순으로 정렬하고, 같은 finding은
// 내용이 다르면 최근 것을 남기며 알리고, 엣지 동일성이 안정 필드 전부가 됐고, 완전성의 계층은
// 정렬하고 note는 전부 잇는다. 같은 입력에서 v1과 다른 스냅샷이 나오므로 판을 올렸다.
//
// v3 — OpenSSL finding id에 라이브러리 경로가 들어갔다(경로가 있는 입력만). 파일 이름이 같은 설치본
// 둘이 이제 둘로 남는다. 같은 관측에서 v2와 다른 id가 나오므로 판을 올렸다. 그래서 v2 스냅샷과 v3
// 스냅샷을 비교하면 「사라짐」·「추가」에 식별 규칙 변경의 영향이 섞일 수 있다 — 그것만으로 설치본이
// 없어지거나 생겼다고 읽으면 안 된다.
//
// v3에는 JCA readiness 규칙 변경도 들어갔다. provider가 실제로 서비스하는 PQC 알고리즘(jvm collector의
// `pqcota:jca.pqc_services`)을 provider마다 세고, 보지 않은 provider가 JDK 기본 제공이면 세지 않는다. v2는
// 이름만 봐서 ML-KEM 서비스가 없던 Temurin 21.0.11 체인도 `provider-augmented (SLH-DSA gap)`으로 적었다.
// finding id는 그대로이고 readiness 값만 바뀐다. 새 값 `none (…)`·`partial (…)`이 생겼다.
//
// v4 — JCA 식별 1단계. 새 jvm 수집기는 배포본마다 결과 하나를 내고(배포본 키와 그 종류
// `pqcota:jca.app_key_kind`), 그 안의 JVM을 설정 변형(`pqcota:jca.instances`)으로 싣는다. 종류가 있는 입력의
// finding id는 구조화한 새 형식이고, 변형끼리 체인이 다르거나 일부를 보지 못하면 finding의 provider_set이 비고
// readiness·FIPS는 같지 않을 때 `varies (N variants)`다. 같은 관측에서 v3와 다른 id가 나오므로 판을 올렸다.
// 종류가 없는 옛 입력은 v3와 같은 id·값이다. v3 스냅샷과 v4 스냅샷의 「사라짐」·「추가」에는 이 식별 규칙
// 변경의 영향이 섞일 수 있다.
//
// v5(v0.29.0) — 두 가지다. ① 값에 `|`가 든 finding의 id를 구조화한 형식(pqcota-finding-id/v2)으로 만든다 —
// 이어 붙인 문자열의 경계가 옮겨져 서로 다른 자산이 한 id가 되던 것을 막는다. `|`가 없는 입력은 v4와 같은 id다.
// 정규화가 합치는 엣지의 키도 구조체로 바꿔 같은 일이 엣지에서 생기지 않는다. ② JCA 배포본 요약(jdk_vendor·
// jdk_version·providers·providers_summary)과 변형의 JDK 두 출처·판 불일치·프로바이더 구조를 채운다(pqcota#12).
// 새 수집기의 입력이 아니면 이 칸들은 빈 값이다. 규칙 판이 바뀌므로 v4 스냅샷과 같은 내용이라도 새 스냅샷이 생긴다.
const RulesetVersion = "pqcota-enrich/v5"

func Normalize(results []*discoveryv1.CollectionResult, snapshotID, nodeID, rulesetVersion string,
	store history.Store, policy *scope.AssetPolicy) (*history.Snapshot, error) {
	snap, err := build(results, snapshotID, nodeID, rulesetVersion, policy)
	if err != nil {
		return nil, err
	}
	if store != nil {
		if err := store.Append(snap); err != nil { // append-only(§1.2)
			return nil, err
		}
	}
	return snap, nil
}

// NormalizeObserved — [Normalize]와 같은 스냅샷을 만들되, 원천 결과와 함께 관측을 기록한다(v0.21.0, pqcota#9).
// in.Sources는 [history.NormalizeSources]로 중복 없이 정렬한 묶음이고, **그 같은 결과들**로 정규화한다 — 같은 결과
// 파일이 두 번 들어와도 정규화 결과와 관측 키가 같다. in.ProcessingKey는 여기서 규칙 판과 자산 스코프 정책으로
// 채운다. 저장소가 [history.ObservationRecorder]가 아니면 출처 없이 [history.Store.Append]로 쓴다.
func NormalizeObserved(snapshotID, nodeID, rulesetVersion string, store history.Store, policy *scope.AssetPolicy,
	in history.ObservationInput) (*history.Snapshot, history.ObservationRef, error) {
	results := make([]*discoveryv1.CollectionResult, 0, len(in.Sources))
	for _, src := range in.Sources {
		results = append(results, src.Result)
	}
	snap, err := build(results, snapshotID, nodeID, rulesetVersion, policy)
	if err != nil {
		return nil, history.ObservationRef{}, err
	}
	in.ProcessingKey = ProcessingKey(rulesetVersion, nodeID, policy)
	if rec, ok := store.(history.ObservationRecorder); ok {
		ref, err := rec.AppendObservation(snap, in)
		return snap, ref, err
	}
	if store != nil {
		if err := store.Append(snap); err != nil {
			return nil, history.ObservationRef{}, err
		}
	}
	return snap, history.ObservationRef{}, nil
}

// ProcessingKey — 노드 nodeID의 정규화 결과를 바꾸는 입력(처리 조건)의 요약: 규칙 판과 자산 스코프 정책. 정책은
// **그 노드에 적용되는 규칙만**([scope.AssetPolicy.ForNode]) 원래 순서로, 판정에 쓰는 칸만 넣는다(Note는 판정에
// 영향이 없어 뺀다). 적용되는 규칙이 없으면 「none」이다 — 정책이 없을 때와 같다.
//
// 노드 조건이 없는 규칙은 v0.26.1까지와 같은 바이트를 쓴다. 그래서 노드 조건이 없는 정책의 지문은 그대로이고, 다른
// 노드의 규칙을 더하거나 고치거나 지워도 이 노드의 지문은 바뀌지 않는다(같은 결과의 재적재는 기존 관측을 돌려준다).
func ProcessingKey(rulesetVersion, nodeID string, policy *scope.AssetPolicy) string {
	h := sha256.New()
	fmt.Fprintf(h, "pqcota-processing/v1\nruleset=%s\n", rulesetVersion)
	rules := policy.ForNode(nodeID)
	if len(rules) == 0 {
		h.Write([]byte("assetpolicy=none\n"))
	} else {
		for _, r := range rules {
			fmt.Fprintf(h, "rule exclude=%t runtime=%q lib=%q app=%q", r.Exclude, r.Runtime, r.Lib, r.AppKey)
			if r.Node != "" {
				fmt.Fprintf(h, " node=%q", r.Node)
			}
			h.Write([]byte("\n"))
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// build — 결과들로 스냅샷을 만든다(저장하지 않는다).
func build(results []*discoveryv1.CollectionResult, snapshotID, nodeID, rulesetVersion string,
	policy *scope.AssetPolicy) (*history.Snapshot, error) {
	// **입력 순서에 기대지 않는다.** 결과 파일이 디렉터리에서 어떤 순서로 오든 같은 스냅샷이
	// 나와야 다른 자리(다운스트림)에서 같은 결과로 같은 지문을 낼 수 있다. 시각이 첫 키라
	// 「뒤의 것 = 가장 최근」이 수집기를 가리지 않고 선다.
	results = sortResults(results)

	byID := make(map[string]int) // finding id → findings의 자리
	var findings []*discoveryv1.Finding
	fromCollector := make(map[string]string) // finding id → 그것을 낸 수집기(겹침의 원인을 바로 적기 위해)
	var comp *commonv1.Completeness
	var conflicts []string

	byEdge := make(map[EdgeKey]int) // 엣지 동일성 키 → edges의 자리
	var edges []*discoveryv1.ObservedEdge

	for _, res := range results {
		fs, err := DeriveFindings(res, snapshotID, rulesetVersion)
		if err != nil {
			return nil, err
		}
		for _, f := range fs {
			i, dup := byID[f.GetId()]
			collector := res.GetEnvelope().GetCollectorId()
			if !dup {
				byID[f.GetId()] = len(findings)
				findings = append(findings, f)
				fromCollector[f.GetId()] = collector
				continue
			}
			// 같은 finding id가 두 결과에 있다(§2.4⑤ dedup). 내용이 같으면 하나다. 다르면
			// **최근 것**을 남기되 **알리지 않고 고르지 않는다** — 두 수집기가 같은 자산을 다르게 봤다는
			// 사실은 완전성 note에 남아 사람이 본다.
			//
			// 같은 수집기 안에서 겹쳤다면 「수집기끼리 다르다」가 아니다(v0.10.5까지 그렇게 적었다).
			// 그렇다고 원인을 단정하지도 않는다. 식별 규칙이 못 가른 두 자산일 수도 있고, 같은 설치본을
			// 다른 시점에 본 두 결과(판·앱이 바뀜)일 수도 있다. 확인된 사실만 적는다.
			if !proto.Equal(findings[i], f) {
				if fromCollector[f.GetId()] == collector {
					conflicts = append(conflicts, fmt.Sprintf("finding %s: %s reported different content for one identity; kept the most recent",
						f.GetId(), collector))
				} else {
					conflicts = append(conflicts, fmt.Sprintf("finding %s differs between collectors; kept the most recent (%s)",
						f.GetId(), collector))
				}
				findings[i] = f
				fromCollector[f.GetId()] = collector
			}
		}
		// 관측 통신 엣지(network-collector, 인벤토리 설계 §6)도 스냅샷 관측 레인에 싣는다. 노드 내부 자산과 별도.
		for _, e := range res.GetObservedEdges() {
			k := KeyOf(e)
			if i, dup := byEdge[k]; dup {
				// **안정 필드가 전부 같을 때만** 같은 엣지다. 그때는 횟수를 합치고 시각을 넓힌다.
				// 하나라도 다르면 다른 관측이라 둘 다 남는다 — 협상 그룹이 다른 두 연결은 두 사실이다.
				mergeEdge(edges[i], e)
				continue
			}
			byEdge[k] = len(edges)
			edges = append(edges, proto.Clone(e).(*discoveryv1.ObservedEdge))
		}
		comp = mergeCompleteness(comp, res.GetCompleteness())
	}
	conflicts = append(conflicts, pathlessOverlaps(findings)...)
	if len(conflicts) > 0 {
		comp = mergeCompleteness(comp, &commonv1.Completeness{Note: strings.Join(conflicts, "; ")})
	}
	sortFindings(findings)
	sortEdges(edges)

	// 자산 스코프 게이트 — 노드 게이트(§1.4)를 자산 단위로 넓힌 것. 사용자가 선언한
	// 관리 대상만 남기고, 뺀 수는 고지용으로 보존한다.
	kept, excluded := policy.Apply(nodeID, findings)

	return &history.Snapshot{
		ID:              snapshotID,
		NodeID:          nodeID,
		Findings:        kept,
		Edges:           edges,
		Completeness:    comp,
		RulesetVersion:  rulesetVersion,
		ExcludedByScope: excluded,
	}, nil
}

// EdgeKey — 엣지 동일성(인벤토리 설계 §7.3.2). **안정 필드 전부**다: 방향·주소·포트·프로토콜·역할·탐지 방법·
// 협상 그룹·암호군·앱. 관측 횟수와 시각만 뺀다 — 그 둘은 같은 엣지를 다시 본 사실이지 다른 엣지가 아니다.
// 비교 가능한 구조체라 맵 키로 쓴다. 필드를 문자열로 잇지 않으므로 값에 구분자가 들어도 두 엣지가 겹치지 않는다
// (v0.28.0까지는 `|`로 이었다).
type EdgeKey struct {
	Src, Dst, Addr              string
	Port                        uint32
	Protocol, Role, Detection   string
	Group, Cipher, App, AppKind string
}

// KeyOf — 엣지의 [EdgeKey].
func KeyOf(e *discoveryv1.ObservedEdge) EdgeKey {
	return EdgeKey{e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), e.GetPort(),
		e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
		e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind()}
}

// EdgeIdentity — [EdgeKey]를 문자열로. 다른 패키지가 「같은 엣지」의 기준을 문자열로 다룰 때 쓴다. 저장하지 않는다.
// v0.29.0부터 필드를 JSON 배열로 직렬화한다(경계를 지킨다). 그 전에는 `|`로 이어 값 속의 `|`가 경계를 옮겼다.
func EdgeIdentity(e *discoveryv1.ObservedEdge) string {
	b, _ := json.Marshal([]string{
		e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), fmt.Sprint(e.GetPort()),
		e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
		e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind(),
	})
	return string(b)
}

// mergeEdge — 같은 엣지를 다시 본 것을 하나로. 횟수를 합치고 첫·마지막 시각을 넓힌다.
func mergeEdge(into, e *discoveryv1.ObservedEdge) {
	into.ObservedCount += e.GetObservedCount()
	if f := e.GetFirstSeen(); f != nil && (into.GetFirstSeen() == nil || f.AsTime().Before(into.GetFirstSeen().AsTime())) {
		into.FirstSeen = f
	}
	if l := e.GetLastSeen(); l != nil && (into.GetLastSeen() == nil || l.AsTime().After(into.GetLastSeen().AsTime())) {
		into.LastSeen = l
	}
}

// sortResults — 정규화 전에 결과를 (collected_at, collector_id, 정준 바이트)로 정렬한다. 같은 입력
// 집합이면 같은 순서다. 정렬하지 않으면 같은 finding이 다르게 왔을 때 무엇이 남는지가 파일
// 순서에 달린다.
func sortResults(in []*discoveryv1.CollectionResult) []*discoveryv1.CollectionResult {
	out := append([]*discoveryv1.CollectionResult(nil), in...)
	key := func(r *discoveryv1.CollectionResult) (int64, int32, string, []byte) {
		at := r.GetEnvelope().GetCollectedAt()
		b, _ := proto.MarshalOptions{Deterministic: true}.Marshal(r)
		return at.GetSeconds(), at.GetNanos(), r.GetEnvelope().GetCollectorId(), b
	}
	sort.SliceStable(out, func(i, j int) bool {
		si, ni, ci, bi := key(out[i])
		sj, nj, cj, bj := key(out[j])
		if si != sj {
			return si < sj
		}
		if ni != nj {
			return ni < nj
		}
		if ci != cj {
			return ci < cj
		}
		return bytes.Compare(bi, bj) < 0
	})
	return out
}

func sortFindings(fs []*discoveryv1.Finding) {
	sort.SliceStable(fs, func(i, j int) bool { return fs[i].GetId() < fs[j].GetId() })
}

func sortEdges(es []*discoveryv1.ObservedEdge) {
	sort.SliceStable(es, func(i, j int) bool { return history.CompareEdges(es[i], es[j]) < 0 })
}

// mergeCompleteness — 여러 collector의 완전성을 합친다. covered는 합집합, missing은
// (a.missing ∪ b.missing) \ covered. 한 collector가 관측하지 못한 계층을 다른 collector가 커버하면 갭 아님.
func mergeCompleteness(a, b *commonv1.Completeness) *commonv1.Completeness {
	if a == nil {
		a = &commonv1.Completeness{}
	}
	if b == nil {
		return a
	}
	coveredSet := map[commonv1.CollectionLayer]bool{}
	for _, l := range a.GetLayersCovered() {
		coveredSet[l] = true
	}
	for _, l := range b.GetLayersCovered() {
		coveredSet[l] = true
	}
	missingSet := map[commonv1.CollectionLayer]bool{}
	for _, l := range append(a.GetLayersMissing(), b.GetLayersMissing()...) {
		if !coveredSet[l] {
			missingSet[l] = true
		}
	}
	// note는 **하나도 버리지 않는다.** 전에는 먼저 비지 않은 것을 남겨, 뒤에 온 수집기의
	// 갭 설명이 사라졌고 결과 순서에 따라 남는 note가 달라졌다. 정렬해 이으면 순서와 무관하다.
	notes := map[string]bool{}
	for _, n := range append(strings.Split(a.GetNote(), "; "), strings.Split(b.GetNote(), "; ")...) {
		if n = strings.TrimSpace(n); n != "" {
			notes[n] = true
		}
	}
	var joined []string
	for n := range notes {
		joined = append(joined, n)
	}
	sort.Strings(joined)
	return &commonv1.Completeness{
		LayersCovered: keys(coveredSet),
		LayersMissing: keys(missingSet),
		Note:          strings.Join(joined, "; "),
	}
}

// keys — map을 **정렬해** 꺼낸다. map 순서로 두면 같은 입력에서 계층 순서가 흔들려 스냅샷이
// 달라진다.
func keys(m map[commonv1.CollectionLayer]bool) []commonv1.CollectionLayer {
	out := make([]commonv1.CollectionLayer, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// pathlessOverlaps — 경로가 없는 OpenSSL finding(외부 CBOM 등)이 같은 노드에서 경로가 있는 finding과
// 파일 이름이 같으면 알린다. 둘은 id가 달라 따로 남는다. 같은 설치본을 두 입력이 각각 말한 것인지,
// 다른 설치본인지는 경로가 없는 쪽만으로는 가를 수 없다 — 합치지도 버리지도 않고 사람이 보게 둔다.
func pathlessOverlaps(fs []*discoveryv1.Finding) []string {
	withPath := map[string]bool{} // 파일 이름 → 경로 있는 finding이 있다
	for _, f := range fs {
		if o := f.GetOpenssl(); o != nil && o.GetPath() != "" {
			withPath[o.GetLib()] = true
		}
	}
	var out []string
	for _, f := range fs {
		if o := f.GetOpenssl(); o != nil && o.GetPath() == "" && withPath[o.GetLib()] {
			out = append(out, fmt.Sprintf("finding %s (%s) has no path, and an observed %s with a path is on this node too — they may be one installation reported twice, or two installations", f.GetId(), o.GetLib(), o.GetLib()))
		}
	}
	return out
}
