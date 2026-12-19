// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/scope"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/normalize"
)

// IngestReport — 중앙 적재 결과 요약.
type IngestReport struct {
	Accepted  int // 수용된 CollectionResult 수
	OffScope  int // 미등재/앵커 없음 → 등재 판정 요청(§1.4)
	Rejected  int // 서명 검증 실패 → 거부(§2.6)
	Snapshots int // 적재된 노드 수(= 관측 기록 건수)
	Changed   int // 그중 실질 내용이 바뀌어 **새 스냅샷**이 생긴 노드 수
	// ExcludedByScope — 자산 스코프 정책으로 관리 대상에서 뺀 finding 수(제외 ≠ 부재 — 고지용).
	ExcludedByScope int
	// DeclaredAttributions — 이번에 받은 앱 선언 수. 관측이 아니므로 Accepted와 섞지 않는다.
	DeclaredAttributions int
	// Unverified — 서명을 **확인하지 못한** 건수. 검증 실패(Rejected)와 다르다 — 틀렸다는 것이
	// 아니라 물어보지 못했다는 것이다. 이 둘을 한 숫자로 합치면 "검증했고 통과했다"와
	// "검증할 키가 없었다"가 같은 모양이 된다(§2.6).
	Unverified int
	// Reused — 같은 원천 결과 묶음을 같은 처리 조건으로 다시 적재해, 새 관측 없이 기존 관측을 돌려준 노드 수(v0.21.0).
	Reused int
	// Duplicates — 한 노드의 묶음 안에서 같은 결과(같은 해시)가 다시 나와 한 번으로 친 수.
	Duplicates int
	// Observations — 노드별로 만든(또는 돌려준) 관측. 저장소가 출처를 기록하지 않으면 비어 있다.
	Observations map[string]history.ObservationRef
	Nodes        []string           // 저장된 노드
	Notes        []string           // off-scope/거부 사유
	Conflicts    []IdentityConflict // node_id↔지문 중복/충돌(사용자 입력 검증, §1.4)
	// SourceConflicts — 이을 저장된 원천 결과와 해시는 같은데 내용이 다른 결과를 받아, 적재를 통째로 되돌린 노드.
	// 다른 노드는 계속 적재한다. 하나라도 있으면 적재 명령은 실패(종료 1)로 끝낸다.
	SourceConflicts []SourceConflict
}

// SourceConflict — 원천 결과 충돌로 되돌린 노드 하나.
type SourceConflict struct {
	Node    string
	Message string // [history.SourceConflictError]의 문장(규칙·해시·최초 저장 시각)
	// RecordErr — 거부 기록(source-conflict)을 남기지 못했으면 그 사유. 남길 곳이 없으면 비어 있다.
	RecordErr string
}

// RejectionStore — 받지 않은 사실을 남기는 곳. [history.Store]에 메서드를 더하지 않고 **별도
// 인터페이스**로 둔다(호환성 정책 §3②) — 밖의 구현체를 깨지 않고, PgStore·MemStore가 함께 만족한다.
type RejectionStore interface {
	AppendRejection(history.Rejection) error
}

// IngestOptions — 적재 한 번의 설정.
//
// 인자가 늘어날 때 시그니처를 바꾸는 대신 이 구조체를 받는다(호환성 정책 §3①). 기존
// [IngestResults]는 이것을 채워 [IngestWith]를 부르는 껍데기로 남는다.
type IngestOptions struct {
	Master         *scope.Master                            // nil이면 스코프 게이트 생략(로컬·데모)
	VerifySig      func(*discoveryv1.CollectionResult) bool // nil이면 검증하지 않는다(기존 목록 모드)
	SnapshotPrefix string
	RulesetVersion string
	Store          history.Store
	AssetPolicy    *scope.AssetPolicy // nil이면 관측된 자산 전부가 관리 대상

	// RequireSignature — 검증을 필수로 만든다. VerifySig가 nil이면 **적재 자체를 거절한다.**
	//
	// 기본이 아닌 이유: 전송 보안(mTLS·SSH)이 검증을 대신하는 경로가 실제로 있다. 그러나 그
	// 전제가 서지 않는 곳 — 여러 조직의 결과가 한 저장소로 모이는 곳 — 에서는 알리지 않고 통과하는
	// 경로가 열려 있으면 안 된다.
	RequireSignature bool

	// VerifyCollector — 수집기 ID에 묶은 검증(ID 결합 모드, [sign.VerifyBound]). nil이 아니면 VerifySig 대신
	// 이것을 쓰고, 통과하지 못하면 돌려준 사유로 거부한다.
	//
	// 이 모드에서는 **서명이 언제나 필수다.** RequireSignature와 상관없이 서명 없는 결과는 거부되고,
	// 「검증하지 않고 받음」(Unverified)이 없다. 앱 선언도 갈라지기 전에 이 검증을 지난다 — 기존 목록
	// 모드에서는 앱 선언이 서명을 보지 않는다(지금과 같다). 다른 키로 다시 시도하지 않는다.
	VerifyCollector func(*discoveryv1.CollectionResult) error

	// VerifyMode — 검증 방식의 이름(history.VerifyMode*). 적재 시도별 검증 사실에 남긴다. 비어 있으면 검증기에서
	// 짐작한다(VerifyCollector → collector-bound, VerifySig → key-list, 둘 다 없으면 none).
	VerifyMode string
	// MatchKey — 결과의 서명이 맞은 공개 키(base64). 적재 시도별 검증 사실에 그 키의 **지문만** 남긴다(키 값은
	// 저장하지 않는다). nil이거나 찾지 못하면 지문 없이 남긴다.
	MatchKey func(*discoveryv1.CollectionResult) (string, bool)

	// Rejections — 받지 않은 사실을 남길 곳. nil이면 [IngestReport]에만 남고 프로세스와 함께
	// 사라진다(v0.1.x와 같은 동작).
	Rejections RejectionStore
}

// ErrSignatureRequired — 필수 모드인데 검증자가 없다.
var ErrSignatureRequired = errors.New("signature verification is required but no public key is available")

// IngestResults — 회수된 CollectionResult[]를 중앙 인벤토리(히스토리)에 적재한다.
// 엣지↔중앙 경계를 넘어온 계약을 받아 노드별로 정규화·영속화하는 관문이다.
//
// 흐름(§1.4·§2.6·§2.4): 노드별 그룹핑 → 스코프 게이트 → 서명검증 → Normalize → history append.
//   - master=nil  : 스코프 게이트 생략(로컬/데모 — CMDB 없음).
//   - verifySig=nil: 서명검증 생략(전송 보안이 대신할 때, 예 mTLS/SSH).
//
// 미등재 노드는 저장하지 않고 등재 판정 요청으로 센다(§1.4 — 임의 수집 금지).
func IngestResults(
	results []*discoveryv1.CollectionResult,
	master *scope.Master,
	verifySig func(*discoveryv1.CollectionResult) bool,
	snapshotPrefix, rulesetVersion string,
	store history.Store,
	assetPolicy *scope.AssetPolicy, // nil이면 관측된 자산 전부가 관리 대상
) (*IngestReport, error) {
	return IngestWith(results, IngestOptions{
		Master: master, VerifySig: verifySig, SnapshotPrefix: snapshotPrefix,
		RulesetVersion: rulesetVersion, Store: store, AssetPolicy: assetPolicy,
	})
}

// IngestWith — [IngestResults]와 같은 일을 옵션 구조체로 받는다. 새 설정은 여기에만 붙는다.
func IngestWith(results []*discoveryv1.CollectionResult, o IngestOptions) (*IngestReport, error) {
	if o.VerifySig != nil && o.VerifyCollector != nil {
		return nil, errors.New("both a key list and collector-bound keys were given — use one")
	}
	if o.RequireSignature && o.VerifySig == nil && o.VerifyCollector == nil {
		return nil, ErrSignatureRequired
	}
	// 앱 선언은 **노드의 상태가 아니다** — 스냅샷 타임라인에 넣으면 조회·이력·diff가 저마다
	// 그것을 걸러 내야 하고, 화면이 늘 때마다 같은 자리가 다시 샌다. 여기서 갈라낸다.
	results, declaredRes := splitAttributionDeclarations(results)
	master, verifySig, store := o.Master, o.VerifySig, o.Store
	snapshotPrefix, rulesetVersion, assetPolicy := o.SnapshotPrefix, o.RulesetVersion, o.AssetPolicy
	rep := &IngestReport{}
	var declared []history.EdgeAttribution
	for _, d := range declaredRes {
		// ID 결합 모드에서는 선언도 서명을 지난다. 통과하지 못한 선언은 한 건도 쓰지 않는다.
		if o.VerifyCollector != nil {
			if err := o.VerifyCollector(d); err != nil {
				node := d.GetEnvelope().GetTargetNodeId()
				rep.Rejected++
				rep.Notes = append(rep.Notes, node+": app declaration rejected — "+err.Error())
				o.record(rep, d, node, history.RejectSignature, "app declaration: "+err.Error())
				continue
			}
		}
		declared = append(declared, attributionsOf(d)...)
	}
	if len(declared) > 0 {
		as, ok := o.Store.(history.AttributionStore)
		if !ok {
			return nil, errors.New("an app declaration arrived but the store cannot hold it")
		}
		for _, a := range declared {
			if err := as.PutAttribution(a); err != nil {
				return nil, err
			}
		}
		rep.DeclaredAttributions = len(declared)
	}
	// ID 결합 모드에서는 서명을 먼저 판정해 두고, **통과한 결과만** 노드 식별 검사에 넣는다. 거부될 결과가 정상
	// 결과와 함께 node_id 충돌을 만들면, 받지 않은 주장이 이력에 식별 충돌로 남는다. 판정은 한 번만 하고 아래 루프가
	// 그 값을 쓴다(거부 기록의 자리와 순서는 그대로: 노드 등재 게이트 다음).
	var boundErr map[*discoveryv1.CollectionResult]error
	identityInput := results
	if o.VerifyCollector != nil {
		boundErr = make(map[*discoveryv1.CollectionResult]error, len(results))
		identityInput = nil
		for _, res := range results {
			if err := o.VerifyCollector(res); err != nil {
				boundErr[res] = err
				continue
			}
			identityInput = append(identityInput, res)
		}
	}
	rep.Conflicts = CheckIdentity(identityInput) // 사용자 node_id 입력의 중복/충돌을 지문으로 교차검증(§1.4)
	for _, c := range rep.Conflicts {
		o.record(rep, nil, c.Key, history.RejectIdentity,
			c.Kind+": "+c.Key+" ↔ "+strings.Join(c.Members, ", "))
	}
	byNode := map[string][]history.ReceivedSource{}
	var order []string
	mode := o.VerifyMode
	if mode == "" {
		switch {
		case o.VerifyCollector != nil:
			mode = history.VerifyModeCollectorBound
		case verifySig != nil:
			mode = history.VerifyModeKeyList
		default:
			mode = history.VerifyModeNone
		}
	}

	for _, res := range results {
		node := res.GetEnvelope().GetTargetNodeId()
		if node == "" {
			rep.OffScope++
			rep.Notes = append(rep.Notes, "no target node given — no scope anchor")
			o.record(rep, res, "", history.RejectOffScope, "no target node given — no scope anchor")
			continue
		}
		if master != nil && !master.Registered(node) {
			rep.OffScope++
			rep.Notes = append(rep.Notes, node+": not registered → routed to a registration decision (§1.4)")
			o.record(rep, res, node, history.RejectOffScope, "not registered → routed to a registration decision (§1.4)")
			continue
		}
		if o.VerifyCollector != nil {
			// ID 결합 모드: 그 collector_id에 등록된 키로만 본다. 서명이 없어도 거부한다(필수).
			if err := boundErr[res]; err != nil {
				rep.Rejected++
				rep.Notes = append(rep.Notes, node+": signature rejected — "+err.Error())
				o.record(rep, res, node, history.RejectSignature, err.Error())
				continue
			}
		} else if verifySig == nil {
			// 검증하지 않았다는 사실을 센다. 통과와 같은 자리에 두지 않는다.
			rep.Unverified++
			o.record(rep, res, node, history.RejectUnverified, "no public key to verify with — the signature was not checked")
		} else if !verifySig(res) {
			reason := "signature verification failed (§2.6)"
			if err := sign.CheckFormat(res); err != nil && !errors.Is(err, sign.ErrNoSignature) {
				reason = "signature not accepted — " + err.Error() // v1 서명인데 경계가 하나로 정해지지 않는다(필드 경로)
			}
			rep.Rejected++
			rep.Notes = append(rep.Notes, node+": "+reason+" → rejected")
			o.record(rep, res, node, history.RejectSignature, reason)
			continue
		}
		if _, ok := byNode[node]; !ok {
			order = append(order, node)
		}
		byNode[node] = append(byNode[node], o.received(res, node, mode))
		rep.Accepted++
	}

	// 노드별로 정규화 → append-only 히스토리 적재(§2.4⑥). 결정론: 같은 입력·규칙 → 같은 finding id.
	// 노드의 묶음은 중복 없는 집합이다(같은 결과 파일이 두 번 있어도 한 번). 그 같은 목록으로 정규화하고 관측 키를 만든다.
	for _, node := range order {
		snapID := snapshotPrefix + ":" + node
		sources, dups := history.NormalizeSources(byNode[node])
		rep.Duplicates += dups
		snap, ref, err := normalize.NormalizeObserved(snapID, node, rulesetVersion, store, assetPolicy,
			history.ObservationInput{Sources: sources})
		var conflict *history.SourceConflictError
		if errors.As(err, &conflict) {
			// 그 노드의 트랜잭션은 이미 롤백됐다 — 원천 결과·스냅샷·관측 어느 것도 쓰지 않았다. 거부 기록은 그 뒤에
			// 따로 남긴다(같은 트랜잭션에 쓰면 함께 사라진다). 다른 노드는 계속 적재한다.
			c := SourceConflict{Node: node, Message: conflict.Error()}
			if rerr := o.recordErr(conflict.Received, node, history.RejectSourceConflict, conflict.Error()); rerr != nil {
				c.RecordErr = rerr.Error()
			}
			rep.SourceConflicts = append(rep.SourceConflicts, c)
			continue
		}
		if err != nil {
			return rep, err
		}
		rep.Snapshots++
		rep.ExcludedByScope += snap.ExcludedByScope
		if ref.Seq != 0 {
			if rep.Observations == nil {
				rep.Observations = map[string]history.ObservationRef{}
			}
			rep.Observations[node] = ref
		}
		switch {
		case ref.Reused: // 같은 묶음·같은 조건 — 새 관측 없이 기존 관측을 돌려줬다
			rep.Reused++
		case snap.Created: // 내용이 직전과 같으면 스냅샷은 새로 안 생기고 관측 기록만 남는다
			rep.Changed++
		}
		rep.Nodes = append(rep.Nodes, node)
	}
	return rep, nil
}

// received — 받은 결과 하나를 원천 결과로. 해시는 sign.CanonicalV2(서명 필드만 뺀 수집기의 주장 전부)의 SHA-256이고
// (규칙 history.ResultHashRule), 거절 기록과 같은 값이다. v1 해시(HashV1)도 함께 들고 간다 — 업그레이드 전에 저장된
// 같은 결과의 행을 찾는 데만 쓴다. 검증 사실(받은 서명, 검증 여부·방식, 맞은 키의 지문)은 이 적재 시도의 것이다.
func (o IngestOptions) received(res *discoveryv1.CollectionResult, node, mode string) history.ReceivedSource {
	env := res.GetEnvelope()
	src := history.ReceivedSource{
		SourceResult: history.SourceResult{
			HashRule:    history.ResultHashRule,
			Hash:        fmt.Sprintf("%x", sha256.Sum256(sign.CanonicalV2(res))),
			NodeID:      node,
			CollectorID: env.GetCollectorId(),
			Result:      res,
		},
		HashV1: fmt.Sprintf("%x", sha256.Sum256(sign.Canonical(res))),
	}
	if ts := env.GetCollectedAt(); ts != nil && ts.IsValid() && !ts.AsTime().IsZero() {
		src.CollectedAt = ts.AsTime().UTC()
	}
	rc := history.Receipt{Signature: env.GetSignature(), Verification: history.VerificationVerified, VerifyMode: mode, Copies: 1}
	if mode == history.VerifyModeNone {
		rc.Verification = history.VerificationUnchecked
	} else if o.MatchKey != nil {
		if pub, ok := o.MatchKey(res); ok {
			if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pub)); err == nil {
				rc.KeyFingerprint = history.KeyFingerprint(raw)
			}
		}
	}
	src.Receipts = []history.Receipt{rc}
	return src
}

// splitAttributionDeclarations — 앱 선언을 관측 결과에서 갈라낸다.
//
// 판정은 내용으로 한다: 자산(CBOM)이 없고, 엣지가 전부 선언 표시를 달고 있으면 선언이다.
// 관측 결과는 어느 쪽이든 관측한 것을 담고 있으므로 여기 걸리지 않는다.
func splitAttributionDeclarations(in []*discoveryv1.CollectionResult) (keep, declared []*discoveryv1.CollectionResult) {
	for _, r := range in {
		edges := r.GetObservedEdges()
		if len(r.GetCbomCyclonedx()) > 0 || len(edges) == 0 {
			keep = append(keep, r)
			continue
		}
		allDeclared := true
		for _, e := range edges {
			if e.GetAppKeyKind() != declaredKind || e.GetAppKey() == "" {
				allDeclared = false
				break
			}
		}
		if !allDeclared {
			keep = append(keep, r)
			continue
		}
		declared = append(declared, r)
	}
	return keep, declared
}

// attributionsOf — 앱 선언 결과 하나의 엣지들을 선언 기록으로 옮긴다.
func attributionsOf(r *discoveryv1.CollectionResult) []history.EdgeAttribution {
	var out []history.EdgeAttribution
	for _, e := range r.GetObservedEdges() {
		out = append(out, history.EdgeAttribution{
			NodeID: e.GetSrcNodeId(), Dst: e.GetDstAddr(), AppKey: e.GetAppKey(),
		})
	}
	return out
}

// declaredKind — declaration.KindDeclared와 같은 값. 이 패키지가 declaration을 import하면
// 순환이 되므로 값을 둔다. 어긋나면 TestDeclaredKindMatches가 실패한다.
const declaredKind = "declared"

// record — 받지 않은 사실을 저장소에 남긴다. 남길 곳이 없으면 표시 없이 지나간다(v0.1.x와 같음).
//
// 남기다 실패해도 적재를 멈추지 않는다 — 기록을 못 남긴 것 때문에 관측까지 잃으면 손해가 크다.
// 대신 못 남겼다는 사실을 리포트에 적는다. 표시 없이 사라지게 두지 않는 것이 이 기록의 목적이다.
func (o IngestOptions) record(rep *IngestReport, res *discoveryv1.CollectionResult, node string, kind history.RejectionKind, reason string) {
	if err := o.recordErr(res, node, kind, reason); err != nil {
		rep.Notes = append(rep.Notes, "could not record the rejection: "+err.Error())
	}
}

// recordErr — [IngestOptions.record]의 본체. 남기지 못하면 그 오류를 돌려준다. 지문은 새 규칙(v2)으로 남기고 규칙
// 이름을 함께 적는다.
func (o IngestOptions) recordErr(res *discoveryv1.CollectionResult, node string, kind history.RejectionKind, reason string) error {
	if o.Rejections == nil {
		return nil
	}
	r := history.Rejection{NodeID: node, Kind: kind, Reason: reason}
	if res != nil {
		r.CollectorID = res.GetEnvelope().GetCollectorId()
		r.HashRule = history.ResultHashRule
		r.CanonicalHash = fmt.Sprintf("%x", sha256.Sum256(sign.CanonicalV2(res)))
	}
	return o.Rejections.AppendRejection(r)
}

// IngestCBOM — 외부 도구(CBOMkit/CipherIQ 등)가 낸 CycloneDX를 수신해 히스토리에 적재한다(SV-2·SD-7).
// ImportCBOM(서명검증→구조검증→스코프바인딩, 위임 수신 설계 §1)을 통과한 것만 CollectionResult로 감싸
// Normalize→store 한다. pqcota collector 경로(IngestResults)와 같은 뒷단을 공유 — 입력 형식만 다름.
func IngestCBOM(raw []byte, targetNodeID string, verifySig func([]byte) bool, snapshotPrefix, rulesetVersion string, store history.Store) (Disposition, error) {
	disp, env, _, spec := importCBOM(raw, targetNodeID, verifySig)
	if disp != Accepted {
		return disp, nil // Rejected(검증실패)·NeedsScopeBinding(앵커없음)은 저장하지 않는다.
	}
	res := cbomResult(raw, env, spec)
	snapID := snapshotPrefix + ":" + targetNodeID
	// 원천 결과는 감싼 결과다. 봉투가 결정적이라(수집기 ID·수집 시각 없음) 같은 CBOM은 같은 해시다.
	mode := history.VerifyModeNone
	if verifySig != nil {
		mode = history.VerifyModeKeyList
	}
	src := IngestOptions{}.received(res, targetNodeID, mode)
	if _, _, err := normalize.NormalizeObserved(snapID, targetNodeID, rulesetVersion, store, nil,
		history.ObservationInput{Sources: []history.ReceivedSource{src}}); err != nil {
		return disp, err
	}
	return Accepted, nil
}

// cbomResult — 검증을 통과한 CBOM을 정규화 입력으로 감싼다.
//
// 판은 검증이 본문에서 읽은 값이다(ValidateCBOM이 1.6·1.7만 통과시킨다). 예전에는 1.7 입력도 "1.6"으로 적었다.
//
// cbom_cyclonedx와 raw_capture에 받은 바이트를 그대로 싣는다. 스냅샷에 남는 것은 정규화가 만든 finding·엣지·완전성이지만,
// v0.21.0부터 이 결과 자체가 원천 결과(pqcota_source_results)로 보관되므로 받은 CBOM도 바이트 그대로 남는다
// (`pqcota-inventory -source-result … -part cbom`으로 꺼낸다). 소스 근거로 저장하는 경로(pqcota-cbom-ingest
// --source-evidence)는 따로 원문을 두고 pqcota-source-evidence --input으로 꺼낸다.
func cbomResult(raw []byte, env *commonv1.Envelope, specVersion string) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{
		Envelope:             env, // ARTIFACT Envelope(SV-2)
		CbomCyclonedx:        raw,
		CyclonedxSpecVersion: specVersion,
		RawCapture:           raw,
		RawFormat:            "external-cbom/cyclonedx",
	}
}
