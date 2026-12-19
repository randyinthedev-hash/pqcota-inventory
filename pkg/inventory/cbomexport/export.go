// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

// Package cbomexport — 저장된 스냅샷 하나를 CycloneDX 1.6 문서로 옮긴다(계획 2026-12-17-cbom-export §4·§9, 2단계).
//
// 원칙은 셋이다.
//   - **관측한 것만 싣는다.** 판을 모르면 version을 넣지 않고, 이름을 모르는 finding은 지어 부르지 않고 세어서
//     알린다. 판정(pqc_readiness 등)은 표준 필드로 옮기지 않고 pqcota: 속성에만 둔다.
//   - **관계는 수집기가 직접 관측한 것만 만든다.** 앱 → 라이브러리(dependsOn)는 finding의 app_keys(그 앱의
//     프로세스가 그 라이브러리를 올린 것을 수집기가 봤다)에서만, 라이브러리 → 알고리즘(provides)은 CNG가 열거한
//     알고리즘에서만, 앱 → 통신 기록(dependsOn)은 그 기록의 app_key(그 연결의 소켓을 그 앱이 쥐고 있었다)에서만
//     만든다. 앱 키가 같다는 것만으로 알고리즘 사용 관계나 「그 연결이 그 라이브러리를 썼다」는 관계를 만들지 않는다.
//   - **시각을 섞지 않는다.** metadata.timestamp는 내보낸 시각이다. 스냅샷을 저장한 시각(적재)과 원천 결과의
//     원래 관측 시각은 pqcota: 속성으로 따로 싣는다.
//
// 같은 입력과 같은 내보낸 시각이면 같은 바이트다(정렬된 순서로만 쓴다).
package cbomexport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/posture"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// SpecVersion — 내보내는 CycloneDX 판. provides 관계가 1.6에 들어왔다.
const SpecVersion = "1.6"

// Selection — 대상을 어떻게 골랐나. 문서에 그대로 싣는다.
const (
	SelectedCurrent = "current" // 노드만 주어 그 노드의 현재 스냅샷
	SelectedNamed   = "named"   // 노드와 스냅샷 id를 함께 주었다
)

// ObservationSource — 이 스냅샷을 가리키는 관측 하나와 그 원천 결과(Result 없이).
type ObservationSource struct {
	Observation history.Observation
	Sources     []history.SourceResult
}

// Input — 문서 하나를 만드는 데 드는 것 전부.
type Input struct {
	Snapshot     *history.Snapshot
	Selection    string
	Observations []ObservationSource // 이 스냅샷을 가리키는 관측(seq 순). 없을 수 있다
	ToolVersion  string              // pqcota-inventory의 판(릴리스가 아니면 그렇게 적힌 문자열)
	ExportedAt   time.Time
}

// Summary — 표준 오류에 한 줄로 내는 수.
type Summary struct {
	Libraries, Applications, Algorithms int
	SkippedFindings                     int // 이름을 지니지 않은 finding(런타임 미식별). 문서에 싣지 않았다
	Edges                               int // protocol 자산으로 실은 통신 기록
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type occurrence struct {
	Location string `json:"location"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences,omitempty"`
}

type algorithmProperties struct {
	Primitive string `json:"primitive,omitempty"`
}

type cipherSuite struct {
	Name string `json:"name"`
}

// protocolProperties — 통신 기록의 프로토콜. version은 관측하지 않으므로 늘 비어 있고 싣지 않는다.
type protocolProperties struct {
	Type         string        `json:"type"`
	CipherSuites []cipherSuite `json:"cipherSuites,omitempty"`
}

type cryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *algorithmProperties `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *protocolProperties  `json:"protocolProperties,omitempty"`
}

type component struct {
	Type             string            `json:"type"`
	BomRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	CryptoProperties *cryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *evidence         `json:"evidence,omitempty"`
	Properties       []property        `json:"properties,omitempty"`
}

type tool struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type metadata struct {
	Timestamp  string            `json:"timestamp"`
	Tools      map[string][]tool `json:"tools"`
	Properties []property        `json:"properties"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
	Provides  []string `json:"provides,omitempty"`
}

type document struct {
	BomFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     metadata     `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies,omitempty"`
}

// 문서에 함께 싣는 설명. 읽는 사람이 속성만 보고 잘못 읽지 않게 한다.
const (
	noteTimes        = "metadata.timestamp is when this document was exported. pqcota:snapshot.stored_at is when this snapshot was first stored (a load time). Original observation times are on each pqcota:source_result."
	noteApplications = "An application component stands for an app key, not a process: several processes can share one key. Its dependsOn lists the libraries the collector saw that application's processes load, and the connection records whose socket the collector found held by that application."
	noteRelations    = "Relations are only those a collector observed directly. No algorithm-use relation is made from matching app keys, and no connection record is related to a library."
	noteExcluded     = "Findings excluded from management by the asset scope policy are counted, not listed. Exclusion is not absence."
	noteEdges        = "Each observed communication record of this node is a protocol asset. The node that observed it is always this node; pqcota:edge.role says whether it opened the connection (client) or accepted it (server). When both nodes observe the same connection, each keeps its own record, so client and server records are not a count of connections. Records of one connection can also be split when the application was identified for some connections and not others."
	noteEdgeNoApp    = "the application was not identified (this does not mean there is none)"
	noteSkipped      = "Findings whose runtime was not identified keep no component name and are not listed. Write out their source result with pqcota-inventory -source-result."
	noteNoSource     = "loaded before v0.21.0: no source record"
)

// Build — 문서를 만든다.
func Build(in Input) ([]byte, Summary, error) {
	s := in.Snapshot
	if s == nil {
		return nil, Summary{}, fmt.Errorf("no snapshot")
	}
	var sum Summary

	var comps []component
	var deps []dependency
	apps := map[string][]string{} // app key → 그 앱의 라이브러리·통신 기록 bom-ref들
	algs := map[string]component{}
	findings := append([]*discoveryv1.Finding(nil), s.Findings...)
	sort.SliceStable(findings, func(i, j int) bool { return findings[i].GetId() < findings[j].GetId() })
	for _, f := range findings {
		c, ok := libraryComponent(f)
		if !ok {
			sum.SkippedFindings++
			continue
		}
		comps = append(comps, c)
		sum.Libraries++
		for _, k := range f.GetAppKeys() {
			if k != "" {
				apps[k] = append(apps[k], c.BomRef)
			}
		}
		if cng := f.GetCng(); cng != nil {
			var provides []string
			for _, a := range findingAlgorithms(f.GetId(), cng.GetAlgorithms()) {
				algs[a.BomRef] = a
				provides = append(provides, a.BomRef)
			}
			if len(provides) > 0 {
				deps = append(deps, dependency{Ref: c.BomRef, Provides: uniqSorted(provides)})
			}
		}
	}
	for _, e := range snapshotEdges(s.Edges) {
		c := edgeComponent(e)
		comps = append(comps, c)
		sum.Edges++
		if k := e.GetAppKey(); k != "" {
			apps[k] = append(apps[k], c.BomRef)
		}
	}
	for _, k := range sortedKeys(apps) {
		ref := "application:" + k
		comps = append(comps, component{Type: "application", BomRef: ref, Name: k,
			Properties: []property{{"pqcota:app_key", k}}})
		deps = append(deps, dependency{Ref: ref, DependsOn: uniqSorted(apps[k])})
		sum.Applications++
	}
	for _, ref := range sortedKeys(algs) {
		comps = append(comps, algs[ref])
		sum.Algorithms++
	}
	sort.SliceStable(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })

	doc := document{
		BomFormat:   "CycloneDX",
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata: metadata{
			Timestamp:  in.ExportedAt.UTC().Format(time.RFC3339),
			Tools:      map[string][]tool{"components": {{Type: "application", Name: "pqcota-inventory", Version: in.ToolVersion}}},
			Properties: metaProperties(in, sum),
		},
		Components:   comps,
		Dependencies: deps,
	}
	if doc.Components == nil {
		doc.Components = []component{}
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, sum, err
	}
	return append(b, '\n'), sum, nil
}

func metaProperties(in Input, sum Summary) []property {
	s := in.Snapshot
	p := []property{
		{"pqcota:node", s.NodeID},
		{"pqcota:snapshot.id", s.ID},
		{"pqcota:snapshot.selection", in.Selection},
		{"pqcota:snapshot.stored_at", ts(s.CreatedAt)},
		{"pqcota:snapshot.ruleset_version", s.RulesetVersion},
		{"pqcota:snapshot.content_fingerprint", history.ContentHashV1(s)},
		// v2(v0.29.0): 이력이 접는 기준. 규칙 이름은 pqcota-snapshot-content/v2다. 위의 v1은 호환과 참조용으로 둔다.
		{"pqcota:snapshot.content_fingerprint_v2", history.ContentHashV2(s)},
	}
	if c := s.Completeness; c != nil {
		if v := layers(c.GetLayersCovered()); v != "" {
			p = append(p, property{"pqcota:completeness.layers_covered", v})
		}
		if v := layers(c.GetLayersMissing()); v != "" {
			p = append(p, property{"pqcota:completeness.layers_missing", v})
		}
		if c.GetNote() != "" {
			p = append(p, property{"pqcota:completeness.note", c.GetNote()})
		}
	}
	p = append(p, property{"pqcota:excluded_by_scope", fmt.Sprint(s.ExcludedByScope)})
	if s.ExcludedByScope > 0 {
		p = append(p, property{"pqcota:excluded_by_scope.note", noteExcluded})
	}
	if sum.SkippedFindings > 0 {
		p = append(p, property{"pqcota:findings_not_listed", fmt.Sprint(sum.SkippedFindings)},
			property{"pqcota:findings_not_listed.note", noteSkipped})
	}
	p = append(p, property{"pqcota:edges_exported", fmt.Sprint(sum.Edges)})
	if sum.Edges > 0 {
		p = append(p, property{"pqcota:edges_exported.note", noteEdges})
	}
	for _, o := range in.Observations {
		ob := o.Observation
		line := fmt.Sprintf("seq=%d; loaded=%s", ob.Seq, ts(ob.LoadedAt))
		if ob.ObservationKey == "" {
			line += "; " + noteNoSource
		} else {
			line += fmt.Sprintf("; sources=%d", len(o.Sources))
		}
		if ob.ReprocessOf != 0 {
			line += fmt.Sprintf("; reprocessing of %d", ob.ReprocessOf)
		}
		p = append(p, property{"pqcota:observation", line})
		for _, sr := range o.Sources {
			collector := sr.CollectorID
			if collector == "" {
				collector = "(not stated)"
			}
			collected := "(not stated)"
			if !sr.CollectedAt.IsZero() {
				collected = ts(sr.CollectedAt)
			}
			p = append(p, property{"pqcota:source_result",
				fmt.Sprintf("%s:%s; observation=%d; collector=%s; collected=%s", sr.HashRule, sr.Hash, ob.Seq, collector, collected)})
		}
	}
	if len(in.Observations) == 0 {
		p = append(p, property{"pqcota:observation", "none found for this snapshot"})
	}
	p = append(p,
		property{"pqcota:note.times", noteTimes},
		property{"pqcota:note.relations", noteRelations})
	if sum.Applications > 0 {
		p = append(p, property{"pqcota:note.applications", noteApplications})
	}
	return p
}

// libraryComponent — finding 하나를 라이브러리 컴포넌트로. 런타임을 모르는 finding은 이름이 없어 만들지 않는다.
func libraryComponent(f *discoveryv1.Finding) (component, bool) {
	c := component{Type: "library", BomRef: "finding:" + f.GetId()}
	var p []property
	switch {
	case f.GetOpenssl() != nil:
		o := f.GetOpenssl()
		if o.GetLib() == "" {
			return c, false
		}
		c.Name, c.Version = o.GetLib(), o.GetVersion()
		p = append(p, property{"pqcota:crypto_runtime", "openssl"})
		p = appendNZ(p, "pqcota:openssl.fork", o.GetFork())
		p = appendNZ(p, "pqcota:openssl.binding_mode", enumName(o.GetBindingMode().String(), "OPENSSL_BINDING_MODE_"))
		p = appendNZ(p, "pqcota:openssl.path", o.GetPath())
		if o.GetPath() != "" {
			c.Evidence = &evidence{Occurrences: []occurrence{{Location: o.GetPath()}}}
		}
	case f.GetJca() != nil:
		j := f.GetJca()
		c.Name = "jca-provider-chain"
		p = append(p, property{"pqcota:crypto_runtime", "jca"})
		p = appendNZ(p, "pqcota:jca.jdk_vendor", j.GetJdkVendor())
		p = appendNZ(p, "pqcota:jca.jdk_version", j.GetJdkVersion())
		p = appendNZ(p, "pqcota:jca.provider_set", strings.Join(j.GetProviderSet(), ","))
		p = appendNZ(p, "pqcota:jca.registration_mode", enumName(j.GetRegistrationMode().String(), "JCA_REGISTRATION_MODE_"))
		p = appendNZ(p, "pqcota:jca.app_key_kind", j.GetAppKeyKind())
		p = appendNZ(p, "pqcota:jca.observation_scope", j.GetObservationScope())
		if ps := j.GetProviders(); len(ps) > 0 {
			p = append(p, property{"pqcota:jca.providers", mustJSON(jcaProvidersJSON(ps))})
		}
		p = appendNZ(p, "pqcota:jca.providers_summary", j.GetProvidersSummary())
		for _, in := range j.GetInstances() {
			p = append(p, property{"pqcota:jca.instance", fmt.Sprintf("variant=%s; jvms=%d; chain_observed=%t; providers=%s",
				in.GetVariantKey(), in.GetCount(), in.GetChainObserved(), strings.Join(in.GetProviderSet(), ","))})
			// pqcota#12: 같은 변형의 두 JDK 출처와 프로바이더 구조. 옛 수집기의 변형(새 칸이 모두 비었다)에는 내지 않는다.
			if in.GetJdkRuntime() != nil || in.GetJdkRelease() != nil || len(in.GetProviders()) > 0 {
				p = append(p, property{"pqcota:jca.instance.detail", mustJSON(instanceDetailJSON(in))})
			}
		}
	case f.GetCng() != nil:
		c.Name = "windows-cng"
		p = append(p, property{"pqcota:crypto_runtime", "win-cng"})
		p = appendNZ(p, "pqcota:cng.provider_set", strings.Join(f.GetCng().GetProviderSet(), ","))
	default:
		return c, false
	}
	p = append(p, property{"pqcota:finding_id", f.GetId()})
	p = appendNZ(p, "pqcota:detection_method", enumName(f.GetDetectionMethod().String(), "DETECTION_METHOD_"))
	p = appendNZ(p, "pqcota:evidence_strength", enumName(f.GetEvidenceStrength().String(), "EVIDENCE_STRENGTH_"))
	p = appendNZ(p, "pqcota:algorithm", f.GetAlgorithm())
	// 판정은 관측이 아니다 — 표준 필드로 옮기지 않는다.
	p = appendNZ(p, "pqcota:pqc_readiness", f.GetPqcReadiness())
	p = appendNZ(p, "pqcota:fips_validation", f.GetFipsValidation())
	p = appendNZ(p, "pqcota:remediation_class", f.GetRemediationClass())
	c.Properties = p
	return c, true
}

// findingAlgorithms — finding 하나가 열거한 알고리즘을 컴포넌트로. **finding마다 따로** 만든다. 이름만으로
// 노드 전체에서 합치면 다른 finding이 같은 이름에 붙인 종류·provider가 사라진다. 한 finding 안에서는 이름·종류·
// provider 목록이 모두 같은 항목만 합친다. 순서는 bom-ref 순이라 입력 순서와 무관하다.
func findingAlgorithms(findingID string, in []*discoveryv1.CngAlgorithm) []component {
	byRef := map[string]component{}
	for _, a := range in {
		if a.GetName() == "" {
			continue
		}
		ref := algorithmRef(findingID, a)
		if _, seen := byRef[ref]; !seen {
			byRef[ref] = algorithmComponent(ref, a)
		}
	}
	out := make([]component, 0, len(byRef))
	for _, ref := range sortedKeys(byRef) {
		out = append(out, byRef[ref])
	}
	return out
}

// algorithmRef — 알고리즘 컴포넌트의 bom-ref. finding id·이름·종류·provider 목록을 JSON 배열로 직렬화해(경계가
// 보존된다. 「A#2」라는 이름이나 쉼표가 든 provider도 다른 값과 섞이지 않는다) SHA-256을 취한다. 표시 이름은
// 컴포넌트의 name에 수집값 그대로 둔다.
func algorithmRef(findingID string, a *discoveryv1.CngAlgorithm) string {
	providers := a.GetProviders()
	if providers == nil {
		providers = []string{}
	}
	b, err := json.Marshal([]any{findingID, a.GetName(), a.GetClass(), providers})
	if err != nil {
		panic(err) // 문자열만 담으므로 실패하지 않는다
	}
	sum := sha256.Sum256(b)
	return "algorithm:" + hex.EncodeToString(sum[:])
}

// algorithmComponent — CNG가 열거한 알고리즘. 이름은 CNG가 부른 그대로다.
func algorithmComponent(ref string, a *discoveryv1.CngAlgorithm) component {
	cp := &cryptoProperties{AssetType: "algorithm"}
	if prim := cngPrimitive[a.GetClass()]; prim != "" {
		cp.AlgorithmProperties = &algorithmProperties{Primitive: prim}
	}
	var p []property
	p = appendNZ(p, "pqcota:cng.class", a.GetClass())
	p = appendNZ(p, "pqcota:cng.providers", strings.Join(a.GetProviders(), ","))
	return component{Type: "cryptographic-asset", BomRef: ref, Name: a.GetName(), CryptoProperties: cp, Properties: p}
}

// cngPrimitive — CNG 종류에서 CycloneDX primitive로. 뜻이 한 가지로 정해지는 것만 옮긴다. cipher는 블록인지
// 스트림인지, rng는 결정론적 난수 생성기(drbg)인지 CNG 종류만으로 알 수 없어 옮기지 않는다. 원래 종류는
// pqcota:cng.class에 그대로 남는다.
var cngPrimitive = map[string]string{
	"hash":                  "hash",
	"signature":             "signature",
	"secret-agreement":      "key-agree",
	"asymmetric-encryption": "pke",
	"key-derivation":        "kdf",
}

// snapshotEdges — 스냅샷의 통신 기록을 bom-ref 순으로. 정규화가 같은 동일성(normalize.EdgeIdentity)의 기록을
// 이미 하나로 합치지만, 그 전에 저장된 스냅샷에 같은 동일성이 둘 남아 있으면 정규화와 같은 규칙으로 합친다
// (관측 수를 더하고 처음·마지막 시각을 넓힌다). 입력을 바꾸지 않는다.
func snapshotEdges(in []*discoveryv1.ObservedEdge) []*discoveryv1.ObservedEdge {
	byRef := map[string]*discoveryv1.ObservedEdge{}
	for _, e := range in {
		ref := edgeRef(e)
		into, seen := byRef[ref]
		if !seen {
			byRef[ref] = proto.Clone(e).(*discoveryv1.ObservedEdge)
			continue
		}
		into.ObservedCount += e.GetObservedCount()
		if f := e.GetFirstSeen(); f != nil && (into.GetFirstSeen() == nil || f.AsTime().Before(into.GetFirstSeen().AsTime())) {
			into.FirstSeen = f
		}
		if l := e.GetLastSeen(); l != nil && (into.GetLastSeen() == nil || l.AsTime().After(into.GetLastSeen().AsTime())) {
			into.LastSeen = l
		}
	}
	out := make([]*discoveryv1.ObservedEdge, 0, len(byRef))
	for _, ref := range sortedKeys(byRef) {
		out = append(out, byRef[ref])
	}
	return out
}

// edgeRef — 통신 기록의 bom-ref. normalize.EdgeIdentity와 같은 필드(관측 수와 시각을 뺀 안정 필드 전부)를 같은
// 순서로 JSON 배열에 담아(경계가 보존된다) SHA-256을 취한다. 인벤토리가 따로 두는 두 기록(협상 그룹·cipher·
// 탐지 방법·앱 키 종류만 달라도)은 문서에서도 둘이다.
func edgeRef(e *discoveryv1.ObservedEdge) string {
	b, err := json.Marshal([]any{
		e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), e.GetPort(),
		e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
		e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind(),
	})
	if err != nil {
		panic(err) // 문자열과 정수만 담으므로 실패하지 않는다
	}
	sum := sha256.Sum256(b)
	return "edge:" + hex.EncodeToString(sum[:])
}

// edgeComponent — 통신 기록 하나를 protocol 자산으로. 저장된 값만 옮긴다. 역할과 포트는 따로 보존한다(옛 기록은
// 역할이 없어도 포트가 있다). 비어 있는 값(상대, 포트 0, cipher, 협상 그룹, 시각, 앱)은 지어 넣지 않고 뺀다.
func edgeComponent(e *discoveryv1.ObservedEdge) component {
	pr := enumName(e.GetProtocol().String(), "NETWORK_PROTOCOL_")
	pp := &protocolProperties{Type: protocolType[pr]}
	if pp.Type == "" {
		pp.Type = "unknown"
	}
	if e.GetCipher() != "" {
		pp.CipherSuites = []cipherSuite{{Name: e.GetCipher()}}
	}
	role := enumName(e.GetRole().String(), "EDGE_ROLE_")
	if role == "" {
		role = "unconfirmed"
	}
	peer := e.GetDstNodeId()
	if peer == "" {
		peer = e.GetDstAddr()
	}
	label := pr
	if label == "" {
		label = "unknown protocol"
	}
	name := fmt.Sprintf("%s %s record: %s", label, role, e.GetSrcNodeId())
	if peer != "" {
		name += " / " + peer
	}
	if e.GetPort() != 0 {
		name += fmt.Sprintf(" port %d", e.GetPort())
	}

	var p []property
	p = appendNZ(p, "pqcota:edge.observer", e.GetSrcNodeId())
	p = append(p, property{"pqcota:edge.role", role})
	p = appendNZ(p, "pqcota:edge.peer_node", e.GetDstNodeId())
	p = appendNZ(p, "pqcota:edge.peer_address", e.GetDstAddr())
	if e.GetPort() != 0 {
		p = append(p, property{"pqcota:edge.port", fmt.Sprint(e.GetPort())})
	}
	p = appendNZ(p, "pqcota:edge.protocol", pr)
	p = appendNZ(p, "pqcota:negotiated_group", e.GetNegotiatedGroup())
	// 등급은 협상 그룹에서 매긴 파생값이다 — 표준 필드로 옮기지 않는다.
	p = appendNZ(p, "pqcota:quantum_posture", postureName(posture.Classify(e.GetNegotiatedGroup(), e.GetCipher())))
	p = appendNZ(p, "pqcota:detection_method", enumName(e.GetDetectionMethod().String(), "DETECTION_METHOD_"))
	if e.GetObservedCount() != 0 {
		p = append(p, property{"pqcota:edge.observed_count", fmt.Sprint(e.GetObservedCount())})
	}
	if f := e.GetFirstSeen(); f != nil {
		p = append(p, property{"pqcota:edge.first_seen", ts(f.AsTime())})
	}
	if l := e.GetLastSeen(); l != nil {
		p = append(p, property{"pqcota:edge.last_seen", ts(l.AsTime())})
	}
	if e.GetAppKey() != "" {
		p = append(p, property{"pqcota:app_key", e.GetAppKey()})
		p = appendNZ(p, "pqcota:app_key_kind", e.GetAppKeyKind())
	} else {
		p = append(p, property{"pqcota:app_key.note", noteEdgeNoApp})
	}
	return component{Type: "cryptographic-asset", BomRef: edgeRef(e), Name: name,
		CryptoProperties: &cryptoProperties{AssetType: "protocol", ProtocolProperties: pp}, Properties: p}
}

// protocolType — 계약의 프로토콜에서 CycloneDX 1.6 protocolProperties.type으로. QUIC는 1.6 목록에 없어 other이고,
// 원래 값은 pqcota:edge.protocol에 남는다. 불명은 unknown이다.
var protocolType = map[string]string{"tls": "tls", "ssh": "ssh", "quic": "other"}

func postureName(p discoveryv1.QuantumPosture) string {
	switch p {
	case discoveryv1.QuantumPosture_QUANTUM_POSTURE_PQC_HYBRID:
		return "pqc-hybrid"
	case discoveryv1.QuantumPosture_QUANTUM_POSTURE_CLASSICAL:
		return "classical"
	default:
		return "unknown"
	}
}

func layers(ls []commonv1.CollectionLayer) string {
	var out []string
	for _, l := range ls {
		out = append(out, enumName(l.String(), "COLLECTION_LAYER_"))
	}
	return strings.Join(out, ",")
}

func enumName(s, prefix string) string {
	s = strings.ToLower(strings.TrimPrefix(s, prefix))
	if s == "unspecified" {
		return ""
	}
	return s
}

func appendNZ(p []property, name, value string) []property {
	if value == "" {
		return p
	}
	return append(p, property{name, value})
}

func ts(t time.Time) string {
	if t.IsZero() {
		return "(not stated)"
	}
	return t.UTC().Format(time.RFC3339)
}

func uniqSorted(ss []string) []string {
	m := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !m[s] {
			m[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ── pqcota#12 JSON 속성 ─────────────────────────────────────────────────────────────
// 필드 이름은 수집기가 `pqcota:jca.instances`에 쓰는 것과 같다(계약 README의 속성 표).

type jdkJSON struct {
	Vendor         string `json:"vendor"`
	VendorVersion  string `json:"vendorVersion"`
	Version        string `json:"version"`
	RuntimeVersion string `json:"runtimeVersion"`
}

type providerJSON struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	VersionMethod string   `json:"versionMethod"`
	ClassName     string   `json:"className"`
	ServicesSeen  bool     `json:"servicesSeen"`
	PqcServices   []string `json:"pqcServices"`
}

func jdkOf(j *discoveryv1.JdkIdentity) *jdkJSON {
	if j == nil {
		return nil
	}
	return &jdkJSON{j.GetVendor(), j.GetVendorVersion(), j.GetVersion(), j.GetRuntimeVersion()}
}

func jcaProvidersJSON(ps []*discoveryv1.JcaProvider) []providerJSON {
	out := make([]providerJSON, 0, len(ps))
	for _, x := range ps {
		m := ""
		switch x.GetVersionMethod() {
		case discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR:
			m = "str"
		case discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_DOUBLE:
			m = "double"
		}
		svc := x.GetPqcServices()
		if svc == nil {
			svc = []string{}
		}
		out = append(out, providerJSON{x.GetName(), x.GetVersion(), m, x.GetClassName(), x.GetServicesSeen(), svc})
	}
	return out
}

func instanceDetailJSON(in *discoveryv1.JcaInstance) any {
	mm := in.GetJdkMismatch()
	if mm == nil {
		mm = []string{}
	}
	return struct {
		VariantKey  string         `json:"variantKey"`
		JdkRuntime  *jdkJSON       `json:"jdkRuntime"`
		JdkRelease  *jdkJSON       `json:"jdkRelease"`
		JdkMismatch []string       `json:"jdkMismatch"`
		Providers   []providerJSON `json:"providers"`
	}{in.GetVariantKey(), jdkOf(in.GetJdkRuntime()), jdkOf(in.GetJdkRelease()), mm, jcaProvidersJSON(in.GetProviders())}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // 위 타입은 늘 직렬화된다
	}
	return string(b)
}
