// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

// 내용 지문 v2(계획 2026-12-18-pipe-separator §4.2, 2026-12-20-jca-versions §3.5)의 시험. 내부 시험이다 — 되읽기는
// 해시하기 전의 바이트(contentBytesV2)를 봐야 한다.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand"
	"sort"
	"strconv"
	"strings"
	"testing"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"google.golang.org/protobuf/proto"
)

// 경계를 옮기려 드는 값들. 구분자(`|`·`,`·NUL·줄바꿈)와 v2 자신의 표지(`;`·`:`·숫자)를 섞었다.
var nasty = []string{"", "a", "a|", "|a", "x,y", "\x00", "a\x00b", "\n", "3;", "1:", "0;", "12:ab", "é", "nginx", "/usr/sbin/nginx", "exe-path", "|"}

func pick(r *rand.Rand) string { return nasty[r.Intn(len(nasty))] }

func pickN(r *rand.Rand, max int) []string {
	n := r.Intn(max + 1)
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, pick(r))
	}
	return out
}

func randJdk(r *rand.Rand) *discoveryv1.JdkIdentity {
	if r.Intn(3) == 0 {
		return nil
	}
	return &discoveryv1.JdkIdentity{Vendor: pick(r), VendorVersion: pick(r), Version: pick(r), RuntimeVersion: pick(r)}
}

func randProviders(r *rand.Rand) []*discoveryv1.JcaProvider {
	var out []*discoveryv1.JcaProvider
	for i := r.Intn(3); i > 0; i-- {
		svc := pickN(r, 2)
		sort.Strings(svc)
		out = append(out, &discoveryv1.JcaProvider{Name: pick(r), Version: pick(r),
			VersionMethod: discoveryv1.JcaVersionMethod(r.Intn(3)), ClassName: pick(r), ServicesSeen: r.Intn(2) == 0, PqcServices: svc})
	}
	return out
}

func randFinding(r *rand.Rand) *discoveryv1.Finding {
	f := &discoveryv1.Finding{Id: pick(r), CryptoRuntime: commonv1.CryptoRuntime(r.Intn(4)), UsageContext: commonv1.UsageContext(r.Intn(3)),
		DetectionMethod: commonv1.DetectionMethod(r.Intn(3)), EvidenceStrength: commonv1.EvidenceStrength(r.Intn(3)),
		Algorithm: pick(r), PqcReadiness: pick(r), FipsValidation: pick(r), RemediationClass: pick(r), AppKeys: pickN(r, 3)}
	switch r.Intn(4) {
	case 0:
		f.RuntimeAxes = &discoveryv1.Finding_Openssl{Openssl: &discoveryv1.OpensslAxes{Lib: pick(r), Fork: pick(r), Version: pick(r),
			BindingMode: commonv1.OpensslBindingMode(r.Intn(3))}}
	case 1:
		j := &discoveryv1.JcaAxes{JdkVendor: pick(r), JdkVersion: pick(r), ProviderSet: pickN(r, 3),
			RegistrationMode: commonv1.JcaRegistrationMode(r.Intn(3)), AppKeyKind: pick(r), ObservationScope: pick(r),
			Providers: randProviders(r), ProvidersSummary: pick(r)}
		for i := r.Intn(3); i > 0; i-- {
			in := &discoveryv1.JcaInstance{VariantKey: pick(r), JavaHome: pick(r), SecurityPropertiesSet: r.Intn(2) == 0,
				SecurityProperties: pick(r), ChainObserved: r.Intn(2) == 0, ProviderSet: pickN(r, 2),
				RegistrationMode: commonv1.JcaRegistrationMode(r.Intn(3)), PqcReadiness: pick(r), FipsValidation: pick(r),
				Count: uint32(r.Intn(5)), JdkRuntime: randJdk(r), JdkRelease: randJdk(r), JdkMismatch: pickN(r, 2), Providers: randProviders(r)}
			for k := r.Intn(3); k > 0; k-- {
				in.ModeCounts = append(in.ModeCounts, &discoveryv1.JcaModeCount{Mode: commonv1.JcaRegistrationMode(r.Intn(3)), Count: uint32(r.Intn(4))})
			}
			j.Instances = append(j.Instances, in)
		}
		f.RuntimeAxes = &discoveryv1.Finding_Jca{Jca: j}
	case 2:
		c := &discoveryv1.CngAxes{ProviderSet: pickN(r, 3)}
		for i := r.Intn(3); i > 0; i-- {
			c.Algorithms = append(c.Algorithms, &discoveryv1.CngAlgorithm{Name: pick(r), Class: pick(r), Providers: pickN(r, 2)})
		}
		f.RuntimeAxes = &discoveryv1.Finding_Cng{Cng: c}
	}
	return f
}

func randEdge(r *rand.Rand) *discoveryv1.ObservedEdge {
	return &discoveryv1.ObservedEdge{SrcNodeId: pick(r), DstNodeId: pick(r), DstAddr: pick(r), Port: uint32(r.Intn(3) * 443),
		Protocol: discoveryv1.NetworkProtocol(r.Intn(3)), Role: discoveryv1.EdgeRole(r.Intn(3)),
		DetectionMethod: commonv1.DetectionMethod(r.Intn(3)), NegotiatedGroup: pick(r), Cipher: pick(r), AppKey: pick(r), AppKeyKind: pick(r),
		ObservedCount: uint64(r.Intn(9))}
}

func randSnapshot(r *rand.Rand) *Snapshot {
	s := &Snapshot{ID: "s", NodeID: pick(r), RulesetVersion: pick(r), ExcludedByScope: r.Intn(4)}
	for i := r.Intn(4); i > 0; i-- {
		s.Findings = append(s.Findings, randFinding(r))
	}
	for i := r.Intn(4); i > 0; i-- {
		s.Edges = append(s.Edges, randEdge(r))
	}
	if r.Intn(3) > 0 {
		s.Completeness = &commonv1.Completeness{Note: pick(r)}
		for i := r.Intn(3); i > 0; i-- {
			s.Completeness.LayersCovered = append(s.Completeness.LayersCovered, commonv1.CollectionLayer(r.Intn(4)))
		}
		for i := r.Intn(3); i > 0; i-- {
			s.Completeness.LayersMissing = append(s.Completeness.LayersMissing, commonv1.CollectionLayer(r.Intn(4)))
		}
	}
	return s
}

// ── 되읽기(P5) ──────────────────────────────────────────────────────────────

// readList — v2list의 역. 칸 목록과 나머지 바이트를 돌려준다.
func readList(b []byte) ([]string, []byte, error) {
	i := bytes.IndexByte(b, ';')
	if i < 0 {
		return nil, nil, fmt.Errorf("칸 수 없음")
	}
	n, err := strconv.Atoi(string(b[:i]))
	if err != nil {
		return nil, nil, err
	}
	b = b[i+1:]
	out := make([]string, 0, n)
	for k := 0; k < n; k++ {
		j := bytes.IndexByte(b, ':')
		if j < 0 {
			return nil, nil, fmt.Errorf("길이 없음")
		}
		l, err := strconv.Atoi(string(b[:j]))
		if err != nil || l < 0 || j+1+l > len(b) {
			return nil, nil, fmt.Errorf("길이 틀림")
		}
		out = append(out, string(b[j+1:j+1+l]))
		b = b[j+1+l:]
	}
	return out, b, nil
}

func mustList(t *testing.T, s string) []string {
	t.Helper()
	l, rest, err := readList([]byte(s))
	if err != nil || len(rest) != 0 {
		t.Fatalf("목록을 되읽지 못했다: %q %v", s, err)
	}
	return l
}

func enumOf(t *testing.T, m map[string]int32, s string) int32 {
	t.Helper()
	v, ok := m[s]
	if !ok {
		t.Fatalf("열거값 %q 없음", s)
	}
	return v
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func decodeJdk(t *testing.T, s string) *discoveryv1.JdkIdentity {
	l := mustList(t, s)
	if len(l) == 0 {
		return nil
	}
	return &discoveryv1.JdkIdentity{Vendor: l[0], VendorVersion: l[1], Version: l[2], RuntimeVersion: l[3]}
}

func decodeProviders(t *testing.T, s string) []*discoveryv1.JcaProvider {
	var out []*discoveryv1.JcaProvider
	for _, p := range mustList(t, s) {
		l := mustList(t, p)
		out = append(out, &discoveryv1.JcaProvider{Name: l[0], Version: l[1],
			VersionMethod: discoveryv1.JcaVersionMethod(enumOf(t, discoveryv1.JcaVersionMethod_value, l[2])),
			ClassName:     l[3], ServicesSeen: l[4] == "1", PqcServices: nilIfEmpty(mustList(t, l[5]))})
	}
	return out
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// decodeV2 — v2 바이트에서 스냅샷을 다시 만든다. 원래 스냅샷의 정준형(canonV2)과 같아야 한다.
func decodeV2(t *testing.T, b []byte) *Snapshot {
	t.Helper()
	s := &Snapshot{}
	var f *discoveryv1.Finding
	for len(b) > 0 {
		l, rest, err := readList(b)
		if err != nil || len(rest) == 0 || rest[0] != '\n' {
			t.Fatalf("줄을 되읽지 못했다: %v", err)
		}
		b = rest[1:]
		switch l[0] {
		case "V":
		case "R":
			s.RulesetVersion = l[1]
		case "X":
			s.ExcludedByScope = atoi(t, l[1])
		case "F":
			f = &discoveryv1.Finding{Id: l[1], CryptoRuntime: commonv1.CryptoRuntime(enumOf(t, commonv1.CryptoRuntime_value, l[2])),
				UsageContext:     commonv1.UsageContext(enumOf(t, commonv1.UsageContext_value, l[3])),
				DetectionMethod:  commonv1.DetectionMethod(enumOf(t, commonv1.DetectionMethod_value, l[4])),
				EvidenceStrength: commonv1.EvidenceStrength(enumOf(t, commonv1.EvidenceStrength_value, l[5])),
				Algorithm:        l[6], PqcReadiness: l[7], FipsValidation: l[8], RemediationClass: l[9], AppKeys: nilIfEmpty(mustList(t, l[10]))}
			s.Findings = append(s.Findings, f)
		case "O":
			f.RuntimeAxes = &discoveryv1.Finding_Openssl{Openssl: &discoveryv1.OpensslAxes{Lib: l[1], Fork: l[2], Version: l[3],
				BindingMode: commonv1.OpensslBindingMode(enumOf(t, commonv1.OpensslBindingMode_value, l[4]))}}
		case "J":
			f.RuntimeAxes = &discoveryv1.Finding_Jca{Jca: &discoveryv1.JcaAxes{JdkVendor: l[1], JdkVersion: l[2], ProviderSet: nilIfEmpty(mustList(t, l[3])),
				RegistrationMode: commonv1.JcaRegistrationMode(enumOf(t, commonv1.JcaRegistrationMode_value, l[4])),
				AppKeyKind:       l[5], ObservationScope: l[6], Providers: decodeProviders(t, l[7]), ProvidersSummary: l[8]}}
		case "JI":
			in := &discoveryv1.JcaInstance{VariantKey: l[1], JavaHome: l[2], SecurityPropertiesSet: l[3] == "1", SecurityProperties: l[4],
				ChainObserved: l[5] == "1", ProviderSet: nilIfEmpty(mustList(t, l[6])),
				RegistrationMode: commonv1.JcaRegistrationMode(enumOf(t, commonv1.JcaRegistrationMode_value, l[7])),
				PqcReadiness:     l[8], FipsValidation: l[9], Count: uint32(atoi(t, l[10])),
				JdkRuntime: decodeJdk(t, l[12]), JdkRelease: decodeJdk(t, l[13]), JdkMismatch: nilIfEmpty(mustList(t, l[14])), Providers: decodeProviders(t, l[15])}
			for _, m := range mustList(t, l[11]) {
				mc := mustList(t, m)
				in.ModeCounts = append(in.ModeCounts, &discoveryv1.JcaModeCount{
					Mode: commonv1.JcaRegistrationMode(enumOf(t, commonv1.JcaRegistrationMode_value, mc[0])), Count: uint32(atoi(t, mc[1]))})
			}
			f.GetJca().Instances = append(f.GetJca().Instances, in)
		case "N":
			c := &discoveryv1.CngAxes{ProviderSet: nilIfEmpty(mustList(t, l[1]))}
			for _, a := range mustList(t, l[2]) {
				al := mustList(t, a)
				c.Algorithms = append(c.Algorithms, &discoveryv1.CngAlgorithm{Name: al[0], Class: al[1], Providers: nilIfEmpty(mustList(t, al[2]))})
			}
			f.RuntimeAxes = &discoveryv1.Finding_Cng{Cng: c}
		case "E":
			s.Edges = append(s.Edges, &discoveryv1.ObservedEdge{SrcNodeId: l[1], DstNodeId: l[2], DstAddr: l[3], Port: uint32(atoi(t, l[4])),
				Protocol:        discoveryv1.NetworkProtocol(enumOf(t, discoveryv1.NetworkProtocol_value, l[5])),
				Role:            discoveryv1.EdgeRole(enumOf(t, discoveryv1.EdgeRole_value, l[6])),
				DetectionMethod: commonv1.DetectionMethod(enumOf(t, commonv1.DetectionMethod_value, l[7])),
				NegotiatedGroup: l[8], Cipher: l[9], AppKey: l[10], AppKeyKind: l[11]})
		case "C":
			c := &commonv1.Completeness{Note: l[3]}
			for _, x := range mustList(t, l[1]) {
				c.LayersCovered = append(c.LayersCovered, commonv1.CollectionLayer(enumOf(t, commonv1.CollectionLayer_value, x)))
			}
			for _, x := range mustList(t, l[2]) {
				c.LayersMissing = append(c.LayersMissing, commonv1.CollectionLayer(enumOf(t, commonv1.CollectionLayer_value, x)))
			}
			s.Completeness = c
		default:
			t.Fatalf("모르는 줄 %q", l[0])
		}
	}
	return s
}

// canonV2 — v2가 덮는 칸만 남기고 v2의 순서로 정렬한 사본. 휘발 칸(관측 수·시각, 스냅샷 id·노드)은 v2 밖이다.
func canonV2(s *Snapshot) *Snapshot {
	out := &Snapshot{RulesetVersion: s.RulesetVersion, ExcludedByScope: s.ExcludedByScope}
	for _, f := range s.Findings {
		c := proto.Clone(f).(*discoveryv1.Finding)
		c.DerivedFromSnapshotId, c.RulesetVersion = "", ""
		c.AppKeys = nilIfEmpty(append([]string(nil), c.AppKeys...))
		sort.Strings(c.AppKeys)
		if j := c.GetJca(); j != nil {
			for _, in := range j.Instances {
				sort.SliceStable(in.ModeCounts, func(a, b int) bool {
					if x, y := in.ModeCounts[a].Mode.String(), in.ModeCounts[b].Mode.String(); x != y {
						return x < y
					}
					return in.ModeCounts[a].Count < in.ModeCounts[b].Count
				})
			}
			sort.SliceStable(j.Instances, func(a, b int) bool {
				if j.Instances[a].VariantKey != j.Instances[b].VariantKey {
					return j.Instances[a].VariantKey < j.Instances[b].VariantKey
				}
				return bytes.Compare(v2instance(j.Instances[a]), v2instance(j.Instances[b])) < 0
			})
		}
		out.Findings = append(out.Findings, c)
	}
	sort.SliceStable(out.Findings, func(a, b int) bool {
		if out.Findings[a].Id != out.Findings[b].Id {
			return out.Findings[a].Id < out.Findings[b].Id
		}
		return bytes.Compare(findingBytesV2(out.Findings[a]), findingBytesV2(out.Findings[b])) < 0
	})
	for _, e := range s.Edges {
		c := proto.Clone(e).(*discoveryv1.ObservedEdge)
		c.ObservedCount, c.FirstSeen, c.LastSeen = 0, nil, nil
		out.Edges = append(out.Edges, c)
	}
	sort.SliceStable(out.Edges, func(a, b int) bool { return CompareEdges(out.Edges[a], out.Edges[b]) < 0 })
	if s.Completeness != nil {
		c := &commonv1.Completeness{Note: s.Completeness.Note,
			LayersCovered: append([]commonv1.CollectionLayer(nil), s.Completeness.LayersCovered...),
			LayersMissing: append([]commonv1.CollectionLayer(nil), s.Completeness.LayersMissing...)}
		sort.Slice(c.LayersCovered, func(a, b int) bool { return c.LayersCovered[a].String() < c.LayersCovered[b].String() })
		sort.Slice(c.LayersMissing, func(a, b int) bool { return c.LayersMissing[a].String() < c.LayersMissing[b].String() })
		out.Completeness = c
	}
	return out
}

func sameSnapshot(a, b *Snapshot) bool {
	if a.RulesetVersion != b.RulesetVersion || a.ExcludedByScope != b.ExcludedByScope || len(a.Findings) != len(b.Findings) || len(a.Edges) != len(b.Edges) {
		return false
	}
	for i := range a.Findings {
		if !proto.Equal(a.Findings[i], b.Findings[i]) {
			return false
		}
	}
	for i := range a.Edges {
		if !proto.Equal(a.Edges[i], b.Edges[i]) {
			return false
		}
	}
	if (a.Completeness == nil) != (b.Completeness == nil) {
		return false
	}
	return a.Completeness == nil || proto.Equal(a.Completeness, b.Completeness)
}

// P5 ★ 되읽기: v2 바이트에서 덮는 칸을 모두 되살릴 수 있다. 그러니 서로 다른 내용이 같은 바이트가 되지 않는다(단사).
// 값에 `|`·`,`·NUL·줄바꿈과 v2 자신의 표지(`3;`·`1:`)를 섞었다.
func TestContentBytesV2Decodes(t *testing.T) {
	r := rand.New(rand.NewSource(20261220))
	for i := 0; i < 2000; i++ {
		s := randSnapshot(r)
		got := decodeV2(t, contentBytesV2(s))
		if want := canonV2(s); !sameSnapshot(got, want) {
			t.Fatalf("#%d 되읽은 내용이 원래와 다르다", i)
		}
	}
}

// P4 ★ 동률이 있어도 값 하나: 옛 `|` 문자열이 같은 서로 다른 기록, id가 같은 서로 다른 finding, variant_key가 같은
// 서로 다른 변형을 순열마다 넣는다. 정규화를 거치지 않고 Append로 바로 넣어도 접힌다.
func TestContentHashV2TiesAreOrderInvariant(t *testing.T) {
	build := func() *Snapshot {
		return &Snapshot{NodeID: "n", RulesetVersion: "pqcota-enrich/v5",
			Findings: []*discoveryv1.Finding{
				{Id: "same", Algorithm: "a"},
				{Id: "same", Algorithm: "b"},
				{Id: "j", RuntimeAxes: &discoveryv1.Finding_Jca{Jca: &discoveryv1.JcaAxes{Instances: []*discoveryv1.JcaInstance{
					{VariantKey: "k", JavaHome: "/a", Count: 1},
					{VariantKey: "k", JavaHome: "/b", Count: 1},
				}}}},
			},
			Edges: []*discoveryv1.ObservedEdge{
				{SrcNodeId: "n", AppKey: "/opt/a|b", AppKeyKind: "exe-path"},
				{SrcNodeId: "n", AppKey: "/opt/a", AppKeyKind: "b|exe-path"},
				{SrcNodeId: "n", Cipher: "x|", AppKey: "y"},
				{SrcNodeId: "n", Cipher: "x", AppKey: "|y"},
			}}
	}
	want := ContentHashV2(build())
	r := rand.New(rand.NewSource(1))
	m := NewMemStore()
	first := build()
	first.ID = "s0"
	_ = m.Append(first)
	for i := 0; i < 50; i++ {
		s := build()
		s.ID = fmt.Sprintf("s%d", i+1)
		r.Shuffle(len(s.Findings), func(a, b int) { s.Findings[a], s.Findings[b] = s.Findings[b], s.Findings[a] })
		r.Shuffle(len(s.Edges), func(a, b int) { s.Edges[a], s.Edges[b] = s.Edges[b], s.Edges[a] })
		ins := s.Findings[0].GetJca().GetInstances()
		for _, f := range s.Findings {
			if f.GetJca() != nil {
				ins = f.GetJca().Instances
			}
		}
		r.Shuffle(len(ins), func(a, b int) { ins[a], ins[b] = ins[b], ins[a] })
		if got := ContentHashV2(s); got != want {
			t.Fatalf("순서만 바꿨는데 v2가 다르다: %s", got)
		}
		if _ = m.Append(s); s.Created {
			t.Fatal("같은 내용인데 Append가 접지 않았다")
		}
	}
}

// v2는 #12의 새 JCA 칸을 덮는다. 변형 키를 그대로 두고 칸만 바꾸면 v1은 그대로이고(v1은 닫혀 있다) v2만 달라진다.
func TestContentHashV2CoversJcaVersionFields(t *testing.T) {
	base := func() *Snapshot {
		return &Snapshot{NodeID: "n", RulesetVersion: "pqcota-enrich/v5", Findings: []*discoveryv1.Finding{{Id: "j",
			RuntimeAxes: &discoveryv1.Finding_Jca{Jca: &discoveryv1.JcaAxes{AppKeyKind: "jar-path",
				Providers: []*discoveryv1.JcaProvider{{Name: "SUN", Version: "21", VersionMethod: discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR}},
				Instances: []*discoveryv1.JcaInstance{{VariantKey: "k", ChainObserved: true, ProviderSet: []string{"SUN"}, Count: 1,
					JdkRuntime: &discoveryv1.JdkIdentity{Version: "21.0.13"}, JdkRelease: &discoveryv1.JdkIdentity{Version: "21.0.13"},
					Providers: []*discoveryv1.JcaProvider{{Name: "SUN", Version: "21", VersionMethod: discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR}}}}}}}}}
	}
	jca := func(s *Snapshot) *discoveryv1.JcaAxes { return s.Findings[0].GetJca() }
	for name, mut := range map[string]func(*Snapshot){
		"배포본 providers의 판":   func(s *Snapshot) { jca(s).Providers[0].Version = "22" },
		"providers_summary":  func(s *Snapshot) { jca(s).ProvidersSummary = "varies (2 variants)" },
		"변형 jdk_runtime 판":   func(s *Snapshot) { jca(s).Instances[0].JdkRuntime.Version = "21.0.5" },
		"변형 jdk_runtime 없음":  func(s *Snapshot) { jca(s).Instances[0].JdkRuntime = nil },
		"변형 jdk_runtime 빈 값": func(s *Snapshot) { jca(s).Instances[0].JdkRuntime = &discoveryv1.JdkIdentity{} },
		"변형 jdk_release 공급자": func(s *Snapshot) { jca(s).Instances[0].JdkRelease.Vendor = "Eclipse Adoptium" },
		"변형 jdk_mismatch":    func(s *Snapshot) { jca(s).Instances[0].JdkMismatch = []string{"version"} },
		"변형 프로바이더 판을 읽은 방법": func(s *Snapshot) {
			jca(s).Instances[0].Providers[0].VersionMethod = discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_DOUBLE
		},
		"변형 프로바이더 클래스":     func(s *Snapshot) { jca(s).Instances[0].Providers[0].ClassName = "sun.security.provider.Sun" },
		"변형 프로바이더 서비스를 봄":  func(s *Snapshot) { jca(s).Instances[0].Providers[0].ServicesSeen = true },
		"변형 프로바이더 PQC 서비스": func(s *Snapshot) { jca(s).Instances[0].Providers[0].PqcServices = []string{"ML-KEM"} },
	} {
		a, b := base(), base()
		mut(b)
		if ContentHashV2(a) == ContentHashV2(b) {
			t.Errorf("%s가 바뀌었는데 v2가 그대로다", name)
		}
		if ContentHashV1(a) != ContentHashV1(b) {
			t.Errorf("%s: v1까지 달라졌다 — v1 함수가 바뀌었나", name)
		}
	}
	// 없음(nil)과 빈 값은 v2에서 다르다 — 「출처가 없다」와 「출처에 값이 없었다」.
	a, b := base(), base()
	jca(a).Instances[0].JdkRelease = nil
	jca(b).Instances[0].JdkRelease = &discoveryv1.JdkIdentity{}
	if ContentHashV2(a) == ContentHashV2(b) {
		t.Error("release 없음과 빈 release가 같은 v2다")
	}
}

// P6 ★ v2도 닫힌다. 이 값이 바뀌면 이미 저장된 v2로 접히지 않는다. 바꿔야 하면 v3을 만든다.
const frozenV2 = "9fb0dc2052f01b77bb70cd119f2f36b6ef80191ad03bce71a895ff0661d8ddd6"

func v2Fixture() *Snapshot {
	return &Snapshot{NodeID: "web-01", RulesetVersion: "pqcota-enrich/v5", ExcludedByScope: 2,
		Findings: []*discoveryv1.Finding{
			{Id: "f-b", CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA, Algorithm: "RSA", AppKeys: []string{"svc|a", "svc"},
				RuntimeAxes: &discoveryv1.Finding_Jca{Jca: &discoveryv1.JcaAxes{JdkVendor: "Eclipse Adoptium", JdkVersion: "21.0.13", ProviderSet: []string{"SUN", "BC"},
					AppKeyKind: "systemd-unit", Providers: []*discoveryv1.JcaProvider{
						{Name: "SUN", Version: "21", VersionMethod: discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR, ClassName: "sun.security.provider.Sun", ServicesSeen: true},
						{Name: "BC", Version: "1.84", VersionMethod: discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR, ClassName: "org.bouncycastle.jce.provider.BouncyCastleProvider", ServicesSeen: true, PqcServices: []string{"ML-DSA", "ML-KEM"}}},
					Instances: []*discoveryv1.JcaInstance{{VariantKey: "0f", JavaHome: "/opt/java/openjdk", ChainObserved: true, ProviderSet: []string{"SUN", "BC"},
						RegistrationMode: commonv1.JcaRegistrationMode_JCA_REGISTRATION_MODE_DYNAMIC, Count: 2,
						ModeCounts: []*discoveryv1.JcaModeCount{{Mode: commonv1.JcaRegistrationMode_JCA_REGISTRATION_MODE_DYNAMIC, Count: 2}},
						JdkRuntime: &discoveryv1.JdkIdentity{Vendor: "Eclipse Adoptium", VendorVersion: "Temurin-21.0.13+9", Version: "21.0.13", RuntimeVersion: "21.0.13+9-LTS"},
						JdkRelease: &discoveryv1.JdkIdentity{Vendor: "Eclipse Adoptium", VendorVersion: "Temurin-21.0.13+9", Version: "21.0.13", RuntimeVersion: "21.0.13+9-LTS"},
					}}}}},
			{Id: "f-a", CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL, Algorithm: "X25519", AppKeys: []string{"nginx"},
				RuntimeAxes: &discoveryv1.Finding_Openssl{Openssl: &discoveryv1.OpensslAxes{Lib: "libcrypto.so.3", Fork: "OpenSSL", Version: "3.0.2"}}},
			{Id: "f-c", RuntimeAxes: &discoveryv1.Finding_Cng{Cng: &discoveryv1.CngAxes{ProviderSet: []string{"Microsoft Software Key Storage Provider"},
				Algorithms: []*discoveryv1.CngAlgorithm{{Name: "ML-KEM", Class: "secret-agreement", Providers: []string{"Microsoft Primitive Provider"}}}}}},
		},
		Edges: []*discoveryv1.ObservedEdge{
			{SrcNodeId: "web-01", DstNodeId: "pay-db", Port: 5432, NegotiatedGroup: "X25519MLKEM768", Cipher: "TLS_AES_128_GCM_SHA256", AppKey: "/usr/sbin/nginx", AppKeyKind: "exe-path", ObservedCount: 9},
			{SrcNodeId: "web-01", DstNodeId: "pay-db", Port: 443, NegotiatedGroup: "x25519", AppKey: "/opt/a|b", AppKeyKind: "exe-path"},
		},
		Completeness: &commonv1.Completeness{
			LayersCovered: []commonv1.CollectionLayer{commonv1.CollectionLayer_COLLECTION_LAYER_PROCESS, commonv1.CollectionLayer_COLLECTION_LAYER_NETWORK},
			LayersMissing: []commonv1.CollectionLayer{commonv1.CollectionLayer_COLLECTION_LAYER_ARTIFACT},
			Note:          "artifact layer skipped",
		},
	}
}

func TestContentHashV2Golden(t *testing.T) {
	got := ContentHashV2(v2Fixture())
	if got != frozenV2 {
		t.Fatalf("v2 지문이 바뀌었다. v2 는 닫혀 있다 — 바꿔야 하면 v3 을 만든다.\n got  %s\n want %s", got, frozenV2)
	}
}

// ── v1이 바뀌지 않았다(P3) ─────────────────────────────────────────────────────

// contentHashV1Copy — v0.28.0 태그의 ContentHashV1을 그대로 옮긴 것. 지금 함수와 임의 입력에서 바이트까지 같아야 한다.
// 동률(옛 `|` 문자열이 같은 기록)이 있는 입력도 같은 입력 순서로 넣으면 같다.
func contentHashV1Copy(s *Snapshot) string {
	h := sha256.New()
	w := func(parts ...string) {
		for _, p := range parts {
			h.Write([]byte(p))
			h.Write([]byte{0})
		}
		h.Write([]byte{'\n'})
	}
	w("V", "pqcota-snapshot-content/v1")
	w("R", s.RulesetVersion)
	w("X", fmt.Sprint(s.ExcludedByScope))
	fs := append([]*discoveryv1.Finding(nil), s.Findings...)
	sort.Slice(fs, func(i, j int) bool { return fs[i].GetId() < fs[j].GetId() })
	for _, f := range fs {
		w("F", f.GetId(), f.GetCryptoRuntime().String(), f.GetUsageContext().String(),
			f.GetDetectionMethod().String(), f.GetEvidenceStrength().String(), f.GetAlgorithm(),
			f.GetPqcReadiness(), f.GetFipsValidation(), f.GetRemediationClass(), sortedJoin(f.GetAppKeys()))
		if o := f.GetOpenssl(); o != nil {
			w("O", o.GetLib(), o.GetFork(), o.GetVersion(), o.GetBindingMode().String())
		}
		if j := f.GetJca(); j != nil {
			w("J", j.GetJdkVendor(), j.GetJdkVersion(), strings.Join(j.GetProviderSet(), ","), j.GetRegistrationMode().String())
			if line := jcaVariantsLine(j); line != "" {
				w("JI", line)
			}
		}
		if c := f.GetCng(); c != nil {
			var algs []string
			for _, a := range c.GetAlgorithms() {
				algs = append(algs, a.GetName()+":"+a.GetClass()+":"+strings.Join(a.GetProviders(), "|"))
			}
			w("N", strings.Join(c.GetProviderSet(), ","), strings.Join(algs, ","))
		}
	}
	es := append([]*discoveryv1.ObservedEdge(nil), s.Edges...)
	key := func(e *discoveryv1.ObservedEdge) string {
		return strings.Join([]string{
			e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), fmt.Sprint(e.GetPort()),
			e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
			e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind(),
		}, "|")
	}
	sort.Slice(es, func(i, j int) bool { return key(es[i]) < key(es[j]) })
	for _, e := range es {
		w("E", e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), fmt.Sprint(e.GetPort()),
			e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
			e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind())
	}
	if c := s.Completeness; c != nil {
		var cov, miss []string
		for _, l := range c.GetLayersCovered() {
			cov = append(cov, l.String())
		}
		for _, l := range c.GetLayersMissing() {
			miss = append(miss, l.String())
		}
		sort.Strings(cov)
		sort.Strings(miss)
		w("C", strings.Join(cov, ","), strings.Join(miss, ","), c.GetNote())
	}
	return hex.EncodeToString(h.Sum(nil))
}

// jcaVariantsLine은 v0.28.0에서 바뀌지 않았다. 다만 #12 칸은 읽지 않는다 — 새 칸만 바뀌면 v1은 그대로다
// (TestContentHashV2CoversJcaVersionFields). 판 변화는 변형 키를 거쳐 v1에 닿는다(J12).
func TestContentHashV1MatchesV028Copy(t *testing.T) {
	r := rand.New(rand.NewSource(28))
	for i := 0; i < 2000; i++ {
		s := randSnapshot(r)
		if a, b := ContentHashV1(s), contentHashV1Copy(s); a != b {
			t.Fatalf("#%d v1이 v0.28.0 사본과 다르다", i)
		}
	}
}

// ── 옛 지문(K3, P9)과 기록 순서(P12) ─────────────────────────────────────────────

// P9 그룹만 다른 기록을 순서만 바꿔 넣어도 옛 지문이 같다(v0.28.0까지는 입력 순서를 따랐다).
func TestLegacyHashTieIsOrderInvariant(t *testing.T) {
	a := &Snapshot{Edges: []*discoveryv1.ObservedEdge{
		{SrcNodeId: "n", Port: 443, NegotiatedGroup: "x25519", Cipher: "c1"},
		{SrcNodeId: "n", Port: 443, NegotiatedGroup: "X25519MLKEM768", Cipher: "c1"},
		{SrcNodeId: "n", Port: 443, NegotiatedGroup: "x25519", Cipher: "c0"},
	}}
	b := &Snapshot{Edges: []*discoveryv1.ObservedEdge{a.Edges[2], a.Edges[0], a.Edges[1]}}
	if ContentHash(a) != ContentHash(b) {
		t.Fatal("순서만 바꿨는데 옛 지문이 다르다")
	}
}

// P12 CompareEdges가 옛 `|` 문자열 순서와 다른 경우는 첫 차이 칸에서 한 값이 다른 값의 앞부분일 때뿐이다.
func TestCompareEdgesDiffersFromOldOrderOnlyOnPrefixes(t *testing.T) {
	vals := []string{"", "a", "ab", "b", "443", "4433", "44", "x25519", "x25519mlkem"}
	r := rand.New(rand.NewSource(12))
	pv := func() string { return vals[r.Intn(len(vals))] }
	mk := func() *discoveryv1.ObservedEdge {
		return &discoveryv1.ObservedEdge{SrcNodeId: pv(), DstNodeId: pv(), DstAddr: pv(), Port: []uint32{0, 44, 443, 4433}[r.Intn(4)],
			NegotiatedGroup: pv(), Cipher: pv(), AppKey: pv(), AppKeyKind: pv()}
	}
	old := func(e *discoveryv1.ObservedEdge) string {
		return strings.Join([]string{e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), fmt.Sprint(e.GetPort()),
			e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
			e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind()}, "|")
	}
	fields := func(e *discoveryv1.ObservedEdge) []string {
		return []string{e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), fmt.Sprint(e.GetPort()),
			e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
			e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind()}
	}
	differs := 0
	for i := 0; i < 20000; i++ {
		a, b := mk(), mk()
		n, o := CompareEdges(a, b), strings.Compare(old(a), old(b))
		if n == o {
			continue
		}
		differs++
		fa, fb := fields(a), fields(b)
		k := 0
		for k < len(fa) && fa[k] == fb[k] {
			k++
		}
		if !strings.HasPrefix(fa[k], fb[k]) && !strings.HasPrefix(fb[k], fa[k]) {
			t.Fatalf("앞부분이 아닌데 순서가 다르다: %q vs %q", fa[k], fb[k])
		}
	}
	if differs == 0 {
		t.Fatal("앞부분 쌍을 하나도 만나지 못했다 — 시험이 아무것도 재지 않았다")
	}
}
