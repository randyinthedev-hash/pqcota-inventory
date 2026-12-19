// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package cbomexport

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/ingest"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// 2단계(계획 2026-12-17-cbom-export §9). 번호는 그 계획서의 시험 표다.

var (
	exported = time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC)
	stored   = time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	observed = time.Date(2026, 12, 9, 23, 30, 0, 0, time.UTC)
)

func testSnapshot() *history.Snapshot {
	return &history.Snapshot{
		ID: "ingest-x:n1", NodeID: "n1", RulesetVersion: "pqcota-enrich/v4", CreatedAt: stored, ExcludedByScope: 2,
		Completeness: &commonv1.Completeness{LayersCovered: []commonv1.CollectionLayer{commonv1.CollectionLayer_COLLECTION_LAYER_PROCESS},
			LayersMissing: []commonv1.CollectionLayer{commonv1.CollectionLayer_COLLECTION_LAYER_NETWORK}, Note: "network not collected"},
		Findings: []*discoveryv1.Finding{
			{Id: "f-ssl-shared", CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL,
				DetectionMethod:  commonv1.DetectionMethod_DETECTION_METHOD_RUNTIME_INTROSPECTION,
				EvidenceStrength: commonv1.EvidenceStrength_EVIDENCE_STRENGTH_CONFIRMED,
				RuntimeAxes: &discoveryv1.Finding_Openssl{Openssl: &discoveryv1.OpensslAxes{Lib: "libcrypto.so.3", Version: "3.0.13",
					Fork: "OpenSSL", Path: "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"}},
				PqcReadiness: "provider-required", AppKeys: []string{"systemd:nginx.service", "systemd:haproxy.service"}},
			{Id: "f-ssl-bundled", CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL,
				RuntimeAxes: &discoveryv1.Finding_Openssl{Openssl: &discoveryv1.OpensslAxes{Lib: "libssl.so.3"}}},
			{Id: "f-jca", CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
				RuntimeAxes: &discoveryv1.Finding_Jca{Jca: &discoveryv1.JcaAxes{JdkVersion: "21.0.5", ProviderSet: []string{"SUN", "SunJCE"},
					AppKeyKind: "systemd-unit"}},
				FipsValidation: "not-validated", AppKeys: []string{"systemd:pay.service"}},
			{Id: "f-cng", CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_WIN_CNG,
				RuntimeAxes: &discoveryv1.Finding_Cng{Cng: &discoveryv1.CngAxes{ProviderSet: []string{"Microsoft Primitive Provider"},
					Algorithms: []*discoveryv1.CngAlgorithm{
						{Name: "ML-DSA", Class: "signature", Providers: []string{"Microsoft Primitive Provider"}},
						{Name: "AES", Class: "cipher", Providers: []string{"Microsoft Primitive Provider"}},
						{Name: "SHA256", Class: "hash"},
						{Name: "ML-DSA", Class: "signature"}, // 같은 이름이지만 provider가 다르다 — 둘 다 남는다
						{Name: "SHA256", Class: "hash"},      // 완전히 같은 항목은 하나로
						{Name: "RNG", Class: "rng"},
					}}}},
			{Id: "f-external"}, // 외부 CBOM에서 온 런타임 미식별 finding — 이름이 남지 않는다
		},
		Edges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: "10.0.0.2:443"}},
	}
}

func testInput() Input {
	return Input{Snapshot: testSnapshot(), Selection: SelectedNamed, ToolVersion: "v0.23.0 (go1.26.12 linux/amd64)", ExportedAt: exported,
		Observations: []ObservationSource{
			{Observation: history.Observation{Seq: 4, SnapshotID: "ingest-x:n1", LoadedAt: stored, ObservationKey: "k"},
				Sources: []history.SourceResult{{HashRule: history.ResultHashRule, Hash: strings.Repeat("a", 64), CollectorID: "openssl-collector", CollectedAt: observed},
					{HashRule: history.ResultHashRule, Hash: strings.Repeat("b", 64)}}},
			{Observation: history.Observation{Seq: 1, SnapshotID: "ingest-x:n1", LoadedAt: stored.Add(-time.Hour)}},
		}}
}

type doc struct {
	BomFormat, SpecVersion string
	Metadata               struct {
		Timestamp  string
		Properties []property
	}
	Components []struct {
		Type, Name, Version string
		BomRef              string `json:"bom-ref"`
		CryptoProperties    *struct {
			AssetType           string
			AlgorithmProperties *struct{ Primitive string }
		}
		Evidence *struct {
			Occurrences []struct{ Location string }
		}
		Properties []property
	}
	Dependencies []struct {
		Ref                 string
		DependsOn, Provides []string
	}
}

func build(t *testing.T, in Input) ([]byte, doc, Summary) {
	t.Helper()
	b, sum, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	var d doc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return b, d, sum
}

func meta(d doc, name string) []string {
	var out []string
	for _, p := range d.Metadata.Properties {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

func prop(ps []property, name string) string {
	for _, p := range ps {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// C1: OpenSSL finding은 라이브러리 컴포넌트다. 판을 모르면 version을 넣지 않고, 경로는 evidence.occurrences다.
func TestLibraries(t *testing.T) {
	_, d, sum := build(t, testInput())
	if sum.Libraries != 4 {
		t.Fatalf("libraries %d", sum.Libraries)
	}
	byRef := map[string]int{}
	for i, c := range d.Components {
		byRef[c.BomRef] = i
	}
	c := d.Components[byRef["finding:f-ssl-shared"]]
	if c.Type != "library" || c.Name != "libcrypto.so.3" || c.Version != "3.0.13" || c.Evidence == nil ||
		c.Evidence.Occurrences[0].Location != "/usr/lib/x86_64-linux-gnu/libcrypto.so.3" || prop(c.Properties, "pqcota:openssl.fork") != "OpenSSL" {
		t.Errorf("openssl component: %+v", c)
	}
	b := d.Components[byRef["finding:f-ssl-bundled"]]
	if b.Version != "" || b.Evidence != nil {
		t.Errorf("unknown version or path was filled in: %+v", b)
	}
	j := d.Components[byRef["finding:f-jca"]]
	if j.Name != "jca-provider-chain" || j.Version != "" || prop(j.Properties, "pqcota:jca.provider_set") != "SUN,SunJCE" ||
		prop(j.Properties, "pqcota:jca.jdk_version") != "21.0.5" {
		t.Errorf("jca component: %+v", j)
	}
}

// C2: 앱 컴포넌트는 finding의 app_keys에서만 만든다. 공유 라이브러리는 두 앱이 각각 dependsOn한다.
// 앱 키가 없는 라이브러리에는 앱을 지어 붙이지 않는다.
func TestApplications(t *testing.T) {
	_, d, sum := build(t, testInput())
	if sum.Applications != 3 {
		t.Fatalf("applications %d", sum.Applications)
	}
	deps := map[string][]string{}
	for _, dp := range d.Dependencies {
		if len(dp.DependsOn) > 0 {
			deps[dp.Ref] = dp.DependsOn
		}
	}
	for app, want := range map[string]string{"application:systemd:nginx.service": "finding:f-ssl-shared",
		"application:systemd:haproxy.service": "finding:f-ssl-shared", "application:systemd:pay.service": "finding:f-jca"} {
		if got := deps[app]; len(got) != 1 || got[0] != want {
			t.Errorf("%s dependsOn %v, want [%s]", app, got, want)
		}
	}
	if len(deps) != 3 {
		t.Errorf("dependsOn entries %v", deps)
	}
	if len(meta(d, "pqcota:note.applications")) != 1 {
		t.Error("the note that an application stands for an app key is missing")
	}
}

// C3: 알고리즘은 CNG가 열거한 것만, 이름 그대로다. 관계는 CNG 라이브러리의 provides뿐이다. cipher·rng처럼 뜻이
// 하나로 정해지지 않는 종류는 primitive를 넣지 않고 원래 종류를 속성에 남긴다. OpenSSL·JCA에는 알고리즘 관계를
// 만들지 않는다. 한 finding 안에서 이름이 같아도 내용이 다르면 둘 다 남고, 완전히 같은 항목만 합친다.
func TestAlgorithms(t *testing.T) {
	_, d, sum := build(t, testInput())
	if sum.Algorithms != 5 {
		t.Fatalf("algorithms %d", sum.Algorithms)
	}
	prims := map[string]string{}
	for _, c := range d.Components {
		if c.CryptoProperties != nil && c.CryptoProperties.AssetType == "protocol" {
			continue // 통신 기록(E1~E8)
		}
		if c.Type == "cryptographic-asset" {
			if c.CryptoProperties == nil || c.CryptoProperties.AssetType != "algorithm" {
				t.Errorf("%s: %+v", c.Name, c.CryptoProperties)
				continue
			}
			p := ""
			if c.CryptoProperties.AlgorithmProperties != nil {
				p = c.CryptoProperties.AlgorithmProperties.Primitive
			}
			prims[c.Name+"|"+prop(c.Properties, "pqcota:cng.providers")] = p
			if c.Name == "RNG" && prop(c.Properties, "pqcota:cng.class") != "rng" {
				t.Errorf("rng class not kept: %+v", c.Properties)
			}
		} else if c.CryptoProperties != nil {
			t.Errorf("%s carries cryptoProperties", c.Name)
		}
	}
	var mlDSA []string
	for k, p := range prims {
		if strings.HasPrefix(k, "ML-DSA|") && p == "signature" {
			mlDSA = append(mlDSA, k)
		}
	}
	if len(mlDSA) != 2 || prims["SHA256|"] != "hash" || prims["AES|"] != "" || prims["RNG|"] != "" || len(prims) != 5 {
		t.Errorf("primitives %v", prims)
	}
	var want []string
	for _, c := range d.Components {
		if c.Type == "cryptographic-asset" && c.CryptoProperties.AssetType == "algorithm" {
			want = append(want, c.BomRef)
		}
	}
	sort.Strings(want)
	var provides int
	for _, dp := range d.Dependencies {
		if len(dp.Provides) > 0 {
			provides++
			if dp.Ref != "finding:f-cng" || strings.Join(dp.Provides, " ") != strings.Join(want, " ") {
				t.Errorf("provides %+v, want %v", dp, want)
			}
		}
	}
	if provides != 1 {
		t.Errorf("provides entries %d", provides)
	}
}

// C4·C7: 이름이 없는 finding은 싣지 않고 수와 설명을 싣는다. 스코프 제외 수와 「제외는 부재가 아니다」도.
// 통신 기록은 v0.24.0부터 싣는다(E1~E8). 실은 수와 「연결 수가 아니다」 설명이 metadata에 있다.
func TestCountedNotListed(t *testing.T) {
	_, d, sum := build(t, testInput())
	if sum.SkippedFindings != 1 || sum.Edges != 1 {
		t.Fatalf("summary %+v", sum)
	}
	for _, c := range d.Components {
		if strings.Contains(c.BomRef, "f-external") {
			t.Errorf("an unnamed finding was listed: %+v", c)
		}
	}
	for name, want := range map[string]string{"pqcota:findings_not_listed": "1", "pqcota:edges_exported": "1", "pqcota:excluded_by_scope": "2"} {
		if got := meta(d, name); len(got) != 1 || got[0] != want {
			t.Errorf("%s = %v", name, got)
		}
	}
	if n := meta(d, "pqcota:excluded_by_scope.note"); len(n) != 1 || !strings.Contains(n[0], "Exclusion is not absence") {
		t.Errorf("exclusion note %v", n)
	}
	if n := meta(d, "pqcota:edges_exported.note"); len(n) != 1 || !strings.Contains(n[0], "not a count of connections") {
		t.Errorf("edge note %v", n)
	}
}

// C5: 판정은 pqcota: 속성에만 있다. 비었으면 넣지 않는다.
func TestJudgmentsStayProperties(t *testing.T) {
	_, d, _ := build(t, testInput())
	for _, c := range d.Components {
		switch c.BomRef {
		case "finding:f-ssl-shared":
			if prop(c.Properties, "pqcota:pqc_readiness") != "provider-required" || prop(c.Properties, "pqcota:fips_validation") != "" {
				t.Errorf("%+v", c.Properties)
			}
		case "finding:f-jca":
			if prop(c.Properties, "pqcota:fips_validation") != "not-validated" {
				t.Errorf("%+v", c.Properties)
			}
		}
		for _, p := range c.Properties {
			if p.Value == "" {
				t.Errorf("%s: empty property %s", c.BomRef, p.Name)
			}
		}
	}
}

// C6: metadata.timestamp는 내보낸 시각, 스냅샷 저장 시각과 원래 관측 시각은 따로다. 출처 기록이 없는 관측은 그렇다고 적는다.
func TestTimesAndProvenance(t *testing.T) {
	_, d, _ := build(t, testInput())
	if d.Metadata.Timestamp != "2026-12-18T01:02:03Z" {
		t.Errorf("timestamp %s", d.Metadata.Timestamp)
	}
	if got := meta(d, "pqcota:snapshot.stored_at"); len(got) != 1 || got[0] != "2026-12-10T09:00:00Z" {
		t.Errorf("stored_at %v", got)
	}
	src := meta(d, "pqcota:source_result")
	if len(src) != 2 || src[0] != history.ResultHashRule+":"+strings.Repeat("a", 64)+"; observation=4; collector=openssl-collector; collected=2026-12-09T23:30:00Z" ||
		!strings.HasSuffix(src[1], "collector=(not stated); collected=(not stated)") {
		t.Errorf("source results %q", src)
	}
	obs := meta(d, "pqcota:observation")
	if len(obs) != 2 || !strings.Contains(obs[0], "seq=4") || !strings.Contains(obs[0], "sources=2") || !strings.Contains(obs[1], "no source record") {
		t.Errorf("observations %q", obs)
	}
	for _, name := range []string{"pqcota:node", "pqcota:snapshot.id", "pqcota:snapshot.selection", "pqcota:snapshot.ruleset_version",
		"pqcota:snapshot.content_fingerprint", "pqcota:snapshot.content_fingerprint_v2", "pqcota:completeness.layers_covered", "pqcota:completeness.layers_missing", "pqcota:note.times", "pqcota:note.relations"} {
		if len(meta(d, name)) != 1 {
			t.Errorf("%s missing", name)
		}
	}
	if got := meta(d, "pqcota:completeness.layers_missing"); got[0] != "network" {
		t.Errorf("layers_missing %v", got)
	}
	in := testInput()
	in.Observations = nil
	_, d2, _ := build(t, in)
	if got := meta(d2, "pqcota:observation"); len(got) != 1 || got[0] != "none found for this snapshot" {
		t.Errorf("no observations: %v", got)
	}
}

// C8: 같은 입력이면 같은 바이트다. finding 순서가 달라도 같다.
func TestDeterministic(t *testing.T) {
	a, _, _ := build(t, testInput())
	in := testInput()
	f := in.Snapshot.Findings
	for i, j := 0, len(f)-1; i < j; i, j = i+1, j-1 {
		f[i], f[j] = f[j], f[i]
	}
	b, _, _ := build(t, in)
	if !bytes.Equal(a, b) {
		t.Error("the order of findings changed the bytes")
	}
}

// C9: 만든 문서는 우리 CBOM 검사를 통과하는 CycloneDX 1.6이다. 빈 스냅샷도 문서가 된다(컴포넌트 0).
func TestValidates(t *testing.T) {
	b, d, _ := build(t, testInput())
	if v := ingest.ValidateCBOM(b); !v.OK || v.SpecVersion != "1.6" || d.BomFormat != "CycloneDX" {
		t.Errorf("validate %+v", v)
	}
	empty, _, err := Build(Input{Snapshot: &history.Snapshot{ID: "s", NodeID: "n"}, Selection: SelectedCurrent, ExportedAt: exported})
	if err != nil || !ingest.ValidateCBOM(empty).OK || !bytes.Contains(empty, []byte(`"components": []`)) {
		t.Errorf("empty snapshot: %v\n%s", err, empty)
	}
}

// C3b: CNG의 rng는 drbg로 단정하지 않는다. CycloneDX의 drbg는 결정론적 난수 생성기를 뜻하는데, 수집된 종류만으로는
// 그것을 알 수 없다. primitive를 넣지 않고 원래 종류를 남긴다.
func TestRNGIsNotDRBG(t *testing.T) {
	b, d, _ := build(t, testInput())
	if bytes.Contains(b, []byte(`"drbg"`)) {
		t.Error("rng was exported as drbg")
	}
	for _, c := range d.Components {
		if c.Name == "RNG" && (c.CryptoProperties == nil || c.CryptoProperties.AlgorithmProperties != nil || prop(c.Properties, "pqcota:cng.class") != "rng") {
			t.Errorf("RNG: %+v %+v", c.CryptoProperties, c.Properties)
		}
	}
}

// C3c: 서로 다른 CNG finding이 같은 이름을 다른 종류·provider로 보고하면 둘 다 남고, 각 라이브러리의 provides는
// 자기 관측을 가리킨다. finding 순서와 finding 안의 알고리즘 순서를 뒤집어도 같은 바이트다.
func TestAlgorithmsPerFinding(t *testing.T) {
	cng := func(id string, algs ...*discoveryv1.CngAlgorithm) *discoveryv1.Finding {
		return &discoveryv1.Finding{Id: id, CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_WIN_CNG,
			RuntimeAxes: &discoveryv1.Finding_Cng{Cng: &discoveryv1.CngAxes{Algorithms: algs}}}
	}
	mk := func(reverse bool) Input {
		a := []*discoveryv1.CngAlgorithm{{Name: "ML-KEM", Class: "secret-agreement", Providers: []string{"Microsoft Primitive Provider"}},
			{Name: "SHA256", Class: "hash", Providers: []string{"Microsoft Primitive Provider"}}}
		b := []*discoveryv1.CngAlgorithm{{Name: "ML-KEM", Class: "asymmetric-encryption", Providers: []string{"Vendor KSP"}},
			{Name: "SHA256", Class: "hash", Providers: []string{"Vendor KSP"}}}
		fs := []*discoveryv1.Finding{cng("f-a", a...), cng("f-b", b...)}
		if reverse {
			a[0], a[1] = a[1], a[0]
			b[0], b[1] = b[1], b[0]
			fs[0], fs[1] = fs[1], fs[0]
		}
		return Input{Snapshot: &history.Snapshot{ID: "s", NodeID: "n", Findings: fs}, Selection: SelectedNamed, ExportedAt: exported}
	}
	b1, d, sum := build(t, mk(false))
	b2, _, _ := build(t, mk(true))
	// 스냅샷의 내용 지문은 CNG가 열거한 순서까지 담는다(관측한 그대로다). 그 값만 가리고 견준다.
	fp := regexp.MustCompile(`("pqcota:snapshot.content_fingerprint(?:_v2)?",\s*"value": ")[0-9a-f]+`)
	if a, b := fp.ReplaceAll(b1, []byte("${1}X")), fp.ReplaceAll(b2, []byte("${1}X")); !bytes.Equal(a, b) {
		t.Errorf("the input order changed the bytes:\n%s\n---\n%s", a, b)
	}
	if sum.Algorithms != 4 {
		t.Fatalf("algorithms %d", sum.Algorithms)
	}
	got := map[string]string{} // bom-ref → 이름|종류|provider|primitive
	for _, c := range d.Components {
		if c.Type == "cryptographic-asset" {
			got[c.BomRef] = c.Name + "|" + prop(c.Properties, "pqcota:cng.class") + "|" + prop(c.Properties, "pqcota:cng.providers") + "|" + c.CryptoProperties.AlgorithmProperties.Primitive
		}
	}
	ms, vk := []string{"Microsoft Primitive Provider"}, []string{"Vendor KSP"}
	want := map[string]map[string]string{ // finding → bom-ref → 내용
		"f-a": {
			algorithmRef("f-a", &discoveryv1.CngAlgorithm{Name: "ML-KEM", Class: "secret-agreement", Providers: ms}): "ML-KEM|secret-agreement|Microsoft Primitive Provider|key-agree",
			algorithmRef("f-a", &discoveryv1.CngAlgorithm{Name: "SHA256", Class: "hash", Providers: ms}):             "SHA256|hash|Microsoft Primitive Provider|hash",
		},
		"f-b": {
			algorithmRef("f-b", &discoveryv1.CngAlgorithm{Name: "ML-KEM", Class: "asymmetric-encryption", Providers: vk}): "ML-KEM|asymmetric-encryption|Vendor KSP|pke",
			algorithmRef("f-b", &discoveryv1.CngAlgorithm{Name: "SHA256", Class: "hash", Providers: vk}):                  "SHA256|hash|Vendor KSP|hash",
		},
	}
	for f, refs := range want {
		var own []string
		for ref, v := range refs {
			own = append(own, ref)
			if got[ref] != v {
				t.Errorf("%s %s = %q, want %q", f, ref, got[ref], v)
			}
		}
		sort.Strings(own)
		found := false
		for _, dp := range d.Dependencies {
			if dp.Ref == "finding:"+f {
				found = true
				if strings.Join(dp.Provides, " ") != strings.Join(own, " ") {
					t.Errorf("%s provides %v, want its own %v", f, dp.Provides, own)
				}
			}
		}
		if !found {
			t.Errorf("%s has no provides", f)
		}
	}
}

// C3d: bom-ref가 겹치지 않는다. 한 finding이 이름 A를 서로 다른 내용으로 두 번, 이름 「A#2」를 한 번 보고해도 셋이
// 모두 남고 bom-ref가 각각 다르다. provider 경계(「P1,P2」 하나와 「P1」「P2」 둘)도 섞이지 않는다. bom-ref는 표시
// 이름과 무관한 해시이고 이름은 수집값 그대로다. provides는 셋을 각각 가리키고, 입력 순서를 뒤집어도 같은 바이트다.
func TestAlgorithmRefsDoNotCollide(t *testing.T) {
	mk := func(reverse bool) Input {
		algs := []*discoveryv1.CngAlgorithm{
			{Name: "A", Class: "hash", Providers: []string{"P"}},
			{Name: "A", Class: "signature", Providers: []string{"P"}},
			{Name: "A#2", Class: "hash", Providers: []string{"P"}},
			{Name: "B", Class: "hash", Providers: []string{"P1,P2"}},
			{Name: "B", Class: "hash", Providers: []string{"P1", "P2"}},
		}
		if reverse {
			for i, j := 0, len(algs)-1; i < j; i, j = i+1, j-1 {
				algs[i], algs[j] = algs[j], algs[i]
			}
		}
		f := &discoveryv1.Finding{Id: "f", CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_WIN_CNG,
			RuntimeAxes: &discoveryv1.Finding_Cng{Cng: &discoveryv1.CngAxes{Algorithms: algs}}}
		return Input{Snapshot: &history.Snapshot{ID: "s", NodeID: "n", Findings: []*discoveryv1.Finding{f}}, Selection: SelectedNamed, ExportedAt: exported}
	}
	b1, d, sum := build(t, mk(false))
	b2, _, _ := build(t, mk(true))
	fp := regexp.MustCompile(`("pqcota:snapshot.content_fingerprint(?:_v2)?",\s*"value": ")[0-9a-f]+`)
	if a, b := fp.ReplaceAll(b1, []byte("${1}X")), fp.ReplaceAll(b2, []byte("${1}X")); !bytes.Equal(a, b) {
		t.Error("the input order changed the bytes")
	}
	if sum.Algorithms != 5 {
		t.Fatalf("algorithms %d, want 5", sum.Algorithms)
	}
	refShape := regexp.MustCompile(`^algorithm:[0-9a-f]{64}$`)
	var names []string
	refs := map[string]bool{}
	for _, c := range d.Components {
		if c.Type != "cryptographic-asset" {
			continue
		}
		if !refShape.MatchString(c.BomRef) || refs[c.BomRef] {
			t.Errorf("bom-ref %q (shape or duplicate)", c.BomRef)
		}
		refs[c.BomRef] = true
		names = append(names, c.Name+"/"+prop(c.Properties, "pqcota:cng.class"))
	}
	sort.Strings(names)
	if got := strings.Join(names, " "); got != "A#2/hash A/hash A/signature B/hash B/hash" {
		t.Errorf("names %q", got)
	}
	var provides []string
	for _, dp := range d.Dependencies {
		if dp.Ref == "finding:f" {
			provides = dp.Provides
		}
	}
	if len(provides) != 5 {
		t.Fatalf("provides %v", provides)
	}
	for _, p := range provides {
		if !refs[p] {
			t.Errorf("provides %s, which is not an algorithm component", p)
		}
	}
}

// C14: bom-ref는 중복이 없고, dependencies의 ref·dependsOn·provides는 모두 문서 안의 bom-ref를 가리킨다.
func TestReferences(t *testing.T) {
	for name, in := range map[string]Input{"full": testInput(),
		"empty": {Snapshot: &history.Snapshot{ID: "s", NodeID: "n"}, Selection: SelectedCurrent, ExportedAt: exported}} {
		_, d, _ := build(t, in)
		refs := map[string]int{}
		for _, c := range d.Components {
			refs[c.BomRef]++
		}
		for r, n := range refs {
			if n > 1 || r == "" {
				t.Errorf("%s: bom-ref %q appears %d times", name, r, n)
			}
		}
		for _, dp := range d.Dependencies {
			for _, r := range append(append([]string{dp.Ref}, dp.DependsOn...), dp.Provides...) {
				if refs[r] != 1 {
					t.Errorf("%s: dependency points at %q, which is not in the document", name, r)
				}
			}
		}
	}
}

// 공식 CycloneDX 스키마 검증용 견본(계획 §9.6). PQCOTA_CBOM_SAMPLE_DIR이 있을 때만 그 폴더에 쓴다. 스키마는
// 리포에 넣지 않으므로 검증은 이 견본을 밖에서 돌린다.
func TestWriteSchemaSamples(t *testing.T) {
	dir := os.Getenv("PQCOTA_CBOM_SAMPLE_DIR")
	if dir == "" {
		t.Skip("PQCOTA_CBOM_SAMPLE_DIR is not set")
	}
	full := testInput()
	pick := func(runtime commonv1.CryptoRuntime) Input {
		in := testInput()
		var fs []*discoveryv1.Finding
		for _, f := range in.Snapshot.Findings {
			if f.GetCryptoRuntime() == runtime {
				fs = append(fs, f)
			}
		}
		in.Snapshot.Findings = fs
		in.Snapshot.Edges = nil
		return in
	}
	edgesOnly := testInput()
	edgesOnly.Snapshot.Findings = nil
	edgesOnly.Snapshot.Edges = edgeSamples()
	jca := pick(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA)
	jca.Snapshot.Findings[0].GetJca().Instances = []*discoveryv1.JcaInstance{{VariantKey: strings.Repeat("c", 64), JavaHome: "/opt/jdk",
		ChainObserved: true, ProviderSet: []string{"SUN", "SunJCE"}, Count: 2}}
	for name, in := range map[string]Input{
		"openssl": pick(commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL),
		"jca":     jca,
		"cng":     pick(commonv1.CryptoRuntime_CRYPTO_RUNTIME_WIN_CNG),
		"empty":   {Snapshot: &history.Snapshot{ID: "s", NodeID: "n"}, Selection: SelectedCurrent, ToolVersion: "devel", ExportedAt: exported},
		"full":    full,
		"edges":   edgesOnly,
	} {
		b, _, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".cdx.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// ── 통신 기록(계획 2026-12-18-cbom-followups §2, v0.24.0) ──

var (
	seenFirst = time.Date(2026, 12, 9, 23, 0, 0, 0, time.UTC)
	seenLast  = time.Date(2026, 12, 9, 23, 5, 0, 0, time.UTC)
)

func edgeSamples() []*discoveryv1.ObservedEdge {
	rt := commonv1.DetectionMethod_DETECTION_METHOD_RUNTIME_INTROSPECTION
	return []*discoveryv1.ObservedEdge{
		// TLS 클라이언트 기록: 앱을 잡았고, 협상 그룹·cipher·시각이 있다
		{SrcNodeId: "n1", DstNodeId: "n2", DstAddr: "10.0.0.2:443", Port: 443, Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS,
			Role: discoveryv1.EdgeRole_EDGE_ROLE_CLIENT, NegotiatedGroup: "X25519MLKEM768", Cipher: "TLS_AES_128_GCM_SHA256",
			DetectionMethod: rt, ObservedCount: 3, FirstSeen: timestamppb.New(seenFirst), LastSeen: timestamppb.New(seenLast),
			AppKey: "/usr/bin/openssl", AppKeyKind: "exe-path"},
		// SSH 서버 기록: 상대는 IP만, 포트는 받은 포트. 앱을 못 잡았다
		{SrcNodeId: "n1", DstAddr: "10.0.0.9", Port: 22, Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_SSH,
			Role: discoveryv1.EdgeRole_EDGE_ROLE_SERVER, NegotiatedGroup: "curve25519-sha256", DetectionMethod: rt, ObservedCount: 1},
		// QUIC: 핸드셰이크가 암호화돼 그룹·cipher가 없다
		{SrcNodeId: "n1", DstAddr: "10.0.0.3:443", Port: 443, Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_QUIC,
			Role: discoveryv1.EdgeRole_EDGE_ROLE_CLIENT},
		// 역할을 확인 못 한 기록(포트 0), 프로토콜도 불명
		{SrcNodeId: "n1", DstAddr: "10.0.0.4"},
		// 옛 기록: 역할이 없지만 포트가 있다
		{SrcNodeId: "n1", DstAddr: "10.0.0.5:8443", Port: 8443, Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS, NegotiatedGroup: "x25519"},
	}
}

func edgeInput(es []*discoveryv1.ObservedEdge) Input {
	in := testInput()
	in.Snapshot.Findings = nil
	in.Snapshot.Edges = es
	return in
}

type edgeComp struct {
	Type, Name string
	BomRef     string `json:"bom-ref"`
	Version    *string
	Crypto     struct {
		AssetType          string
		ProtocolProperties *struct {
			Type         string
			Version      *string
			CipherSuites []struct{ Name string }
		}
	} `json:"cryptoProperties"`
	Properties []property
}

func edgeComps(t *testing.T, b []byte) []edgeComp {
	t.Helper()
	var d struct{ Components []edgeComp }
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	var out []edgeComp
	for _, c := range d.Components {
		if c.Crypto.AssetType == "protocol" {
			out = append(out, c)
		}
	}
	return out
}

func byPeer(cs []edgeComp) map[string]edgeComp {
	m := map[string]edgeComp{}
	for _, c := range cs {
		m[prop(c.Properties, "pqcota:edge.peer_address")] = c
	}
	return m
}

// E1·E2·E4·E5: 프로토콜 대응, cipher가 없으면 cipherSuites 없음, 서버 기록, 역할 미확인. 역할과 포트는 따로
// 보존하고(옛 기록의 포트를 0으로 만들지 않는다), 비어 있는 값(판·포트 0·시각·관측 수)은 싣지 않는다.
func TestEdgeProtocolAssets(t *testing.T) {
	b, _, sum := build(t, edgeInput(edgeSamples()))
	if sum.Edges != 5 {
		t.Fatalf("edges %d", sum.Edges)
	}
	m := byPeer(edgeComps(t, b))
	type want struct{ typ, cipher, role, port, proto, first string }
	for peer, w := range map[string]want{
		"10.0.0.2:443":  {"tls", "TLS_AES_128_GCM_SHA256", "client", "443", "tls", "2026-12-09T23:00:00Z"},
		"10.0.0.9":      {"ssh", "", "server", "22", "ssh", ""},
		"10.0.0.3:443":  {"other", "", "client", "443", "quic", ""},
		"10.0.0.4":      {"unknown", "", "unconfirmed", "", "", ""},
		"10.0.0.5:8443": {"tls", "", "unconfirmed", "8443", "tls", ""},
	} {
		c, ok := m[peer]
		if !ok {
			t.Errorf("%s: no protocol asset", peer)
			continue
		}
		pp := c.Crypto.ProtocolProperties
		if c.Type != "cryptographic-asset" || pp == nil || pp.Type != w.typ || pp.Version != nil || c.Version != nil {
			t.Errorf("%s: %+v", peer, c)
			continue
		}
		if w.cipher == "" && pp.CipherSuites != nil || w.cipher != "" && (len(pp.CipherSuites) != 1 || pp.CipherSuites[0].Name != w.cipher) {
			t.Errorf("%s: cipher suites %+v", peer, pp.CipherSuites)
		}
		for name, v := range map[string]string{"pqcota:edge.role": w.role, "pqcota:edge.port": w.port, "pqcota:edge.protocol": w.proto,
			"pqcota:edge.first_seen": w.first, "pqcota:edge.observer": "n1"} {
			if got := prop(c.Properties, name); got != v {
				t.Errorf("%s: %s = %q, want %q", peer, name, got, v)
			}
		}
	}
	if c := m["10.0.0.4"]; prop(c.Properties, "pqcota:edge.observed_count") != "" || prop(c.Properties, "pqcota:edge.last_seen") != "" ||
		prop(c.Properties, "pqcota:negotiated_group") != "" {
		t.Errorf("empty values were filled in: %+v", c.Properties)
	}
	if c := m["10.0.0.2:443"]; prop(c.Properties, "pqcota:edge.peer_node") != "n2" || prop(c.Properties, "pqcota:edge.observed_count") != "3" ||
		prop(c.Properties, "pqcota:edge.last_seen") != "2026-12-09T23:05:00Z" {
		t.Errorf("client record: %+v", c.Properties)
	}
}

// E3: 앱을 잡은 기록만 그 앱이 dependsOn한다. 못 잡은 기록에는 앱을 지어 붙이지 않고 「밝히지 못했다」고 적는다.
// 라이브러리와 통신 기록 사이에는 관계가 없다(앱 키가 같아도).
func TestEdgeApplications(t *testing.T) {
	in := testInput()
	in.Snapshot.Edges = edgeSamples()
	in.Snapshot.Findings[0].AppKeys = append(in.Snapshot.Findings[0].AppKeys, "/usr/bin/openssl")
	b, d, _ := build(t, in)
	m := byPeer(edgeComps(t, b))
	client := m["10.0.0.2:443"]
	if prop(client.Properties, "pqcota:app_key") != "/usr/bin/openssl" || prop(client.Properties, "pqcota:app_key_kind") != "exe-path" {
		t.Errorf("client app: %+v", client.Properties)
	}
	if s := m["10.0.0.9"]; prop(s.Properties, "pqcota:app_key") != "" || !strings.Contains(prop(s.Properties, "pqcota:app_key.note"), "does not mean there is none") {
		t.Errorf("server without app: %+v", s.Properties)
	}
	var appDeps []string
	for _, dp := range d.Dependencies {
		for _, r := range append(dp.DependsOn, dp.Provides...) {
			if strings.HasPrefix(r, "edge:") && dp.Ref != "application:/usr/bin/openssl" {
				t.Errorf("%s relates to a connection record %s", dp.Ref, r)
			}
		}
		if strings.HasPrefix(dp.Ref, "edge:") {
			t.Errorf("a connection record has relations: %+v", dp)
		}
		if dp.Ref == "application:/usr/bin/openssl" {
			appDeps = dp.DependsOn
		}
	}
	if len(appDeps) != 2 || !contains(appDeps, client.BomRef) || !contains(appDeps, "finding:f-ssl-shared") {
		t.Errorf("application dependsOn %v", appDeps)
	}
}

// E6: bom-ref는 EdgeIdentity의 필드 전부를 경계가 보존되는 JSON 배열로 해시한다. 협상 그룹·cipher·탐지 방법·
// 앱 키 종류만 다른 기록, 구분자 문자가 든 값도 모두 남는다. 같은 동일성은 정규화처럼 합친다(횟수 합, 시각 넓힘).
// 입력 순서가 달라도 같은 바이트다.
func TestEdgeRefsDoNotCollide(t *testing.T) {
	base := func() *discoveryv1.ObservedEdge {
		return &discoveryv1.ObservedEdge{SrcNodeId: "n1", DstAddr: "10.0.0.2:443", Port: 443,
			Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS, Role: discoveryv1.EdgeRole_EDGE_ROLE_CLIENT,
			NegotiatedGroup: "x25519", Cipher: "TLS_AES_256_GCM_SHA384", ObservedCount: 1}
	}
	group, cipher, method, kind := base(), base(), base(), base()
	group.NegotiatedGroup = "X25519MLKEM768"
	cipher.Cipher = "TLS_AES_128_GCM_SHA256"
	method.DetectionMethod = commonv1.DetectionMethod_DETECTION_METHOD_RUNTIME_INTROSPECTION
	kind.AppKey, kind.AppKeyKind = "/usr/bin/openssl", "exe-path"
	kind2 := proto.Clone(kind).(*discoveryv1.ObservedEdge)
	kind2.AppKeyKind = "systemd-unit"
	// 「|」로 이어 붙였다면 같은 문자열이 되는 두 기록
	sepA, sepB := base(), base()
	sepA.NegotiatedGroup, sepA.Cipher = "a|b", "c"
	sepB.NegotiatedGroup, sepB.Cipher = "a", "b|c"
	dupA, dupB := base(), base()
	dupA.DstAddr, dupB.DstAddr = "10.0.0.7:443", "10.0.0.7:443"
	dupA.ObservedCount, dupB.ObservedCount = 2, 3
	dupA.FirstSeen, dupA.LastSeen = timestamppb.New(seenFirst), timestamppb.New(seenFirst)
	dupB.FirstSeen, dupB.LastSeen = timestamppb.New(seenLast), timestamppb.New(seenLast)
	es := []*discoveryv1.ObservedEdge{base(), group, cipher, method, kind, kind2, sepA, sepB, dupA, dupB}

	b, _, sum := build(t, edgeInput(es))
	if sum.Edges != 9 {
		t.Fatalf("edges %d, want 9 (10 records, two with one identity)", sum.Edges)
	}
	cs := edgeComps(t, b)
	refs := map[string]bool{}
	pat := regexp.MustCompile(`^edge:[0-9a-f]{64}$`)
	groups := map[string]int{}
	for _, c := range cs {
		if !pat.MatchString(c.BomRef) || refs[c.BomRef] {
			t.Errorf("bad or repeated bom-ref %q", c.BomRef)
		}
		refs[c.BomRef] = true
		groups[prop(c.Properties, "pqcota:negotiated_group")+"/"+c.Crypto.ProtocolProperties.CipherSuites[0].Name]++
		if prop(c.Properties, "pqcota:edge.peer_address") == "10.0.0.7:443" {
			if prop(c.Properties, "pqcota:edge.observed_count") != "5" || prop(c.Properties, "pqcota:edge.first_seen") != "2026-12-09T23:00:00Z" ||
				prop(c.Properties, "pqcota:edge.last_seen") != "2026-12-09T23:05:00Z" {
				t.Errorf("same identity not merged like normalize: %+v", c.Properties)
			}
		}
	}
	if groups["X25519MLKEM768/TLS_AES_256_GCM_SHA384"] != 1 || groups["x25519/TLS_AES_128_GCM_SHA256"] != 1 ||
		groups["a|b/c"] != 1 || groups["a/b|c"] != 1 {
		t.Errorf("records that differ only in group or cipher did not both stay: %v", groups)
	}
	if es[8].GetObservedCount() != 2 {
		t.Error("the input was changed")
	}

	rev := make([]*discoveryv1.ObservedEdge, len(es))
	for i, e := range es {
		rev[len(es)-1-i] = e
	}
	b2, _, _ := build(t, edgeInput(rev))
	// 내용 지문은 스냅샷의 것이고, 동일성이 같은 두 기록(dupA·dupB)의 저장 순서까지 담는다. 그것만 가리고 견준다.
	fp := regexp.MustCompile(`("pqcota:snapshot.content_fingerprint(?:_v2)?",\s*"value": ")[0-9a-f]+`)
	if x, y := fp.ReplaceAll(b, []byte("${1}X")), fp.ReplaceAll(b2, []byte("${1}X")); !bytes.Equal(x, y) {
		t.Error("the input order changed the bytes")
	}
	// 동일성이 겹치지 않으면 지문까지 같다. 구분자가 든 두 기록(sepA·sepB)은 뺀다: 지문 v1은 정렬 키를 「|」로
	// 잇기 때문에 그 둘을 같은 키로 본다(이 패키지 밖의 기존 규칙이다).
	uniq := es[:6]
	u1, _, _ := build(t, edgeInput(uniq))
	urev := make([]*discoveryv1.ObservedEdge, len(uniq))
	for i, e := range uniq {
		urev[len(uniq)-1-i] = e
	}
	u2, _, _ := build(t, edgeInput(urev))
	if !bytes.Equal(u1, u2) {
		t.Error("the input order changed the bytes (no repeated identity)")
	}
}

// E8: 등급은 협상 그룹에서 매긴 파생값이라 pqcota: 속성에만 있다. 그룹이 없으면 「unknown」이지 고전이 아니다.
func TestEdgePostureStaysProperty(t *testing.T) {
	b, _, _ := build(t, edgeInput(edgeSamples()))
	m := byPeer(edgeComps(t, b))
	for peer, want := range map[string]string{"10.0.0.2:443": "pqc-hybrid", "10.0.0.9": "classical", "10.0.0.3:443": "unknown", "10.0.0.5:8443": "classical"} {
		if got := prop(m[peer].Properties, "pqcota:quantum_posture"); got != want {
			t.Errorf("%s posture %q, want %q", peer, got, want)
		}
	}
	if bytes.Contains(b, []byte(`"quantumSecurityLevel"`)) || bytes.Contains(b, []byte(`"nistQuantumSecurityLevel"`)) {
		t.Error("the grade was moved into a standard field")
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}
