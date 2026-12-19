// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package normalize_test

// JCA JDK 판과 프로바이더별 판(pqcota#12, 규칙 판 v5). 계획 2026-12-20-jca-versions §3.3·§5.
//
// 요약의 세 사유를 따로 잰다: 변형끼리 값이 다르다(varies), 한 변형 안에서 두 출처의 판이 다르다(sources disagree),
// 그 값을 모르는 변형이 있다(not observed). 알려진 값 하나를 전체 값처럼 적지 않는다.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/normalize"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type jdk struct {
	Vendor         string `json:"vendor"`
	VendorVersion  string `json:"vendorVersion"`
	Version        string `json:"version"`
	RuntimeVersion string `json:"runtimeVersion"`
}

type prov struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	VersionMethod string   `json:"versionMethod"`
	ClassName     string   `json:"className"`
	ServicesSeen  bool     `json:"servicesSeen"`
	PqcServices   []string `json:"pqcServices"`
}

type vInst struct {
	seed        string
	observed    bool
	mode        string // dynamic·static·""(미관측)
	rt, rel     *jdk
	mismatch    []string
	providers   []prov
	noProviders bool // 옛 수집기: 체인은 봤지만 구조를 싣지 않았다
}

func versionsResult(t *testing.T, vs ...vInst) []byte {
	t.Helper()
	type mc struct {
		Mode  string `json:"mode"`
		Count uint32 `json:"count"`
	}
	type in struct {
		VariantKey         string         `json:"variantKey"`
		JavaHome           string         `json:"javaHome"`
		SecurityProperties map[string]any `json:"securityProperties"`
		ChainObserved      bool           `json:"chainObserved"`
		ProviderSet        []string       `json:"providerSet,omitempty"`
		PqcServices        string         `json:"pqcServices,omitempty"`
		ModeCounts         []mc           `json:"modeCounts"`
		Count              uint32         `json:"count"`
		JdkRuntime         *jdk           `json:"jdkRuntime,omitempty"`
		JdkRelease         *jdk           `json:"jdkRelease,omitempty"`
		JdkMismatch        []string       `json:"jdkMismatch,omitempty"`
		Providers          []prov         `json:"providers,omitempty"`
	}
	var out []in
	for _, v := range vs {
		x := in{VariantKey: vk(v.seed), JavaHome: "/opt/jdk", SecurityProperties: map[string]any{"set": false, "value": ""},
			ChainObserved: v.observed, ModeCounts: []mc{{v.mode, 1}}, Count: 1, JdkRuntime: v.rt, JdkRelease: v.rel, JdkMismatch: v.mismatch}
		if v.observed {
			for _, p := range v.providers {
				x.ProviderSet = append(x.ProviderSet, p.Name)
			}
			if !v.noProviders {
				x.Providers = v.providers
			}
		} else {
			x.Providers = v.providers // 거부 시험: 체인을 못 봤는데 구조를 싣는 깨진 입력
		}
		out = append(out, x)
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// normalizeVersions — 변형 목록 하나로 배포본 결과를 만들어 정규화한다. 거부하면 오류를 돌려준다.
func normalizeVersions(t *testing.T, vs ...vInst) (*discoveryv1.Finding, error) {
	t.Helper()
	props := []map[string]string{
		{"name": "pqcota:crypto_runtime", "value": "jca"},
		{"name": "pqcota:detection_method", "value": "runtime-introspection"},
		{"name": "pqcota:jca.app_key_kind", "value": "jar-path"},
		{"name": "pqcota:jca.instances", "value": string(versionsResult(t, vs...))},
	}
	doc := map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6",
		"components": []any{map[string]any{"type": "cryptographic-asset", "name": "jca-provider-chain@/opt/pay/app.jar", "properties": props}}}
	b, _ := json.Marshal(doc)
	r := &discoveryv1.CollectionResult{
		Envelope:      &commonv1.Envelope{TargetNodeId: "n1", CollectorId: "jvm-collector", CollectedAt: timestamppb.New(time.Unix(1800000000, 0))},
		CbomCyclonedx: b,
	}
	snap, err := normalize.Normalize([]*discoveryv1.CollectionResult{r}, "s", "n1", normalize.RulesetVersion, nil, nil)
	if err != nil {
		return nil, err
	}
	if len(snap.Findings) != 1 {
		t.Fatalf("findings %d", len(snap.Findings))
	}
	return snap.Findings[0], nil
}

func mustVersions(t *testing.T, vs ...vInst) *discoveryv1.JcaAxes {
	t.Helper()
	f, err := normalizeVersions(t, vs...)
	if err != nil {
		t.Fatal(err)
	}
	return f.GetJca()
}

var (
	sun   = prov{Name: "SUN", Version: "21", VersionMethod: "str", ClassName: "sun.security.provider.Sun", ServicesSeen: true}
	bc184 = prov{Name: "BC", Version: "1.84", VersionMethod: "str", ClassName: "org.bouncycastle.jce.provider.BouncyCastleProvider", ServicesSeen: true, PqcServices: []string{"ML-DSA-65", "ML-KEM-768"}}
	bc185 = prov{Name: "BC", Version: "1.85", VersionMethod: "str", ClassName: "org.bouncycastle.jce.provider.BouncyCastleProvider", ServicesSeen: true, PqcServices: []string{"ML-DSA-65", "ML-KEM-768"}}
	t21   = &jdk{Vendor: "Eclipse Adoptium", VendorVersion: "Temurin-21.0.13+9", Version: "21.0.13", RuntimeVersion: "21.0.13+9-LTS"}
	t17   = &jdk{Vendor: "Eclipse Adoptium", VendorVersion: "Temurin-17.0.19+10", Version: "17.0.19", RuntimeVersion: "17.0.19+10"}
)

func attachedV(seed string, rt, rel *jdk, ps ...prov) vInst {
	return vInst{seed: seed, observed: true, mode: "dynamic", rt: rt, rel: rel, providers: ps}
}

func unobservedV(seed string, rel *jdk) vInst { return vInst{seed: seed, mode: "", rel: rel} }

// 모든 변형에서 확인했고 같을 때만 단일 값이다.
func TestJdkSummarySingleOnlyWhenAllKnownAndEqual(t *testing.T) {
	j := mustVersions(t, attachedV("a", t21, t21, sun, bc184), attachedV("b", t21, t21, sun, bc184))
	if j.GetJdkVendor() != "Eclipse Adoptium" || j.GetJdkVersion() != "21.0.13" {
		t.Errorf("vendor %q version %q", j.GetJdkVendor(), j.GetJdkVersion())
	}
	if len(j.GetProviders()) != 2 || j.GetProviders()[1].GetVersion() != "1.84" || j.GetProvidersSummary() != "" {
		t.Errorf("providers %v summary %q", j.GetProviders(), j.GetProvidersSummary())
	}
}

// J5b ★ JVM 둘 가운데 하나만 판을 안다 — 그 판을 finding 전체의 판으로 적지 않는다.
func TestJdkSummaryPartiallyUnobserved(t *testing.T) {
	j := mustVersions(t, attachedV("a", t21, nil, sun), unobservedV("b", nil))
	if j.GetJdkVersion() != "not observed in 1 of 2 variants" || j.GetJdkVendor() != "not observed in 1 of 2 variants" {
		t.Errorf("version %q vendor %q", j.GetJdkVersion(), j.GetJdkVendor())
	}
	if len(j.GetProviders()) != 0 || j.GetProvidersSummary() != "not observed in 1 of 2 variants" {
		t.Errorf("providers %v summary %q", j.GetProviders(), j.GetProvidersSummary())
	}
	// 미관측 변형이라도 release를 읽었으면 그 값은 안다.
	j = mustVersions(t, attachedV("a", t21, t21, sun), unobservedV("b", t21))
	if j.GetJdkVersion() != "21.0.13" {
		t.Errorf("release of the unobserved JVM was ignored: %q", j.GetJdkVersion())
	}
}

// J5 ★ 한 변형 안의 출처 불일치는 varies가 아니다. 변형은 하나다.
func TestJdkSummarySourcesDisagree(t *testing.T) {
	rt := &jdk{Vendor: "Eclipse Adoptium", Version: "21.0.5", RuntimeVersion: "21.0.5+11-LTS"}
	rel := &jdk{Vendor: "Eclipse Adoptium", Version: "21.0.6", RuntimeVersion: "21.0.6+7-LTS"}
	v := attachedV("a", rt, rel, sun)
	v.mismatch = []string{"version", "runtime_version"}
	j := mustVersions(t, v)
	if j.GetJdkVersion() != "sources disagree in 1 of 1 variants" {
		t.Errorf("version %q", j.GetJdkVersion())
	}
	if strings.Contains(j.GetJdkVersion(), "varies") {
		t.Error("a single variant was reported as varies")
	}
	if j.GetJdkVendor() != "Eclipse Adoptium" {
		t.Errorf("vendor %q", j.GetJdkVendor())
	}
	if got := j.GetInstances()[0]; got.GetJdkRuntime().GetVersion() != "21.0.5" || got.GetJdkRelease().GetVersion() != "21.0.6" {
		t.Errorf("both sources must be kept: %v %v", got.GetJdkRuntime(), got.GetJdkRelease())
	}
	// 판 빌드만 달라도(같은 version, 다른 runtime_version) 판을 확정하지 않는다.
	rt2 := &jdk{Version: "21.0.13", RuntimeVersion: "21.0.13+9"}
	rel2 := &jdk{Version: "21.0.13", RuntimeVersion: "21.0.13+10"}
	v = attachedV("a", rt2, rel2, sun)
	v.mismatch = []string{"runtime_version"}
	if j := mustVersions(t, v); j.GetJdkVersion() != "sources disagree in 1 of 1 variants" {
		t.Errorf("runtime_version mismatch: %q", j.GetJdkVersion())
	}
}

// J6·J5c 변형끼리 다른 것과 모르는 변형이 함께 있으면 둘 다 적는다. 알려진 값은 적지 않는다.
func TestJdkSummaryVariesAndUnobserved(t *testing.T) {
	j := mustVersions(t, attachedV("a", t21, t21, sun), attachedV("b", t17, t17, sun))
	if j.GetJdkVersion() != "varies (2 variants)" || j.GetJdkVendor() != "Eclipse Adoptium" {
		t.Errorf("version %q vendor %q", j.GetJdkVersion(), j.GetJdkVendor())
	}
	j = mustVersions(t, attachedV("a", t21, t21, sun), attachedV("b", t17, t17, sun), unobservedV("c", nil))
	if j.GetJdkVersion() != "varies (3 variants); not observed in 1 of 3 variants" {
		t.Errorf("version %q", j.GetJdkVersion())
	}
	bad := attachedV("d", &jdk{Version: "21.0.5"}, &jdk{Version: "21.0.6"}, sun)
	bad.mismatch = []string{"version"}
	j = mustVersions(t, attachedV("a", t21, t21, sun), attachedV("b", t17, t17, sun), bad, unobservedV("c", nil))
	if j.GetJdkVersion() != "varies (4 variants); sources disagree in 1 of 4 variants; not observed in 1 of 4 variants" {
		t.Errorf("version %q", j.GetJdkVersion())
	}
}

// 공급자는 비교하지 않는다. 두 출처가 다르면 둘 다 보이는 값 하나로 적는다(J0: Temurin 8).
func TestJdkVendorBothSourcesShown(t *testing.T) {
	j := mustVersions(t, attachedV("a", &jdk{Vendor: "Temurin", Version: "1.8.0_492"}, &jdk{Vendor: "Eclipse Adoptium", Version: "1.8.0_492"}, sun))
	if j.GetJdkVendor() != "Temurin (release file: Eclipse Adoptium)" || j.GetJdkVersion() != "1.8.0_492" {
		t.Errorf("vendor %q version %q", j.GetJdkVendor(), j.GetJdkVersion())
	}
}

// J7 이름 체인은 같고 BC 판만 다른 변형 둘: provider_set은 차고 providers는 빈다.
func TestProvidersVaryWhileNameChainIsOne(t *testing.T) {
	j := mustVersions(t, attachedV("a", t21, t21, sun, bc184), attachedV("b", t21, t21, sun, bc185))
	if strings.Join(j.GetProviderSet(), ",") != "SUN,BC" {
		t.Errorf("provider_set %v", j.GetProviderSet())
	}
	if len(j.GetProviders()) != 0 || j.GetProvidersSummary() != "varies (2 variants)" {
		t.Errorf("providers %v summary %q", j.GetProviders(), j.GetProvidersSummary())
	}
}

// J7b ★ 공통 체인 판정은 여섯 칸 전부로 한다. 판을 읽은 방법·서비스를 봤는지·PQC 서비스 하나만 달라도 하나가 아니다.
func TestProvidersCommonChainUsesEveryField(t *testing.T) {
	for name, mut := range map[string]func(*prov){
		"판을 읽은 방법": func(p *prov) { p.VersionMethod = "double" },
		"서비스를 봤는지": func(p *prov) { p.ServicesSeen, p.PqcServices = false, nil },
		"PQC 서비스":  func(p *prov) { p.PqcServices = []string{"ML-KEM-768"} },
		"클래스":      func(p *prov) { p.ClassName = "other" },
	} {
		other := bc184
		mut(&other)
		j := mustVersions(t, attachedV("a", t21, t21, sun, bc184), attachedV("b", t21, t21, sun, other))
		if len(j.GetProviders()) != 0 || j.GetProvidersSummary() != "varies (2 variants)" {
			t.Errorf("%s: providers %v summary %q", name, j.GetProviders(), j.GetProvidersSummary())
		}
	}
}

// J9 옛 수집기의 입력(새 칸 없음): 새 요약 칸은 모두 빈 값이다. finding id는 새 칸과 무관하다.
func TestOldCollectorInputLeavesNewFieldsEmpty(t *testing.T) {
	old := attachedV("a", nil, nil, sun, bc184)
	old.noProviders = true
	f, err := normalizeVersions(t, old)
	if err != nil {
		t.Fatal(err)
	}
	j := f.GetJca()
	if j.GetJdkVendor() != "" || j.GetJdkVersion() != "" || len(j.GetProviders()) != 0 || j.GetProvidersSummary() != "" {
		t.Errorf("old input got values: %q %q %v %q", j.GetJdkVendor(), j.GetJdkVersion(), j.GetProviders(), j.GetProvidersSummary())
	}
	if strings.Join(j.GetProviderSet(), ",") != "SUN,BC" {
		t.Errorf("provider_set %v", j.GetProviderSet())
	}
	g, _ := normalizeVersions(t, attachedV("a", t21, t21, sun, bc184))
	if g.GetId() != f.GetId() {
		t.Error("the finding id depends on the new fields")
	}
}

// J15 ★ 서명된 수집기 출력이 깨졌다는 뜻인 입력은 거부한다.
func TestVersionsRejectBrokenInput(t *testing.T) {
	for name, vs := range map[string][]vInst{
		"체인을 못 봤는데 구조가 있다": {func() vInst {
			v := attachedV("a", nil, nil, sun)
			v.observed = false
			v.mode = ""
			return v
		}()},
		"jdkMismatch가 두 출처와 다르다": {func() vInst {
			v := attachedV("a", &jdk{Version: "21.0.5"}, &jdk{Version: "21.0.6"}, sun)
			return v // mismatch를 비워 보냈다
		}()},
		"없는 불일치를 적었다": {func() vInst {
			v := attachedV("a", t21, t21, sun)
			v.mismatch = []string{"version"}
			return v
		}()},
		"모르는 판 읽기 방법":       {attachedV("a", nil, nil, prov{Name: "SUN", VersionMethod: "float"})},
		"서비스를 못 봤는데 목록이 있다": {attachedV("a", nil, nil, prov{Name: "SUN", PqcServices: []string{"ML-KEM"}})},
	} {
		if _, err := normalizeVersions(t, vs...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
