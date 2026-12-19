// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package cbomexport

// pqcota#12(계획 2026-12-20-jca-versions §3.6): JDK 요약·프로바이더 구조·변형마다의 두 출처를 JSON 속성으로 낸다.

import (
	"encoding/json"
	"testing"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/ingest"
)

func jcaComponent(t *testing.T, j *discoveryv1.JcaAxes) []property {
	t.Helper()
	in := testInput()
	for _, f := range in.Snapshot.Findings {
		if f.GetId() == "f-jca" {
			f.RuntimeAxes = &discoveryv1.Finding_Jca{Jca: j}
		}
	}
	b, d, _ := build(t, in)
	if v := ingest.ValidateCBOM(b); !v.OK {
		t.Fatalf("validate %+v", v)
	}
	for _, c := range d.Components {
		if c.BomRef == "finding:f-jca" {
			return c.Properties
		}
	}
	t.Fatal("no jca component")
	return nil
}

func TestJcaVersionProperties(t *testing.T) {
	bc := &discoveryv1.JcaProvider{Name: "BC", Version: "1.84", VersionMethod: discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR,
		ClassName: "org.bouncycastle.jce.provider.BouncyCastleProvider", ServicesSeen: true, PqcServices: []string{"ML-DSA-65"}}
	inst := &discoveryv1.JcaInstance{VariantKey: "k1", Count: 1, ChainObserved: true, ProviderSet: []string{"BC"},
		RegistrationMode: commonv1.JcaRegistrationMode_JCA_REGISTRATION_MODE_DYNAMIC,
		JdkRuntime:       &discoveryv1.JdkIdentity{Vendor: "Eclipse Adoptium", Version: "21.0.5", RuntimeVersion: "21.0.5+11"},
		JdkRelease:       &discoveryv1.JdkIdentity{Vendor: "Eclipse Adoptium", Version: "21.0.6", RuntimeVersion: "21.0.6+7"},
		JdkMismatch:      []string{"version", "runtime_version"}, Providers: []*discoveryv1.JcaProvider{bc}}
	ps := jcaComponent(t, &discoveryv1.JcaAxes{ProviderSet: []string{"BC"}, JdkVendor: "Eclipse Adoptium",
		JdkVersion: "sources disagree in 1 of 1 variants", Providers: []*discoveryv1.JcaProvider{bc}, Instances: []*discoveryv1.JcaInstance{inst}})
	if prop(ps, "pqcota:jca.jdk_version") != "sources disagree in 1 of 1 variants" {
		t.Errorf("jdk_version %q", prop(ps, "pqcota:jca.jdk_version"))
	}
	var provs []map[string]any
	if err := json.Unmarshal([]byte(prop(ps, "pqcota:jca.providers")), &provs); err != nil || len(provs) != 1 ||
		provs[0]["version"] != "1.84" || provs[0]["versionMethod"] != "str" || provs[0]["servicesSeen"] != true {
		t.Errorf("providers %v %q", err, prop(ps, "pqcota:jca.providers"))
	}
	if prop(ps, "pqcota:jca.providers_summary") != "" {
		t.Error("summary given although providers are known")
	}
	var det struct {
		VariantKey  string
		JdkRuntime  struct{ Version string }
		JdkRelease  struct{ Version string }
		JdkMismatch []string
		Providers   []map[string]any
	}
	if err := json.Unmarshal([]byte(prop(ps, "pqcota:jca.instance.detail")), &det); err != nil || det.VariantKey != "k1" ||
		det.JdkRuntime.Version != "21.0.5" || det.JdkRelease.Version != "21.0.6" || len(det.JdkMismatch) != 2 || len(det.Providers) != 1 {
		t.Errorf("instance.detail %v %q", err, prop(ps, "pqcota:jca.instance.detail"))
	}
	if prop(ps, "pqcota:jca.instance") == "" {
		t.Error("the old instance property is gone")
	}

	// 공통 체인이 없으면 사유만 나간다.
	ps = jcaComponent(t, &discoveryv1.JcaAxes{ProviderSet: []string{"BC"}, ProvidersSummary: "varies (2 variants)"})
	if prop(ps, "pqcota:jca.providers") != "" || prop(ps, "pqcota:jca.providers_summary") != "varies (2 variants)" {
		t.Errorf("summary case: %q %q", prop(ps, "pqcota:jca.providers"), prop(ps, "pqcota:jca.providers_summary"))
	}
}

// 옛 수집기의 변형(새 칸이 모두 비었다)에는 새 속성을 내지 않는다.
func TestJcaVersionPropertiesAbsentForOldInput(t *testing.T) {
	inst := &discoveryv1.JcaInstance{VariantKey: "k1", Count: 1, ChainObserved: true, ProviderSet: []string{"BC"}}
	ps := jcaComponent(t, &discoveryv1.JcaAxes{ProviderSet: []string{"BC"}, Instances: []*discoveryv1.JcaInstance{inst}})
	for _, n := range []string{"pqcota:jca.providers", "pqcota:jca.providers_summary", "pqcota:jca.instance.detail"} {
		if prop(ps, n) != "" {
			t.Errorf("%s is set for old input", n)
		}
	}
}
