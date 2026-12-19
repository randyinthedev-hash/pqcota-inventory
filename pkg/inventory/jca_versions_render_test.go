// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package inventory_test

// pqcota#12(계획 2026-12-20-jca-versions §3.5·J12): 화면과 -diff의 JCA 줄.

import (
	"strings"
	"testing"
	"time"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

func jcaSnap(id string, seq int64, bcVersion string) *history.Snapshot {
	bc := &discoveryv1.JcaProvider{Name: "BC", Version: bcVersion, VersionMethod: discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR, ServicesSeen: true}
	sun := &discoveryv1.JcaProvider{Name: "SUN", Version: "21", VersionMethod: discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR, ServicesSeen: true}
	jdk := &discoveryv1.JdkIdentity{Vendor: "Eclipse Adoptium", Version: "21.0.13", RuntimeVersion: "21.0.13+9-LTS"}
	inst := &discoveryv1.JcaInstance{VariantKey: strings.Repeat(bcVersion[len(bcVersion)-1:], 64), Count: 1, ChainObserved: true,
		ProviderSet: []string{"SUN", "BC"}, JdkRuntime: jdk, JdkRelease: jdk, Providers: []*discoveryv1.JcaProvider{sun, bc},
		ModeCounts: []*discoveryv1.JcaModeCount{{Mode: commonv1.JcaRegistrationMode_JCA_REGISTRATION_MODE_DYNAMIC, Count: 1}}}
	f := &discoveryv1.Finding{Id: "jca-1", CryptoRuntime: commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA, PqcReadiness: "ready",
		RuntimeAxes: &discoveryv1.Finding_Jca{Jca: &discoveryv1.JcaAxes{ProviderSet: []string{"SUN", "BC"}, JdkVendor: "Eclipse Adoptium",
			JdkVersion: "21.0.13", Providers: []*discoveryv1.JcaProvider{sun, bc}, Instances: []*discoveryv1.JcaInstance{inst}, AppKeyKind: "jar-path"}}}
	return &history.Snapshot{ID: id, NodeID: "n1", Seq: seq, RulesetVersion: "pqcota-enrich/v5",
		CreatedAt: time.Date(2026, 12, 20, 0, 0, int(seq), 0, time.UTC), Findings: []*discoveryv1.Finding{f}}
}

// J12 ★ BC 판만 바뀐 두 스냅샷: 같은 자산이 changed이고, 바뀐 판이 보인다. 두 지문이 다르고 finding id는 같다.
func TestDiffShowsProviderVersionChange(t *testing.T) {
	a, b := jcaSnap("a", 1, "1.84"), jcaSnap("b", 2, "1.85")
	out := inventory.RenderDiff(a, b)
	if !strings.Contains(out, "BC=1.85") || !strings.Contains(out, "BC=1.84") {
		t.Errorf("the version change is not visible:\n%s", out)
	}
	if strings.Contains(out, "no asset changes") {
		t.Errorf("reported as no change:\n%s", out)
	}
	if history.ContentHashV1(a) == history.ContentHashV1(b) || history.ContentHashV2(a) == history.ContentHashV2(b) {
		t.Error("a provider version change must change both fingerprints")
	}
	if a.Findings[0].GetId() != b.Findings[0].GetId() {
		t.Error("the finding id changed")
	}
}

// 화면: 요약 문자열은 정규화가 정한 그대로, 출처가 다른 변형은 두 값을 함께 보인다.
func TestRenderJdkLine(t *testing.T) {
	s := jcaSnap("a", 1, "1.84")
	j := s.Findings[0].GetJca()
	j.JdkVersion, j.Providers, j.ProvidersSummary = "sources disagree in 1 of 1 variants", nil, "varies (2 variants)"
	in := j.Instances[0]
	in.JdkRelease = &discoveryv1.JdkIdentity{Version: "21.0.14", RuntimeVersion: "21.0.14+7-LTS"}
	in.JdkMismatch = []string{"version", "runtime_version"}
	out := inventory.Render(s)
	for _, want := range []string{`jdk="sources disagree in 1 of 1 variants"`, `provider_versions="varies (2 variants)"`,
		"runtime=21.0.13+9-LTS release=21.0.14+7-LTS (sources disagree: version,runtime_version)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// 옛 스냅샷(새 칸 없음)의 줄은 바뀌지 않는다.
	old := jcaSnap("o", 1, "1.84")
	oj := old.Findings[0].GetJca()
	oj.JdkVendor, oj.JdkVersion, oj.Providers = "", "", nil
	oj.Instances[0].JdkRuntime, oj.Instances[0].JdkRelease, oj.Instances[0].Providers = nil, nil, nil
	if o := inventory.Render(old); strings.Contains(o, "jdk") || strings.Contains(o, "provider_versions") {
		t.Errorf("old snapshot line changed:\n%s", o)
	}
}
