// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package normalize

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
)

// JCA 식별 1단계(규칙 판 v4). 배포본 하나(finding 하나)에 설정 변형 목록(instances)을 싣는다.
//
// 수집기가 배포본마다 결과 하나를 내고, 그 안의 JVM을 변형으로 묶어 `pqcota:jca.instances`로 나른다.
// 정규화는 변형마다 강화 값을 계산하고 finding 한 장의 값을 정한다. **아무것도 버리지 않고, 가장 나쁜 값으로
// 접지 않는다.**

// jcaInstanceProp — `pqcota:jca.instances` 배열의 원소(계약 README의 속성 표).
type jcaInstanceProp struct {
	VariantKey         string `json:"variantKey"`
	JavaHome           string `json:"javaHome"`
	SecurityProperties struct {
		Set   bool   `json:"set"`
		Value string `json:"value"`
	} `json:"securityProperties"`
	ChainObserved bool     `json:"chainObserved"`
	ProviderSet   []string `json:"providerSet"`
	PqcServices   string   `json:"pqcServices"`
	ModeCounts    []struct {
		Mode  string `json:"mode"`
		Count uint32 `json:"count"`
	} `json:"modeCounts"`
	Count uint32 `json:"count"`
	// v0.29.0 수집기(pqcota#12). 옛 수집기의 입력에는 없다 — 그때 이 칸들은 빈 값이다.
	JdkRuntime  *jdkProp       `json:"jdkRuntime"`
	JdkRelease  *jdkProp       `json:"jdkRelease"`
	JdkMismatch []string       `json:"jdkMismatch"`
	Providers   []providerProp `json:"providers"`
}

type jdkProp struct {
	Vendor         string `json:"vendor"`
	VendorVersion  string `json:"vendorVersion"`
	Version        string `json:"version"`
	RuntimeVersion string `json:"runtimeVersion"`
}

func (j *jdkProp) contract() *discoveryv1.JdkIdentity {
	if j == nil {
		return nil
	}
	return &discoveryv1.JdkIdentity{Vendor: j.Vendor, VendorVersion: j.VendorVersion, Version: j.Version, RuntimeVersion: j.RuntimeVersion}
}

type providerProp struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	VersionMethod string   `json:"versionMethod"`
	ClassName     string   `json:"className"`
	ServicesSeen  bool     `json:"servicesSeen"`
	PqcServices   []string `json:"pqcServices"`
}

func versionMethodOf(s string) (discoveryv1.JcaVersionMethod, bool) {
	switch s {
	case "":
		return discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_UNSPECIFIED, true
	case "str":
		return discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_STR, true
	case "double":
		return discoveryv1.JcaVersionMethod_JCA_VERSION_METHOD_VERSION_DOUBLE, true
	}
	return 0, false
}

// jdkMismatchOf — 두 출처에 모두 값이 있는데 다른 판 칸("version", "runtime_version"). 수집기와 같은 규칙이다 —
// 수집기가 보낸 목록이 이것과 다르면 거부한다. 공급자 칸은 비교하지 않는다(같은 JDK에서도 문자열이 다른 배포판이 있다).
func jdkMismatchOf(rt, rel *jdkProp) []string {
	if rt == nil || rel == nil {
		return nil
	}
	var out []string
	if rt.Version != "" && rel.Version != "" && rt.Version != rel.Version {
		out = append(out, "version")
	}
	if rt.RuntimeVersion != "" && rel.RuntimeVersion != "" && rt.RuntimeVersion != rel.RuntimeVersion {
		out = append(out, "runtime_version")
	}
	return out
}

var fullSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// variesValue — 변형끼리 값이 다를 때 finding 한 장에 적는 사실. 하나로 접지 않는다.
func variesValue(n int) string { return fmt.Sprintf("varies (%d variants)", n) }

// unobservedValue — 체인을 보지 못한 변형의 강화 값. 없다는 뜻이 아니다(§2.6).
const unobservedValue = "unknown"

// parseJcaInstances — 속성을 계약 타입으로. 꼴이 틀리면 거부한다(서명된 수집기 출력이 깨졌다는 뜻이다).
// 결과는 variant_key 순, mode_counts는 모드 열거값 순이다. 입력 순서와 무관하다.
func parseJcaInstances(raw string) ([]*discoveryv1.JcaInstance, error) {
	var in []jcaInstanceProp
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil, err
	}
	if len(in) == 0 {
		return nil, fmt.Errorf("no instances")
	}
	seen := map[string]bool{}
	var out []*discoveryv1.JcaInstance
	for i, p := range in {
		if !fullSHA256.MatchString(p.VariantKey) {
			return nil, fmt.Errorf("instance %d: variantKey must be a full lowercase SHA-256", i)
		}
		if seen[p.VariantKey] {
			return nil, fmt.Errorf("instance %d: variantKey %s appears twice", i, p.VariantKey[:12])
		}
		seen[p.VariantKey] = true
		if !p.ChainObserved && len(p.ProviderSet) > 0 {
			return nil, fmt.Errorf("instance %d: a chain is given although chainObserved is false", i)
		}
		if !p.ChainObserved && len(p.Providers) > 0 {
			return nil, fmt.Errorf("instance %d: providers are given although chainObserved is false", i)
		}
		if len(p.Providers) > 0 {
			if len(p.Providers) != len(p.ProviderSet) {
				return nil, fmt.Errorf("instance %d: %d providers but providerSet has %d", i, len(p.Providers), len(p.ProviderSet))
			}
			for k, pp := range p.Providers {
				if pp.Name != p.ProviderSet[k] {
					return nil, fmt.Errorf("instance %d: provider %d is %q but providerSet says %q", i, k, pp.Name, p.ProviderSet[k])
				}
			}
		}
		if want := jdkMismatchOf(p.JdkRuntime, p.JdkRelease); !sameStrings(want, p.JdkMismatch) {
			return nil, fmt.Errorf("instance %d: jdkMismatch %q does not match the two JDK sources (%q)", i, p.JdkMismatch, want)
		}
		counts := map[commonv1.JcaRegistrationMode]uint32{}
		var sum uint32
		for _, m := range p.ModeCounts {
			mode, ok := registrationModeOf(m.Mode)
			if !ok {
				return nil, fmt.Errorf("instance %d: unknown mode %q", i, m.Mode)
			}
			counts[mode] += m.Count
			sum += m.Count
		}
		if p.Count == 0 || sum != p.Count {
			return nil, fmt.Errorf("instance %d: count %d does not equal the sum of modeCounts %d", i, p.Count, sum)
		}
		inst := &discoveryv1.JcaInstance{
			VariantKey:            p.VariantKey,
			JavaHome:              p.JavaHome,
			SecurityPropertiesSet: p.SecurityProperties.Set,
			SecurityProperties:    p.SecurityProperties.Value,
			ChainObserved:         p.ChainObserved,
			ProviderSet:           p.ProviderSet,
			Count:                 p.Count,
			JdkRuntime:            p.JdkRuntime.contract(),
			JdkRelease:            p.JdkRelease.contract(),
			JdkMismatch:           p.JdkMismatch,
		}
		for k, pp := range p.Providers {
			vm, ok := versionMethodOf(pp.VersionMethod)
			if !ok {
				return nil, fmt.Errorf("instance %d: provider %d: unknown versionMethod %q", i, k, pp.VersionMethod)
			}
			if !pp.ServicesSeen && len(pp.PqcServices) > 0 {
				return nil, fmt.Errorf("instance %d: provider %d: PQC services are given although servicesSeen is false", i, k)
			}
			svc := append([]string(nil), pp.PqcServices...)
			sort.Strings(svc)
			inst.Providers = append(inst.Providers, &discoveryv1.JcaProvider{Name: pp.Name, Version: pp.Version, VersionMethod: vm,
				ClassName: pp.ClassName, ServicesSeen: pp.ServicesSeen, PqcServices: svc})
		}
		var modes []commonv1.JcaRegistrationMode
		for m, c := range counts {
			if c > 0 {
				modes = append(modes, m)
			}
		}
		sort.Slice(modes, func(a, b int) bool { return modes[a] < modes[b] })
		for _, m := range modes {
			inst.ModeCounts = append(inst.ModeCounts, &discoveryv1.JcaModeCount{Mode: m, Count: counts[m]})
		}
		if len(modes) == 1 {
			inst.RegistrationMode = modes[0]
		}
		if p.ChainObserved {
			inst.FipsValidation, inst.PqcReadiness = jcaEnrichment(p.ProviderSet, jcaServices(p.PqcServices))
		} else {
			inst.FipsValidation, inst.PqcReadiness = unobservedValue, unobservedValue
		}
		out = append(out, inst)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].GetVariantKey() < out[b].GetVariantKey() })
	return out, nil
}

// summarizeInstances — finding 한 장의 값.
//   - provider_set: 모든 변형을 관측했고 체인이 하나면 그 체인, 아니면 빈 값(체인은 instances에 있다).
//   - readiness·FIPS: 모든 변형이 같으면 그 값, 다르면 「varies (N variants)」. 미관측 변형은 unknown으로 센다.
//   - registration_mode: 모든 JVM이 같은 모드면 그 값, 섞이면 UNSPECIFIED.
func summarizeInstances(insts []*discoveryv1.JcaInstance) (chain []string, mode commonv1.JcaRegistrationMode, fips, readiness string) {
	chains := map[string][]string{}
	unobserved := false
	modes := map[commonv1.JcaRegistrationMode]bool{}
	fipsSet, readySet := map[string]bool{}, map[string]bool{}
	for _, in := range insts {
		if in.GetChainObserved() {
			b, _ := json.Marshal(in.GetProviderSet())
			chains[string(b)] = in.GetProviderSet()
		} else {
			unobserved = true
		}
		for _, mc := range in.GetModeCounts() {
			modes[mc.GetMode()] = true
		}
		fipsSet[in.GetFipsValidation()] = true
		readySet[in.GetPqcReadiness()] = true
	}
	if !unobserved && len(chains) == 1 {
		for _, c := range chains {
			chain = c
		}
	}
	if len(modes) == 1 {
		for m := range modes {
			mode = m
		}
	}
	fips, readiness = variesValue(len(insts)), variesValue(len(insts))
	if len(fipsSet) == 1 {
		fips = insts[0].GetFipsValidation()
	}
	if len(readySet) == 1 {
		readiness = insts[0].GetPqcReadiness()
	}
	return chain, mode, fips, readiness
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ── JDK·프로바이더 요약(pqcota#12, 규칙 판 v5) ──────────────────────────────────────────
//
// 계획 2026-12-20-jca-versions §3.3. finding 한 장의 값은 **모든 변형에서 확인했고 같을 때만** 그 값이다. 그 밖에는
// 알려진 값을 적지 않고 사유를 적는다. 사유 셋은 따로 센다 — 변형끼리 값이 다른 것, 한 변형 안에서 두 출처가 다른 것,
// 그 값을 모르는 변형이 있는 것. 하나로 접으면 「일부만 안다」가 「모두 같다」로, 「출처가 다르다」가 「변형이 여럿이다」로
// 읽힌다.

type summaryState int

const (
	stateUnknown  summaryState = iota // 그 값을 모른다(출처가 없거나 칸이 비었다)
	stateDisagree                     // 한 변형 안에서 두 출처의 판이 다르다
	stateValue                        // 값 하나
)

type variantValue struct {
	state summaryState
	value string
}

// summarize — 변형마다의 상태로 finding 한 장의 값. single이 참이면 모든 변형에서 값을 확인했고 같다(value가 그 값).
// 거짓이면 value는 사유다. 모든 변형이 모르면 사유도 빈 값이다(옛 수집기의 입력과 같다).
func summarize(vs []variantValue) (value string, single bool) {
	n := len(vs)
	unknown, disagree := 0, 0
	values := map[string]bool{}
	var one string
	for _, v := range vs {
		switch v.state {
		case stateUnknown:
			unknown++
		case stateDisagree:
			disagree++
		default:
			values[v.value] = true
			one = v.value
		}
	}
	if unknown == n {
		return "", false
	}
	if unknown == 0 && disagree == 0 && len(values) == 1 {
		return one, true
	}
	var parts []string
	if len(values) >= 2 {
		parts = append(parts, variesValue(n))
	}
	if disagree > 0 {
		parts = append(parts, fmt.Sprintf("sources disagree in %d of %d variants", disagree, n))
	}
	if unknown > 0 {
		parts = append(parts, fmt.Sprintf("not observed in %d of %d variants", unknown, n))
	}
	return strings.Join(parts, "; "), false
}

// vendorOf — 변형의 공급자. 두 출처를 비교하지 않는다(J0: Temurin 8은 같은 JDK에서 "Temurin"과 "Eclipse Adoptium").
// 둘이 다르면 둘 다 보이는 값 하나로 적는다. 실행 중 JVM 쪽을 먼저 쓴다.
func vendorOf(in *discoveryv1.JcaInstance) variantValue {
	rt, rel := in.GetJdkRuntime().GetVendor(), in.GetJdkRelease().GetVendor()
	switch {
	case rt == "" && rel == "":
		return variantValue{state: stateUnknown}
	case rt == "":
		return variantValue{stateValue, rel}
	case rel == "" || rel == rt:
		return variantValue{stateValue, rt}
	}
	return variantValue{stateValue, rt + " (release file: " + rel + ")"}
}

// versionOf — 변형의 판. 두 출처의 판 칸 가운데 하나라도 다르면(jdk_mismatch) 출처 불일치다 — 어느 쪽이 맞는지 고르지 않는다.
func versionOf(in *discoveryv1.JcaInstance) variantValue {
	if len(in.GetJdkMismatch()) > 0 {
		return variantValue{state: stateDisagree}
	}
	v := in.GetJdkRuntime().GetVersion()
	if v == "" {
		v = in.GetJdkRelease().GetVersion()
	}
	if v == "" {
		return variantValue{state: stateUnknown}
	}
	return variantValue{stateValue, v}
}

// summarizeJdk — finding의 jdk_vendor·jdk_version.
func summarizeJdk(insts []*discoveryv1.JcaInstance) (vendor, version string) {
	var vs, ws []variantValue
	for _, in := range insts {
		vs = append(vs, vendorOf(in))
		ws = append(ws, versionOf(in))
	}
	vendor, _ = summarize(vs)
	version, _ = summarize(ws)
	return vendor, version
}

// summarizeProviders — finding의 providers와 providers_summary. 모든 변형의 프로바이더 구조를 알고 그것이 하나뿐일
// 때만 그 체인이다. 구조는 여섯 칸 전부(순서 포함)로 견준다 — 변형 키와 같은 기준이다. 구조를 모르는 변형은 체인을
// 보지 못했거나, 체인은 봤지만 구조를 싣지 않은 옛 수집기의 입력이다.
func summarizeProviders(insts []*discoveryv1.JcaInstance) ([]*discoveryv1.JcaProvider, string) {
	var vs []variantValue
	var first []*discoveryv1.JcaProvider
	for _, in := range insts {
		known := in.GetChainObserved() && (len(in.GetProviders()) > 0 || len(in.GetProviderSet()) == 0)
		if !known {
			vs = append(vs, variantValue{state: stateUnknown})
			continue
		}
		if first == nil {
			first = in.GetProviders()
		}
		vs = append(vs, variantValue{stateValue, providersKey(in.GetProviders())})
	}
	reason, single := summarize(vs)
	if single {
		return first, ""
	}
	return nil, reason
}

func providersKey(ps []*discoveryv1.JcaProvider) string {
	type p struct {
		Name, Version, Method, Class string
		Seen                         bool
		Svc                          []string
	}
	out := make([]p, 0, len(ps))
	for _, x := range ps {
		out = append(out, p{x.GetName(), x.GetVersion(), x.GetVersionMethod().String(), x.GetClassName(), x.GetServicesSeen(), x.GetPqcServices()})
	}
	b, _ := json.Marshal(out)
	return string(b)
}

func registrationModeOf(s string) (commonv1.JcaRegistrationMode, bool) {
	switch s {
	case "":
		return commonv1.JcaRegistrationMode_JCA_REGISTRATION_MODE_UNSPECIFIED, true
	case "static", "dynamic", "explicit":
		return parseRegistrationMode(s), true
	}
	return 0, false
}

// jcaFindingIDFormat — 새 JCA finding id 형식의 판. 나중에 꼴을 바꿀 때 판을 가르는 자리다.
const jcaFindingIDFormat = "pqcota-finding-id/jca-1"

// jcaFindingID — app_key_kind가 있는 새 JCA 입력의 id. 해시 입력 **전체**를 필드 순서가 고정된 구조로
// 직렬화한다. 옛 findingID처럼 `|`로 이으면 키 값(JAR 경로 등)에 `|`가 들어갈 때 필드 경계가 모호해진다.
// 이 직렬화가 보존하는 것은 새 형식 안의 필드 경계다. 옛 이음과 바이트가 다르다는 보장까지 하지는 않는다.
func jcaFindingID(node, name, runtime, kind string) string {
	b, _ := json.Marshal(struct {
		Format     string `json:"format"`
		Node       string `json:"node"`
		Component  string `json:"component"`
		Runtime    string `json:"runtime"`
		AppKeyKind string `json:"app_key_kind"`
	}{jcaFindingIDFormat, node, name, runtime, kind})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
