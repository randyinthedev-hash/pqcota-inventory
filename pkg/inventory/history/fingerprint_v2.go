// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
)

// SnapshotContentFormatV2 — 내용 지문 v2의 규격 판. v0.29.0부터 **접는 기준**이다(같은 노드·같은 규칙 판에서 v2가
// 같으면 새 스냅샷을 만들지 않는다). v1은 참조와 호환을 위해 그대로 계산해 저장한다.
//
// v1과 다른 점은 셋이다.
//   - 인코딩: 줄마다 칸 수를 앞에 적고(`<n>;`), 칸마다 길이를 앞에 적는다(`<바이트 수>:<값>`). 목록·구조는 같은
//     꼴로 인코딩한 바이트를 한 칸에 담는다. 그래서 어떤 값에 `|`·`,`·NUL·줄바꿈이 들어도 경계가 옮겨지지 않고,
//     바이트에서 원래 칸을 되읽을 수 있다(단사). v1은 NUL로 끊고 목록을 `,`·`|`로 이었다.
//   - 정렬: finding은 id 순, id가 같으면 그 finding의 v2 바이트 순이다. 기록은 [CompareEdges] 순이다. 그래서 같은
//     내용이면 입력 순서와 무관하게 같은 값이다. 정규화를 거치지 않고 [Store.Append]로 바로 들어온 스냅샷에도 성립한다.
//   - 범위: v1이 덮는 칸에 더해 pqcota#12의 JCA 칸(변형의 JDK 두 출처·판 불일치·프로바이더 구조, 배포본의
//     providers·providers_summary)을 덮는다. 그 밖의 범위는 v1과 같다.
//
// **v2도 닫힌다.** 이미 있는 값의 바이트를 바꾸지 않는다. TestContentHashV2Golden이 고정 입력의 값으로 잰다.
// 칸을 더하면 v3이다.
const SnapshotContentFormatV2 = "pqcota-snapshot-content/v2"

// ContentHashV2 — v2 내용 지문(hex SHA-256).
func ContentHashV2(s *Snapshot) string {
	sum := sha256.Sum256(contentBytesV2(s))
	return hex.EncodeToString(sum[:])
}

// contentBytesV2 — v2가 해시하는 바이트. 시험이 되읽기(단사)를 재려고 직접 부른다.
func contentBytesV2(s *Snapshot) []byte {
	var out bytes.Buffer
	out.Write(v2line("V", SnapshotContentFormatV2))
	out.Write(v2line("R", s.RulesetVersion))
	out.Write(v2line("X", strconv.Itoa(s.ExcludedByScope)))

	type enc struct {
		id string
		b  []byte
	}
	fs := make([]enc, 0, len(s.Findings))
	for _, f := range s.Findings {
		fs = append(fs, enc{f.GetId(), findingBytesV2(f)})
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].id != fs[j].id {
			return fs[i].id < fs[j].id
		}
		return bytes.Compare(fs[i].b, fs[j].b) < 0
	})
	for _, f := range fs {
		out.Write(f.b)
	}

	es := append([]*discoveryv1.ObservedEdge(nil), s.Edges...)
	// 모든 안정 필드가 같으면 줄 바이트도 같으므로 동률의 순서는 결과에 영향을 주지 않는다.
	sort.SliceStable(es, func(i, j int) bool { return CompareEdges(es[i], es[j]) < 0 })
	for _, e := range es {
		out.Write(v2line("E", e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), strconv.FormatUint(uint64(e.GetPort()), 10),
			e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
			e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind()))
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
		out.Write(v2line("C", v2list(cov...), v2list(miss...), c.GetNote()))
	}
	return out.Bytes()
}

// findingBytesV2 — finding 하나의 v2 줄들(F 다음에 O·J·JI·N).
func findingBytesV2(f *discoveryv1.Finding) []byte {
	var b bytes.Buffer
	keys := append([]string(nil), f.GetAppKeys()...)
	sort.Strings(keys)
	b.Write(v2line("F", f.GetId(), f.GetCryptoRuntime().String(), f.GetUsageContext().String(),
		f.GetDetectionMethod().String(), f.GetEvidenceStrength().String(), f.GetAlgorithm(),
		f.GetPqcReadiness(), f.GetFipsValidation(), f.GetRemediationClass(), v2list(keys...)))
	if o := f.GetOpenssl(); o != nil {
		b.Write(v2line("O", o.GetLib(), o.GetFork(), o.GetVersion(), o.GetBindingMode().String()))
	}
	if j := f.GetJca(); j != nil {
		// provider_set·providers는 순서에 뜻이 있다(우선순위 협상) — 정렬하지 않는다.
		b.Write(v2line("J", j.GetJdkVendor(), j.GetJdkVersion(), v2list(j.GetProviderSet()...), j.GetRegistrationMode().String(),
			j.GetAppKeyKind(), j.GetObservationScope(), v2providers(j.GetProviders()), j.GetProvidersSummary()))
		ins := make([][]byte, 0, len(j.GetInstances()))
		keysOf := make([]string, 0, len(j.GetInstances()))
		for _, in := range j.GetInstances() {
			ins = append(ins, v2instance(in))
			keysOf = append(keysOf, in.GetVariantKey())
		}
		idx := make([]int, len(ins))
		for i := range idx {
			idx[i] = i
		}
		sort.SliceStable(idx, func(a, c int) bool {
			if keysOf[idx[a]] != keysOf[idx[c]] {
				return keysOf[idx[a]] < keysOf[idx[c]]
			}
			return bytes.Compare(ins[idx[a]], ins[idx[c]]) < 0
		})
		for _, i := range idx {
			b.Write(ins[i])
		}
	}
	if c := f.GetCng(); c != nil {
		// 둘 다 관측한 순서 그대로다(v1과 같다).
		algs := make([]string, 0, len(c.GetAlgorithms()))
		for _, a := range c.GetAlgorithms() {
			algs = append(algs, v2list(a.GetName(), a.GetClass(), v2list(a.GetProviders()...)))
		}
		b.Write(v2line("N", v2list(c.GetProviderSet()...), v2list(algs...)))
	}
	return b.Bytes()
}

func v2instance(in *discoveryv1.JcaInstance) []byte {
	type mc struct {
		mode  string
		count uint32
	}
	var mcs []mc
	for _, m := range in.GetModeCounts() {
		mcs = append(mcs, mc{m.GetMode().String(), m.GetCount()})
	}
	sort.SliceStable(mcs, func(a, b int) bool {
		if mcs[a].mode != mcs[b].mode {
			return mcs[a].mode < mcs[b].mode
		}
		return mcs[a].count < mcs[b].count
	})
	modes := make([]string, 0, len(mcs))
	for _, m := range mcs {
		modes = append(modes, v2list(m.mode, strconv.FormatUint(uint64(m.count), 10)))
	}
	return v2line("JI", in.GetVariantKey(), in.GetJavaHome(), v2bool(in.GetSecurityPropertiesSet()), in.GetSecurityProperties(),
		v2bool(in.GetChainObserved()), v2list(in.GetProviderSet()...), in.GetRegistrationMode().String(),
		in.GetPqcReadiness(), in.GetFipsValidation(), strconv.FormatUint(uint64(in.GetCount()), 10), v2list(modes...),
		v2jdk(in.GetJdkRuntime()), v2jdk(in.GetJdkRelease()), v2list(in.GetJdkMismatch()...), v2providers(in.GetProviders()))
}

// v2jdk — 없음과 빈 값을 가른다: 없으면 칸이 없는 목록, 있으면 네 칸.
func v2jdk(j *discoveryv1.JdkIdentity) string {
	if j == nil {
		return v2list()
	}
	return v2list(j.GetVendor(), j.GetVendorVersion(), j.GetVersion(), j.GetRuntimeVersion())
}

func v2providers(ps []*discoveryv1.JcaProvider) string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, v2list(p.GetName(), p.GetVersion(), p.GetVersionMethod().String(), p.GetClassName(),
			v2bool(p.GetServicesSeen()), v2list(p.GetPqcServices()...)))
	}
	return v2list(out...)
}

func v2bool(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// v2list — 칸 목록 하나의 인코딩: `<칸 수>;` 뒤에 칸마다 `<바이트 수>:<값>`.
func v2list(fields ...string) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%d;", len(fields))
	for _, f := range fields {
		fmt.Fprintf(&b, "%d:", len(f))
		b.WriteString(f)
	}
	return b.String()
}

// v2line — 줄 하나: 종류 표지와 칸들을 한 목록으로 인코딩하고 줄바꿈으로 맺는다. 줄바꿈은 읽기 쉬우라고 둘 뿐이고
// 경계는 칸 수와 길이가 정한다.
func v2line(kind string, fields ...string) []byte {
	return []byte(v2list(append([]string{kind}, fields...)...) + "\n")
}
