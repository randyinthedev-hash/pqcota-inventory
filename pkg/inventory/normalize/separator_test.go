// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package normalize_test

// 구분자로 잇던 키(계획 2026-12-18-pipe-separator, K1·K4)의 시험. 값에 `|`가 들어도 서로 다른 기록·자산이 겹치지
// 않고, `|`가 없는 입력은 v0.28.0과 같은 결과다.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/normalize"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func edgeResult(edges ...*discoveryv1.ObservedEdge) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{
		Envelope:      &commonv1.Envelope{TargetNodeId: "n1", CollectorId: "network-collector", CollectedAt: timestamppb.New(time.Unix(1, 0))},
		CbomCyclonedx: []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`), CyclonedxSpecVersion: "1.6",
		ObservedEdges: edges,
	}
}

// P1 ★ K1: 옛 `|` 키로는 같던 두 기록이 둘로 남고, 횟수는 각자의 것이다.
func TestEdgesWithPipeStayApart(t *testing.T) {
	for name, pair := range map[string][2]*discoveryv1.ObservedEdge{
		"앱 키와 종류": {
			{SrcNodeId: "n1", AppKey: "/opt/a|b", AppKeyKind: "exe-path", ObservedCount: 2},
			{SrcNodeId: "n1", AppKey: "/opt/a", AppKeyKind: "b|exe-path", ObservedCount: 5},
		},
		"cipher와 앱": {
			{SrcNodeId: "n1", Cipher: "x|", AppKey: "y", ObservedCount: 2},
			{SrcNodeId: "n1", Cipher: "x", AppKey: "|y", ObservedCount: 5},
		},
	} {
		snap := normalizeOne(t, edgeResult(pair[0], pair[1]))
		if len(snap.Edges) != 2 {
			t.Fatalf("%s: 기록 %d개 — 둘이 하나로 합쳐졌다", name, len(snap.Edges))
		}
		got := map[string]uint64{}
		for _, e := range snap.Edges {
			got[e.GetAppKey()+"\x00"+e.GetCipher()] = e.GetObservedCount()
		}
		for _, e := range pair {
			if got[e.GetAppKey()+"\x00"+e.GetCipher()] != e.GetObservedCount() {
				t.Errorf("%s: %q의 횟수가 %d, want %d", name, e.GetAppKey(), got[e.GetAppKey()+"\x00"+e.GetCipher()], e.GetObservedCount())
			}
		}
	}
}

// P2 `|`가 없는 입력에서는 합친 기록 집합과 횟수가 v0.28.0(문자열 키)과 같다.
func TestEdgeMergeWithoutPipeMatchesOldKey(t *testing.T) {
	vals := []string{"", "a", "b", "n1", "db", "x25519", "TLS_AES_128_GCM_SHA256", "/usr/sbin/nginx", "exe-path"}
	r := rand.New(rand.NewSource(2))
	pv := func() string { return vals[r.Intn(len(vals))] }
	oldKey := func(e *discoveryv1.ObservedEdge) string {
		return strings.Join([]string{e.GetSrcNodeId(), e.GetDstNodeId(), e.GetDstAddr(), fmt.Sprint(e.GetPort()),
			e.GetProtocol().String(), e.GetRole().String(), e.GetDetectionMethod().String(),
			e.GetNegotiatedGroup(), e.GetCipher(), e.GetAppKey(), e.GetAppKeyKind()}, "|")
	}
	for round := 0; round < 200; round++ {
		var es []*discoveryv1.ObservedEdge
		for i := r.Intn(12); i > 0; i-- {
			es = append(es, &discoveryv1.ObservedEdge{SrcNodeId: pv(), DstNodeId: pv(), Port: uint32(r.Intn(2) * 443),
				Protocol: discoveryv1.NetworkProtocol(r.Intn(2)), NegotiatedGroup: pv(), Cipher: pv(), AppKey: pv(), AppKeyKind: pv(),
				ObservedCount: uint64(1 + r.Intn(3))})
		}
		want := map[string]uint64{}
		for _, e := range es {
			want[oldKey(e)] += e.GetObservedCount()
		}
		snap := normalizeOne(t, edgeResult(es...))
		got := map[string]uint64{}
		for _, e := range snap.Edges {
			got[oldKey(e)] += e.GetObservedCount()
		}
		if len(got) != len(want) || len(snap.Edges) != len(want) {
			t.Fatalf("#%d 기록 수가 다르다: got %d want %d", round, len(snap.Edges), len(want))
		}
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("#%d %q 횟수 %d, want %d", round, k, got[k], v)
			}
		}
	}
}

func sslResultFork(node string, cs ...[3]string) *discoveryv1.CollectionResult { // cs: {이름, fork, 경로}
	type prop struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type comp struct {
		Type       string `json:"type"`
		Name       string `json:"name"`
		Properties []prop `json:"properties"`
	}
	var comps []comp
	for _, c := range cs {
		props := []prop{{"pqcota:crypto_runtime", "openssl"}, {"pqcota:openssl.version", "3.0.13"}}
		if c[1] != "" {
			props = append(props, prop{"pqcota:openssl.fork", c[1]})
		}
		if c[2] != "" {
			props = append(props, prop{"pqcota:openssl.path", c[2]})
		}
		comps = append(comps, comp{"cryptographic-asset", c[0], props})
	}
	b, _ := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps})
	return &discoveryv1.CollectionResult{
		Envelope:      &commonv1.Envelope{CollectorId: "openssl-collector", TargetNodeId: node, CollectedAt: timestamppb.New(time.Unix(1, 0))},
		CbomCyclonedx: b,
	}
}

// P10 `|`가 없는 입력의 finding id는 v0.28.0의 식과 같다(sha256(노드|이름|런타임|fork[|경로])).
func TestFindingIDWithoutPipeUnchanged(t *testing.T) {
	vals := []string{"", "a", "OpenSSL", "BoringSSL", "/usr/lib/libssl.so.3", "libssl.so.3", "web-01", "host://local"}
	r := rand.New(rand.NewSource(10))
	pv := func() string { return vals[r.Intn(len(vals))] }
	for i := 0; i < 300; i++ {
		node, name, fork, path := pv(), pv(), pv(), pv()
		if node == "" || name == "" {
			continue
		}
		snap, err := normalize.Normalize([]*discoveryv1.CollectionResult{sslResultFork(node, [3]string{name, fork, path})}, "s", node, normalize.RulesetVersion, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		parts := []string{node, name, "openssl", fork}
		if path != "" {
			parts = append(parts, path)
		}
		sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
		if got, want := snap.Findings[0].GetId(), hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("id가 바뀌었다: %v → %s, want %s", parts, got, want)
		}
	}
}

// P11 ★ K4: (경로 "/p", fork 없음)과 (경로 없음, fork "|/p")는 옛 식으로 같은 id였다. 이제 둘로 남는다.
func TestFindingIDWithPipeStaysApart(t *testing.T) {
	snap := normalizeOne(t, sslResultFork("n1", [3]string{"libssl.so.3", "", "/p"}, [3]string{"libssl.so.3", "|/p", ""}))
	if len(snap.Findings) != 2 {
		t.Fatalf("finding %d개 — 두 자산이 한 id가 됐다", len(snap.Findings))
	}
	ids := []string{snap.Findings[0].GetId(), snap.Findings[1].GetId()}
	sort.Strings(ids)
	old := sha256.Sum256([]byte("n1|libssl.so.3|openssl||/p"))
	if ids[0] != hex.EncodeToString(old[:]) && ids[1] != hex.EncodeToString(old[:]) {
		t.Error("`|`가 없는 쪽(경로 /p)의 id가 옛 식과 다르다")
	}
	if strings.Contains(snap.Completeness.GetNote(), "differs") {
		t.Errorf("충돌로 알렸다: %s", snap.Completeness.GetNote())
	}
}
