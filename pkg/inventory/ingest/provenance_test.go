// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package ingest_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/scope"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/ingest"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// pqcota#9(계획 2026-12-04-observation-provenance): 관측과 원천 결과의 연결, 재적재의 멱등성. 시험 번호는 계획의 P1~P12.

var t0 = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

// pres — 노드 하나의 수집기 결과. 내용은 엣지 하나(dst로 구별)다.
func pres(node, collector string, at time.Time, dst string, count uint64) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{CollectorId: collector, TargetNodeId: node, CollectedAt: timestamppb.New(at),
			DetectionMethod: commonv1.DetectionMethod_DETECTION_METHOD_RUNTIME_INTROSPECTION},
		ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: node, DstAddr: dst, Port: 443, ObservedCount: count,
			Role: discoveryv1.EdgeRole_EDGE_ROLE_CLIENT, Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS}},
	}
}

func signed(t *testing.T, priv string, r *discoveryv1.CollectionResult) *discoveryv1.CollectionResult {
	t.Helper()
	cp := proto.Clone(r).(*discoveryv1.CollectionResult)
	sig, err := sign.Sign(priv, cp)
	if err != nil {
		t.Fatal(err)
	}
	cp.Envelope.Signature = sig
	return cp
}

// pgStore — 빈 스키마 하나를 search_path로 가리키는 PostgreSQL 저장소. PQCOTA_TEST_DSN이 없으면 nil.
func pgStore(t *testing.T) (*history.PgStore, *pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	if dsn == "" {
		return nil, nil, ""
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "pqcota_prov_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	st, err := history.NewPgStoreIn(ctx, dsn+sep+"search_path="+schema, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		st.Close()
		admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	return st, admin, schema
}

// eachStore — 메모리 저장소로 돌고, PQCOTA_TEST_DSN이 있으면 PostgreSQL로도 돈다.
func eachStore(t *testing.T, f func(t *testing.T, st history.Store)) {
	t.Run("mem", func(t *testing.T) { f(t, history.NewMemStore()) })
	t.Run("pg", func(t *testing.T) {
		st, _, _ := pgStore(t)
		if st == nil {
			t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres run")
		}
		f(t, st)
	})
}

type loadOpt func(*ingest.IngestOptions)

func load(t *testing.T, st history.Store, results []*discoveryv1.CollectionResult, opts ...loadOpt) *ingest.IngestReport {
	t.Helper()
	o := ingest.IngestOptions{SnapshotPrefix: "ingest-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		RulesetVersion: "pqcota-enrich/v4", Store: st}
	for _, f := range opts {
		f(&o)
	}
	rep, err := ingest.IngestWith(results, o)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func ledger(t *testing.T, st history.Store) history.ObservationLedger {
	t.Helper()
	l, ok := st.(history.ObservationLedger)
	if !ok {
		t.Fatal("store does not keep observation sources")
	}
	return l
}

func hashOf(r *discoveryv1.CollectionResult) string {
	return fmt.Sprintf("%x", sha256.Sum256(sign.CanonicalV2(r)))
}

// P1·P2·P7: 묶음 A를 적재하면 관측 1행·원천 결과 N건. 같은 A를 다시 적재하면 새 관측 없이 같은 관측을 돌려주고(시도는
// 따로), 옛 결과 A를 B 뒤에 다시 적재해도 현재 스냅샷이 B로 남는다.
func TestProvenanceLoadAndReload(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		a := []*discoveryv1.CollectionResult{
			pres("n1", "network-collector", t0, "10.0.0.2:443", 1),
			pres("n1", "openssl-collector", t0.Add(time.Minute), "10.0.0.3:443", 1),
		}
		rep := load(t, st, a)
		ref := rep.Observations["n1"]
		if ref.Seq == 0 || ref.Reused || rep.Changed != 1 {
			t.Fatalf("first load: %+v %+v", rep, ref)
		}
		l := ledger(t, st)
		srcs, err := l.ObservationSources(ref.Seq)
		if err != nil || len(srcs) != 2 {
			t.Fatalf("sources: %v %v", srcs, err)
		}
		for _, s := range srcs {
			if s.HashRule != history.ResultHashRule || len(s.Hash) != 64 || s.CollectedAt.IsZero() || s.CollectorID == "" {
				t.Errorf("source: %+v", s)
			}
		}

		rep2 := load(t, st, a)
		if r2 := rep2.Observations["n1"]; !r2.Reused || r2.Seq != ref.Seq || rep2.Reused != 1 || rep2.Changed != 0 {
			t.Fatalf("reload: %+v %+v", rep2, r2)
		}
		obs, _ := l.Observations("n1")
		if len(obs) != 1 || obs[0].Attempts != 2 {
			t.Fatalf("observations after reload: %+v", obs)
		}
		atts, _ := l.ObservationAttempts(ref.Seq)
		if len(atts) != 2 || atts[0].Outcome != history.OutcomeCreated || atts[1].Outcome != history.OutcomeReused {
			t.Fatalf("attempts: %+v", atts)
		}

		// P7: A → B → A. 옛 결과 A를 다시 적재해도 현재는 B다(새 관측 기록이 생기지 않으므로).
		b := []*discoveryv1.CollectionResult{pres("n1", "network-collector", t0.Add(time.Hour), "10.0.0.9:443", 1)}
		if repB := load(t, st, b); repB.Changed != 1 {
			t.Fatalf("B: %+v", repB)
		}
		latest, _ := st.Latest("n1")
		bSnap := latest.ID
		load(t, st, a)
		if cur, _ := st.Latest("n1"); cur.ID != bSnap {
			t.Errorf("reloading the older A moved the current snapshot to %s (want %s)", cur.ID, bSnap)
		}
	})
}

// P2a: 같은 A를 다른 규칙 판, 다른 자산 스코프 정책으로 처리하면 새 관측이고 reprocess_of가 처음 관측을 가리킨다.
// 원천 결과의 해시는 같고, 처음 관측과 그 연결은 바뀌지 않는다.
func TestProvenanceReprocessing(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		a := []*discoveryv1.CollectionResult{pres("n1", "network-collector", t0, "10.0.0.2:443", 1)}
		first := load(t, st, a).Observations["n1"]
		other := load(t, st, a, func(o *ingest.IngestOptions) { o.RulesetVersion = "pqcota-enrich/test-other" }).Observations["n1"]
		policy := load(t, st, a, func(o *ingest.IngestOptions) {
			o.AssetPolicy = &scope.AssetPolicy{Rules: []scope.AssetRule{{Exclude: true, Runtime: "openssl", Lib: "libnothing*"}}}
		}).Observations["n1"]
		l := ledger(t, st)
		for name, r := range map[string]history.ObservationRef{"ruleset": other, "asset policy": policy} {
			o, _ := l.Observation(r.Seq)
			if r.Reused || r.Seq == first.Seq || o == nil || o.ReprocessOf != first.Seq {
				t.Errorf("%s: %+v %+v", name, r, o)
			}
			s1, _ := l.ObservationSources(first.Seq)
			s2, _ := l.ObservationSources(r.Seq)
			if len(s1) != 1 || len(s2) != 1 || s1[0].Hash != s2[0].Hash {
				t.Errorf("%s: source hashes differ: %v %v", name, s1, s2)
			}
		}
		if o, _ := l.Observation(first.Seq); o.ReprocessOf != 0 || o.Attempts != 1 {
			t.Errorf("the first observation changed: %+v", o)
		}
	})
}

// P3·P4·P4a: 내용이 같고 수집 시각만 다른 B는 기존 스냅샷을 가리키는 새 관측. 한 묶음에서 노드 x는 새 결과, 노드 y는
// 이어 받은 결과면 x만 새 관측. 한 노드에서 수집기 하나만 새 결과면 새 관측이고 이어 받은 결과는 같은 원천 결과 행이다.
func TestProvenanceNewAndCarriedResults(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		l := ledger(t, st)
		a := pres("n1", "network-collector", t0, "10.0.0.2:443", 1)
		ra := load(t, st, []*discoveryv1.CollectionResult{a}).Observations["n1"]
		snapA, _ := st.Latest("n1")

		b := pres("n1", "network-collector", t0.Add(time.Hour), "10.0.0.2:443", 1) // P3
		rb := load(t, st, []*discoveryv1.CollectionResult{b})
		if r := rb.Observations["n1"]; r.Reused || r.Seq == ra.Seq || rb.Changed != 0 {
			t.Fatalf("P3: %+v", rb)
		}
		if cur, _ := st.Latest("n1"); cur.ID != snapA.ID {
			t.Errorf("P3: same content made a new snapshot %s", cur.ID)
		}
		srcB, _ := l.ObservationSources(rb.Observations["n1"].Seq)
		if len(srcB) != 1 || srcB[0].Hash != hashOf(b) || !srcB[0].CollectedAt.Equal(t0.Add(time.Hour)) {
			t.Errorf("P3: sources %+v", srcB)
		}

		y := pres("n2", "network-collector", t0, "10.0.0.5:443", 1)
		ry := load(t, st, []*discoveryv1.CollectionResult{y}).Observations["n2"]
		x := pres("n3", "network-collector", t0.Add(2*time.Hour), "10.0.0.6:443", 1)
		mixed := load(t, st, []*discoveryv1.CollectionResult{x, y}) // P4
		if mixed.Observations["n3"].Reused || !mixed.Observations["n2"].Reused || mixed.Observations["n2"].Seq != ry.Seq {
			t.Errorf("P4: %+v", mixed.Observations)
		}

		c := pres("n1", "openssl-collector", t0.Add(3*time.Hour), "10.0.0.7:443", 1) // P4a: b는 이어 받고 c만 새 것
		rc := load(t, st, []*discoveryv1.CollectionResult{b, c}).Observations["n1"]
		srcs, _ := l.ObservationSources(rc.Seq)
		if rc.Reused || len(srcs) != 2 {
			t.Fatalf("P4a: %+v %v", rc, srcs)
		}
		stored, _ := l.SourceResult(history.ResultHashRule, hashOf(b))
		for _, s := range srcs {
			if s.Hash == hashOf(b) && !s.StoredAt.Equal(stored.StoredAt) {
				t.Error("P4a: the carried result was stored again")
			}
		}
	})
}

// P5: 엣지의 last_seen만 다른 두 결과 — 스냅샷은 하나(내용 지문에서 빠진다), 관측마다 원천 결과에서 last_seen을 읽는다.
func TestProvenanceLastSeenPerObservation(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		l := ledger(t, st)
		mk := func(last time.Time) *discoveryv1.CollectionResult {
			r := pres("n1", "network-collector", t0, "10.0.0.2:443", 1)
			r.ObservedEdges[0].LastSeen = timestamppb.New(last)
			return r
		}
		r1 := load(t, st, []*discoveryv1.CollectionResult{mk(t0.Add(time.Minute))}).Observations["n1"]
		s1, _ := st.Latest("n1")
		r2 := load(t, st, []*discoveryv1.CollectionResult{mk(t0.Add(2 * time.Minute))}).Observations["n1"]
		s2, _ := st.Latest("n1")
		if r2.Reused || r1.Seq == r2.Seq || s1.ID != s2.ID {
			t.Fatalf("observations %d %d, snapshots %s %s", r1.Seq, r2.Seq, s1.ID, s2.ID)
		}
		for want, seq := range map[time.Time]int64{t0.Add(time.Minute): r1.Seq, t0.Add(2 * time.Minute): r2.Seq} {
			srcs, _ := l.ObservationSources(seq)
			full, _ := l.SourceResult(srcs[0].HashRule, srcs[0].Hash)
			if got := full.Result.GetObservedEdges()[0].GetLastSeen().AsTime(); !got.Equal(want) {
				t.Errorf("observation %d: last_seen %v, want %v", seq, got, want)
			}
		}
	})
}

// P10: 검증 키 없이 받은 묶음을 나중에 키로 검증해 다시 적재하면 관측은 재사용하고, 두 시도의 검증 사실은 따로 남는다.
// 원천 결과는 최초 수신본 그대로다. 키 값은 남지 않는다(지문만).
func TestProvenanceVerificationPerAttempt(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		l := ledger(t, st)
		pub1, priv1, _ := sign.Generate()
		pub2, priv2, _ := sign.Generate()
		base := pres("n1", "network-collector", t0, "10.0.0.2:443", 1)
		first := signed(t, priv1, base)  // 서명은 있지만 검증하지 않고 받는다
		second := signed(t, priv2, base) // 같은 내용을 다른 키로 서명
		if hashOf(first) != hashOf(second) {
			t.Fatal("the signature must not change the source hash")
		}
		r1 := load(t, st, []*discoveryv1.CollectionResult{first}).Observations["n1"]
		bound := map[string][]string{"network-collector": {pub2}}
		r2 := load(t, st, []*discoveryv1.CollectionResult{second}, func(o *ingest.IngestOptions) {
			o.VerifyCollector = func(r *discoveryv1.CollectionResult) error { return sign.VerifyBound(bound, r) }
			o.VerifyMode = history.VerifyModeNodeBound
			o.MatchKey = func(r *discoveryv1.CollectionResult) (string, bool) { return sign.MatchingKey([]string{pub2}, r) }
		}).Observations["n1"]
		if !r2.Reused || r2.Seq != r1.Seq {
			t.Fatalf("the verified reload did not reuse the observation: %+v %+v", r1, r2)
		}
		atts, _ := l.ObservationAttempts(r1.Seq)
		if len(atts) != 2 {
			t.Fatalf("attempts: %+v", atts)
		}
		u, v := atts[0].Sources[0].Receipts[0], atts[1].Sources[0].Receipts[0]
		if u.Verification != history.VerificationUnchecked || u.VerifyMode != history.VerifyModeNone || u.KeyFingerprint != "" ||
			u.Signature != first.GetEnvelope().GetSignature() {
			t.Errorf("unchecked attempt: %+v", u)
		}
		raw, _ := base64.StdEncoding.DecodeString(pub2)
		if v.Verification != history.VerificationVerified || v.VerifyMode != history.VerifyModeNodeBound ||
			v.KeyFingerprint != history.KeyFingerprint(raw) || v.Signature != second.GetEnvelope().GetSignature() {
			t.Errorf("verified attempt: %+v", v)
		}
		for _, s := range []string{v.KeyFingerprint, v.Signature, u.Signature} {
			if strings.Contains(s, pub1) || strings.Contains(s, pub2) {
				t.Error("a key value was stored")
			}
		}
		srcs, _ := l.ObservationSources(r1.Seq)
		full, _ := l.SourceResult(srcs[0].HashRule, srcs[0].Hash)
		if full.Result.GetEnvelope().GetSignature() != first.GetEnvelope().GetSignature() {
			t.Error("the source result is not the first received copy")
		}
	})
}

// P12: 같은 결과 파일이 묶음에 두 번 있고 순서가 바뀌어도 관측 키와 정규화 결과가 같다 — 관측도 observed_count도 늘지 않는다.
func TestProvenanceDuplicatesAndOrder(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		x := pres("n1", "network-collector", t0, "10.0.0.2:443", 3)
		y := pres("n1", "openssl-collector", t0.Add(time.Minute), "10.0.0.3:443", 1)
		first := load(t, st, []*discoveryv1.CollectionResult{x, y, x})
		if first.Duplicates != 1 {
			t.Errorf("duplicates %d, want 1", first.Duplicates)
		}
		snap, _ := st.Latest("n1")
		for _, e := range snap.Edges {
			if e.GetDstAddr() == "10.0.0.2:443" && e.GetObservedCount() != 3 {
				t.Errorf("observed_count %d, want 3 (the duplicate was counted twice)", e.GetObservedCount())
			}
		}
		again := load(t, st, []*discoveryv1.CollectionResult{y, x})
		if r := again.Observations["n1"]; !r.Reused || r.Seq != first.Observations["n1"].Seq {
			t.Errorf("reordered set without the duplicate: %+v", r)
		}
		atts, _ := ledger(t, st).ObservationAttempts(first.Observations["n1"].Seq)
		for _, s := range atts[0].Sources {
			if s.Hash == hashOf(x) && (s.Copies() != 2 || len(s.Receipts) != 1) {
				t.Errorf("copies %d in %d receipts, want 2 in 1", s.Copies(), len(s.Receipts))
			}
		}
	})
}

// P8: 같은 CBOM을 두 번 — 원천 결과 1건(수집기·수집 시각이 적히지 않음), 두 번째는 재사용.
func TestProvenanceCBOM(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		for i := 0; i < 2; i++ {
			if d, err := ingest.IngestCBOM([]byte(sampleCBOM), "n1", nil, "cbom-"+strconv.Itoa(i), "pqcota-enrich/v4", st); err != nil || d != ingest.Accepted {
				t.Fatalf("load %d: %v %v", i, d, err)
			}
		}
		l := ledger(t, st)
		obs, _ := l.Observations("n1")
		if len(obs) != 1 || obs[0].Attempts != 2 {
			t.Fatalf("observations: %+v", obs)
		}
		srcs, _ := l.ObservationSources(obs[0].Seq)
		if len(srcs) != 1 || srcs[0].CollectorID != "" || !srcs[0].CollectedAt.IsZero() {
			t.Errorf("sources: %+v", srcs)
		}
	})
}

// P11: 보존 정리 뒤. 지운 관측의 연결·시도·참조 없는 원천 결과가 사라지고, 남는 관측의 reprocess_of가 지운 관측을 가리켰으면
// 없어진다. 정리한 관측의 결과를 다시 적재하면 새 관측이다(멱등성은 보존 중인 관측에만).
func TestProvenancePrune(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		pr, ok := st.(history.Pruner)
		if !ok {
			t.Skip("store does not prune")
		}
		l := ledger(t, st)
		a := []*discoveryv1.CollectionResult{pres("n1", "network-collector", t0, "10.0.0.2:443", 1)}
		b := []*discoveryv1.CollectionResult{pres("n1", "network-collector", t0.Add(time.Hour), "10.0.0.3:443", 1)}
		c := []*discoveryv1.CollectionResult{pres("n1", "network-collector", t0.Add(2*time.Hour), "10.0.0.4:443", 1)}
		r1 := load(t, st, a).Observations["n1"]
		rb := load(t, st, b).Observations["n1"]
		load(t, st, c)
		other := func(o *ingest.IngestOptions) { o.RulesetVersion = "pqcota-enrich/test-other" }
		r2 := load(t, st, a, other).Observations["n1"] // A를 다른 규칙 판으로 — 이것이 현재이고 가장 나중 스냅샷
		if o, _ := l.Observation(r2.Seq); o.ReprocessOf != r1.Seq {
			t.Fatalf("reprocess_of %d, want %d", o.ReprocessOf, r1.Seq)
		}
		rep, err := pr.Prune(history.Policy{KeepLast: 1}, true)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Nodes) != 1 || rep.Nodes[0].Snapshots != 3 || rep.Nodes[0].LoadAttempts != 3 || rep.Nodes[0].SourceLinks != 3 ||
			rep.Nodes[0].SourceResults != 2 { // A는 남는 관측이 참조한다 — B·C의 원천 결과만
			t.Fatalf("prune report: %+v", rep.Nodes)
		}
		for _, seq := range []int64{r1.Seq, rb.Seq} {
			if o, _ := l.Observation(seq); o != nil {
				t.Errorf("observation %d survived", seq)
			}
			if atts, _ := l.ObservationAttempts(seq); len(atts) != 0 {
				t.Errorf("attempts of %d survived", seq)
			}
		}
		if s, _ := l.SourceResult(history.ResultHashRule, hashOf(b[0])); s != nil {
			t.Error("B's source result survived")
		}
		if s, _ := l.SourceResult(history.ResultHashRule, hashOf(a[0])); s == nil {
			t.Error("A's source result was removed while a kept observation refers to it")
		}
		if o, _ := l.Observation(r2.Seq); o == nil || o.ReprocessOf != 0 {
			t.Errorf("reprocess_of was not cleared: %+v", o)
		}
		if ev, _ := pr.RetentionEvents("n1"); len(ev) != 1 || ev[0].SourceResults != 2 || ev[0].LoadAttempts != 3 || ev[0].SourceLinks != 3 {
			t.Errorf("retention event: %+v", ev)
		}
		if r := load(t, st, a).Observations["n1"]; r.Reused || r.Seq == r1.Seq {
			t.Errorf("reloading a pruned observation's results reused it: %+v", r)
		}
	})
}

// P2b(PostgreSQL): 같은 묶음을 두 연결에서 동시에 적재해도 관측은 하나이고 두 호출이 같은 관측을 돌려준다. 유일 인덱스도
// 노드 잠금 없이 같은 관측 키의 두 번째 행을 막는다.
func TestProvenanceConcurrentLoadsPostgres(t *testing.T) {
	st, admin, schema := pgStore(t)
	if st == nil {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres integration test")
	}
	a := []*discoveryv1.CollectionResult{pres("n1", "network-collector", t0, "10.0.0.2:443", 1)}
	var wg sync.WaitGroup
	refs := make([]history.ObservationRef, 2)
	for i := range refs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rep, err := ingest.IngestWith(a, ingest.IngestOptions{SnapshotPrefix: "c" + strconv.Itoa(i), RulesetVersion: "pqcota-enrich/v4", Store: st})
			if err != nil {
				t.Error(err)
				return
			}
			refs[i] = rep.Observations["n1"]
		}(i)
	}
	wg.Wait()
	if refs[0].Seq == 0 || refs[0].Seq != refs[1].Seq || refs[0].Reused == refs[1].Reused {
		t.Fatalf("concurrent loads: %+v", refs)
	}
	if obs, _ := st.Observations("n1"); len(obs) != 1 {
		t.Fatalf("observations: %d", len(obs))
	}
	ctx := context.Background()
	q := `INSERT INTO ` + schema + `.pqcota_observations(org,node_id,snapshot_id,ruleset_ver,observation_key) VALUES('default','n9','s','r','k')`
	if _, err := admin.Exec(ctx, q); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "23505") {
		t.Errorf("the unique index did not stop a second row with the same observation key: %v", err)
	}
}

// P6(PostgreSQL): 원천 결과 저장 도중 실패하면 스냅샷·관측·연결·시도도 남지 않는다(한 트랜잭션).
func TestProvenanceFailureLeavesNothingPostgres(t *testing.T) {
	st, admin, schema := pgStore(t)
	if st == nil {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres integration test")
	}
	good := pres("n1", "network-collector", t0, "10.0.0.2:443", 1)
	bad := pres("n1", "network-collector", t0, "10.0.0.3:443", 1)
	bad.Envelope.CollectorId = "bad\xff" // 유효한 UTF-8이 아니다 — protojson이 거부한다
	in := history.ObservationInput{ProcessingKey: "p", Sources: []history.ReceivedSource{
		{SourceResult: history.SourceResult{HashRule: history.ResultHashRule, Hash: strings.Repeat("a", 64), NodeID: "n1", Result: good},
			Receipts: []history.Receipt{{Verification: history.VerificationUnchecked, VerifyMode: history.VerifyModeNone, Copies: 1}}},
		{SourceResult: history.SourceResult{HashRule: history.ResultHashRule, Hash: strings.Repeat("b", 64), NodeID: "n1", Result: bad},
			Receipts: []history.Receipt{{Verification: history.VerificationUnchecked, VerifyMode: history.VerifyModeNone, Copies: 1}}},
	}}
	snap := &history.Snapshot{ID: "s1", NodeID: "n1", RulesetVersion: "r"}
	if _, err := st.AppendObservation(snap, in); err == nil {
		t.Fatal("the bad source did not fail")
	}
	for _, tb := range []string{"pqcota_snapshots", "pqcota_observations", "pqcota_source_results", "pqcota_observation_sources",
		"pqcota_load_attempts", "pqcota_load_attempt_sources"} {
		var n int
		if err := admin.QueryRow(context.Background(), "SELECT count(*) FROM "+schema+"."+tb).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows (%v)", tb, n, err)
		}
	}
}

// P9(PostgreSQL): 출처 없이 쓴 관측(옛 경로, 업그레이드 전의 행)은 출처 열이 빈 채로 조회된다.
func TestProvenanceLegacyRowsPostgres(t *testing.T) {
	st, _, _ := pgStore(t)
	if st == nil {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres integration test")
	}
	if err := st.Append(&history.Snapshot{ID: "old", NodeID: "n1", RulesetVersion: "r"}); err != nil {
		t.Fatal(err)
	}
	obs, err := st.Observations("n1")
	if err != nil || len(obs) != 1 || obs[0].ObservationKey != "" || obs[0].Sources != 0 || obs[0].SnapshotID != "old" {
		t.Fatalf("legacy row: %+v %v", obs, err)
	}
}

// 회귀(2차 검토 1): 키 교체 중 같은 내용을 옛 키와 새 키로 서명한 두 사본이 한 묶음에 있으면, 원천 결과·관측은 하나이고
// observed_count도 늘지 않지만, 시도 기록에는 두 서명과 두 키 지문이 모두 남는다. 입력 순서를 뒤집어도 같다.
func TestProvenanceTwoSignaturesInOneLoad(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		pubOld, privOld, _ := sign.Generate()
		pubNew, privNew, _ := sign.Generate()
		base := pres("n1", "network-collector", t0, "10.0.0.2:443", 3)
		oldCopy, newCopy := signed(t, privOld, base), signed(t, privNew, base)
		keys := map[string][]string{"network-collector": {pubOld, pubNew}}
		verified := func(o *ingest.IngestOptions) {
			o.VerifyCollector = func(r *discoveryv1.CollectionResult) error { return sign.VerifyBound(keys, r) }
			o.VerifyMode = history.VerifyModeCollectorBound
			o.MatchKey = func(r *discoveryv1.CollectionResult) (string, bool) {
				return sign.MatchingKey(keys["network-collector"], r)
			}
		}
		fp := func(pub string) string {
			raw, _ := base64.StdEncoding.DecodeString(pub)
			return history.KeyFingerprint(raw)
		}
		l := ledger(t, st)
		first := load(t, st, []*discoveryv1.CollectionResult{oldCopy, newCopy}, verified)
		second := load(t, st, []*discoveryv1.CollectionResult{newCopy, oldCopy}, verified)
		r1, r2 := first.Observations["n1"], second.Observations["n1"]
		if r1.Reused || !r2.Reused || r1.Seq != r2.Seq || first.Duplicates != 1 || second.Duplicates != 1 {
			t.Fatalf("observations: %+v %+v (duplicates %d %d)", r1, r2, first.Duplicates, second.Duplicates)
		}
		if obs, _ := l.Observations("n1"); len(obs) != 1 {
			t.Fatalf("observations: %d, want 1", len(obs))
		}
		snap, _ := st.Latest("n1")
		if len(snap.Edges) != 1 || snap.Edges[0].GetObservedCount() != 3 {
			t.Errorf("edges %v — the two signed copies were counted twice", snap.Edges)
		}
		srcs, _ := l.ObservationSources(r1.Seq)
		if len(srcs) != 1 {
			t.Fatalf("source results: %d, want 1", len(srcs))
		}
		atts, _ := l.ObservationAttempts(r1.Seq)
		if len(atts) != 2 {
			t.Fatalf("attempts: %d", len(atts))
		}
		want := map[string]string{fp(pubOld): oldCopy.GetEnvelope().GetSignature(), fp(pubNew): newCopy.GetEnvelope().GetSignature()}
		var orders [][]history.Receipt
		for _, a := range atts {
			if len(a.Sources) != 1 || len(a.Sources[0].Receipts) != 2 {
				t.Fatalf("attempt %d: %+v", a.ID, a.Sources)
			}
			got := map[string]string{}
			for _, rc := range a.Sources[0].Receipts {
				if rc.Verification != history.VerificationVerified || rc.VerifyMode != history.VerifyModeCollectorBound || rc.Copies != 1 {
					t.Errorf("receipt: %+v", rc)
				}
				got[rc.KeyFingerprint] = rc.Signature
			}
			if len(got) != 2 || got[fp(pubOld)] != want[fp(pubOld)] || got[fp(pubNew)] != want[fp(pubNew)] {
				t.Errorf("attempt %d lost a signature or a key fingerprint: %v", a.ID, got)
			}
			orders = append(orders, a.Sources[0].Receipts)
		}
		if orders[0][0].KeyFingerprint != orders[1][0].KeyFingerprint {
			t.Error("the receipts depend on the input order")
		}
	})
}
