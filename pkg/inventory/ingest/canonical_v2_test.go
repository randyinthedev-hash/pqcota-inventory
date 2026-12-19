// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package ingest_test

// 원천 결과 해시 v2와 업그레이드 전 행(v1)의 별칭(v0.26.1, 계획 2026-12-18-v0.26.1-signature-canonical §5).
//
//   - S9: v0.26.0이 v1으로 저장한 결과를 다시 적재하면 같은 원천 결과·관측으로 돌아간다(새 행 없음).
//   - S10: v1 해시는 같고 내용이 다른 결과는 충돌이다. 그 노드는 아무것도 쓰지 않고, 다른 노드는 적재하고, 보고에
//     충돌이 남고, 거부 기록(source-conflict)이 되돌린 뒤에 따로 남는다.
//     거부 기록 저장까지 실패하면 그 사실이 보고에 남는다.
//   - S11: 저장된 v2 행의 결과가 바뀌어 있으면 같은 해시의 결과를 받아도 충돌이다(PostgreSQL).
//   - S12: 메모리 저장소도 S9·S10과 같다(eachStore가 두 저장소로 돈다).
//   - S14: 거부 기록의 규칙 열(S10에서 읽는다).
//   - S16: 한 노드에 v1 행과 v2 행이 함께 이어진 관측을, 같은 묶음으로 차례로·동시에 다시 적재해도 같은 관측이다.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/ingest"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/normalize"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func hashV1(r *discoveryv1.CollectionResult) string {
	return fmt.Sprintf("%x", sha256.Sum256(sign.Canonical(r)))
}

// oldLoad — v0.26.0의 적재기가 하던 대로 노드 하나의 결과를 v1 해시로 저장한다(업그레이드 전의 저장소를 만든다).
func oldLoad(t *testing.T, st history.Store, node string, results ...*discoveryv1.CollectionResult) history.ObservationRef {
	t.Helper()
	var in []history.ReceivedSource
	for _, r := range results {
		in = append(in, history.ReceivedSource{
			SourceResult: history.SourceResult{HashRule: history.ResultHashRuleV1, Hash: hashV1(r), NodeID: node,
				CollectorID: r.GetEnvelope().GetCollectorId(), CollectedAt: r.GetEnvelope().GetCollectedAt().AsTime().UTC(),
				Result: proto.Clone(r).(*discoveryv1.CollectionResult)},
			Receipts: []history.Receipt{{Verification: history.VerificationUnchecked, VerifyMode: history.VerifyModeNone, Copies: 1}},
		})
	}
	sources, _ := history.NormalizeSources(in)
	snapID := "old-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ":" + node
	_, ref, err := normalize.NormalizeObserved(snapID, node, "pqcota-enrich/v4", st, nil, history.ObservationInput{Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

// counts — 노드의 관측 수·스냅샷 수.
func counts(t *testing.T, st history.Store, node string) (obs, snaps int) {
	t.Helper()
	o, err := ledger(t, st).Observations(node)
	if err != nil {
		t.Fatal(err)
	}
	s, err := st.Snapshots(node)
	if err != nil {
		t.Fatal(err)
	}
	return len(o), len(s)
}

func appResult(node, key, kind string) *discoveryv1.CollectionResult {
	r := pres(node, "network-collector", t0, "10.0.0.5:443", 2)
	r.ObservedEdges[0].AppKey, r.ObservedEdges[0].AppKeyKind = key, kind
	return r
}

// S9
func TestUpgradeReloadReturnsTheV1Row(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		l := ledger(t, st)
		a := pres("n1", "network-collector", t0, "10.0.0.2:443", 1)
		before := oldLoad(t, st, "n1", a)
		obs0, snaps0 := counts(t, st, "n1")

		rep := load(t, st, []*discoveryv1.CollectionResult{a})
		ref := rep.Observations["n1"]
		if !ref.Reused || ref.Seq != before.Seq || ref.ObservationKey != before.ObservationKey {
			t.Fatalf("S9: the reload must return the observation made before the upgrade: before %+v, now %+v", before, ref)
		}
		if obs, snaps := counts(t, st, "n1"); obs != obs0 || snaps != snaps0 {
			t.Errorf("S9: observations %d→%d, snapshots %d→%d", obs0, obs, snaps0, snaps)
		}
		if s, _ := l.SourceResult(history.ResultHashRule, hashOf(a)); s != nil {
			t.Error("S9: a v2 row was stored for a result that already has a v1 row")
		}
		src, _ := l.ObservationSources(ref.Seq)
		if len(src) != 1 || src[0].HashRule != history.ResultHashRuleV1 || src[0].Hash != hashV1(a) {
			t.Errorf("S9: sources %+v", src)
		}
		// 새 결과는 v2 행이다.
		b := pres("n1", "network-collector", t0.Add(time.Hour), "10.0.0.2:443", 1)
		load(t, st, []*discoveryv1.CollectionResult{b})
		if s, _ := l.SourceResult(history.ResultHashRule, hashOf(b)); s == nil {
			t.Error("S9: a new result was not stored under the v2 rule")
		}
	})
}

type failingRejections struct{}

func (failingRejections) AppendRejection(history.Rejection) error { return errors.New("disk full") }

// S10·S12·S14
func TestSourceConflictRollsBackTheNode(t *testing.T) {
	stored := appResult("n1", "/usr/sbin/nginx", "exe-path")
	shifted := appResult("n1", "/usr/sbin", "nginx/exe-path")
	if hashV1(stored) != hashV1(shifted) || hashOf(stored) == hashOf(shifted) {
		t.Fatal("test bug: the pair must share the v1 hash and differ under v2")
	}
	eachStore(t, func(t *testing.T, st history.Store) {
		l := ledger(t, st)
		oldLoad(t, st, "n1", stored)
		obs0, snaps0 := counts(t, st, "n1")
		other := pres("n2", "network-collector", t0, "10.0.0.9:443", 1)
		alsoN1 := pres("n1", "jvmscan", t0, "10.0.0.7:443", 1) // 같은 노드의 다른 결과도 함께 되돌린다

		rejs, _ := st.(ingest.RejectionStore)
		rep := load(t, st, []*discoveryv1.CollectionResult{shifted, alsoN1, other}, func(o *ingest.IngestOptions) { o.Rejections = rejs })
		if len(rep.SourceConflicts) != 1 || rep.SourceConflicts[0].Node != "n1" ||
			!strings.Contains(rep.SourceConflicts[0].Message, history.ResultHashRuleV1) ||
			!strings.Contains(rep.SourceConflicts[0].Message, hashV1(stored)) || rep.SourceConflicts[0].RecordErr != "" {
			t.Fatalf("S10: conflicts %+v", rep.SourceConflicts)
		}
		if obs, snaps := counts(t, st, "n1"); obs != obs0 || snaps != snaps0 {
			t.Errorf("S10: node n1 changed: observations %d→%d, snapshots %d→%d", obs0, obs, snaps0, snaps)
		}
		for _, r := range []*discoveryv1.CollectionResult{shifted, alsoN1} {
			if s, _ := l.SourceResult(history.ResultHashRule, hashOf(r)); s != nil {
				t.Error("S10: a result of the rolled-back node was stored")
			}
		}
		if s, _ := l.SourceResult(history.ResultHashRuleV1, hashV1(stored)); s == nil || !proto.Equal(s.Result, stored) {
			t.Error("S10: the stored first-received result was changed")
		}
		if _, ok := rep.Observations["n2"]; !ok || len(rep.Nodes) != 1 || rep.Nodes[0] != "n2" {
			t.Errorf("S10: the other node was not loaded: %+v", rep)
		}
		type lister interface {
			Rejections(int) ([]history.Rejection, error)
		}
		rs, err := st.(lister).Rejections(0)
		if err != nil || len(rs) == 0 || rs[0].Kind != history.RejectSourceConflict || rs[0].NodeID != "n1" ||
			rs[0].HashRule != history.ResultHashRule || rs[0].CanonicalHash != hashOf(shifted) {
			t.Errorf("S10: rejection record %+v (%v)", rs, err)
		}

		// S10: 거부 기록까지 실패
		rep = load(t, st, []*discoveryv1.CollectionResult{shifted}, func(o *ingest.IngestOptions) { o.Rejections = failingRejections{} })
		if len(rep.SourceConflicts) != 1 || !strings.Contains(rep.SourceConflicts[0].RecordErr, "disk full") {
			t.Errorf("S10 record failure: %+v", rep.SourceConflicts)
		}

		// 같은 결과(경계를 옮기지 않은 것)는 여전히 v1 행으로 돌아간다.
		if r := load(t, st, []*discoveryv1.CollectionResult{stored}); len(r.SourceConflicts) != 0 || !r.Observations["n1"].Reused {
			t.Errorf("S10: the stored result no longer reloads: %+v", r)
		}
	})
}

// S16
func TestMixedBundleReload(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		l := ledger(t, st)
		a := pres("n1", "network-collector", t0, "10.0.0.2:443", 1) // 업그레이드 전에 받은 것(v1 행)
		c := pres("n1", "jvmscan", t0, "10.0.0.3:443", 1)           // 업그레이드 뒤에 처음 받은 것(v2 행)
		oldLoad(t, st, "n1", a)
		first := load(t, st, []*discoveryv1.CollectionResult{a, c}).Observations["n1"]
		if first.Reused {
			t.Fatal("S16: a + c is a new bundle")
		}
		src, _ := l.ObservationSources(first.Seq)
		rules := map[string]bool{}
		for _, s := range src {
			rules[s.HashRule] = true
		}
		if len(src) != 2 || !rules[history.ResultHashRuleV1] || !rules[history.ResultHashRule] {
			t.Fatalf("S16: the observation must link one v1 row and one v2 row: %+v", src)
		}
		// 관측 키는 이어진 행(v1 행은 v1 해시)으로 만든 것이어야 한다 — 별칭 해석이 키를 만들기 전에 끝났다는 뜻이다.
		o, err := l.Observation(first.Seq)
		if err != nil || o == nil {
			t.Fatal(err)
		}
		var linked []history.ReceivedSource
		for _, s := range src {
			linked = append(linked, history.ReceivedSource{SourceResult: s})
		}
		if want := history.ObservationKey(history.SourcesKey(linked), o.ProcessingKey); first.ObservationKey != want {
			t.Errorf("S16: the observation key was not made from the linked rows (alias resolution after the key?)")
		}
		obs0, snaps0 := counts(t, st, "n1")

		// 차례로: 같은 묶음, 순서를 바꾼 묶음, 같은 결과가 두 번 든 묶음
		for name, bundle := range map[string][]*discoveryv1.CollectionResult{
			"same": {a, c}, "reversed": {c, a}, "duplicate": {a, c, a},
		} {
			ref := load(t, st, bundle).Observations["n1"]
			if !ref.Reused || ref.Seq != first.Seq || ref.ObservationKey != first.ObservationKey {
				t.Errorf("S16 %s: %+v, want the observation %d", name, ref, first.Seq)
			}
		}

		// 동시에: 두 적재기가 같은 묶음을 다시 적재한다
		var wg sync.WaitGroup
		refs := make([]history.ObservationRef, 4)
		errs := make([]error, len(refs))
		for i := range refs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				rep, err := ingest.IngestWith([]*discoveryv1.CollectionResult{a, c}, ingest.IngestOptions{
					SnapshotPrefix: "conc-" + strconv.Itoa(i), RulesetVersion: "pqcota-enrich/v4", Store: st})
				if err == nil {
					refs[i] = rep.Observations["n1"]
				}
				errs[i] = err
			}(i)
		}
		wg.Wait()
		for i := range refs {
			if errs[i] != nil || refs[i].Seq != first.Seq || !refs[i].Reused {
				t.Errorf("S16 concurrent %d: %+v %v", i, refs[i], errs[i])
			}
		}
		if obs, snaps := counts(t, st, "n1"); obs != obs0 || snaps != snaps0 {
			t.Errorf("S16: observations %d→%d, snapshots %d→%d", obs0, obs, snaps0, snaps)
		}
		if s, _ := l.SourceResult(history.ResultHashRule, hashOf(a)); s != nil {
			t.Error("S16: a v2 row was stored for the result that has a v1 row")
		}
	})
}

// S16(첫 혼합 적재의 동시성): 업그레이드 뒤 처음 받는 혼합 묶음을 두 적재기가 동시에 적재해도 관측은 하나다.
func TestMixedBundleFirstLoadConcurrent(t *testing.T) {
	eachStore(t, func(t *testing.T, st history.Store) {
		a := pres("n1", "network-collector", t0, "10.0.0.2:443", 1)
		c := pres("n1", "jvmscan", t0, "10.0.0.3:443", 1)
		oldLoad(t, st, "n1", a)
		obs0, _ := counts(t, st, "n1")
		var wg sync.WaitGroup
		refs := make([]history.ObservationRef, 4)
		errs := make([]error, len(refs))
		for i := range refs {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				rep, err := ingest.IngestWith([]*discoveryv1.CollectionResult{a, c}, ingest.IngestOptions{
					SnapshotPrefix: "first-" + strconv.Itoa(i), RulesetVersion: "pqcota-enrich/v4", Store: st})
				if err == nil {
					refs[i] = rep.Observations["n1"]
				}
				errs[i] = err
			}(i)
		}
		wg.Wait()
		created := 0
		for i := range refs {
			if errs[i] != nil || refs[i].Seq != refs[0].Seq {
				t.Errorf("concurrent %d: %+v %v", i, refs[i], errs[i])
			}
			if !refs[i].Reused {
				created++
			}
		}
		if obs, _ := counts(t, st, "n1"); created != 1 || obs != obs0+1 {
			t.Errorf("created %d, observations %d→%d", created, obs0, obs)
		}
	})
}

// S11: 저장된 v2 행을 손으로 바꿔 둔 뒤 같은 결과를 적재하면 충돌이다. 행을 바꿀 수 있는 것은 PostgreSQL뿐이다.
func TestTamperedV2RowIsAConflict(t *testing.T) {
	st, admin, schema := pgStore(t)
	if st == nil {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres run")
	}
	a := pres("n1", "network-collector", t0, "10.0.0.2:443", 1)
	load(t, st, []*discoveryv1.CollectionResult{a})
	obs0, snaps0 := counts(t, st, "n1")
	tampered := proto.Clone(a).(*discoveryv1.CollectionResult)
	tampered.ObservedEdges[0].DstAddr = "10.0.0.66:443"
	rj, err := protojson.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(context.Background(), "UPDATE "+schema+".pqcota_source_results SET result=$1 WHERE hash_rule=$2 AND result_hash=$3",
		rj, history.ResultHashRule, hashOf(a)); err != nil {
		t.Fatal(err)
	}
	rep := load(t, st, []*discoveryv1.CollectionResult{a})
	if len(rep.SourceConflicts) != 1 || !strings.Contains(rep.SourceConflicts[0].Message, history.ResultHashRule) {
		t.Fatalf("S11: %+v", rep.SourceConflicts)
	}
	if obs, snaps := counts(t, st, "n1"); obs != obs0 || snaps != snaps0 {
		t.Errorf("S11: observations %d→%d, snapshots %d→%d", obs0, obs, snaps0, snaps)
	}
}

// S14(옛 행): v0.26.0까지 남긴 거부 기록은 스키마를 다시 적용할 때 지문이 있으면 v1 규칙, 없으면 빈 값이 된다.
func TestOldRejectionRowsGetTheV1Rule(t *testing.T) {
	st, admin, schema := pgStore(t)
	if st == nil {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres run")
	}
	ctx := context.Background()
	if _, err := admin.Exec(ctx, "INSERT INTO "+schema+".pqcota_rejections(kind,reason,canonical_hash,hash_rule) VALUES"+
		"('signature','old with hash','abc',''),('off-scope','old without hash','','')"); err != nil {
		t.Fatal(err)
	}
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	again, err := history.NewPgStoreIn(ctx, dsn+sep+"search_path="+schema, "") // 스키마를 다시 적용한다
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	rs, err := again.Rejections(0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range rs {
		got[r.Reason] = r.HashRule
	}
	if got["old with hash"] != history.ResultHashRuleV1 || got["old without hash"] != "" {
		t.Errorf("S14: %+v", got)
	}
}
