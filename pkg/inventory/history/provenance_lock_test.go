// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history_test

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// 회귀(2차 검토 2): 노드 잠금을 건너뛴 두 적재가 동시에 「기존 관측 없음」을 보고 쓰기 시작해도, 유일 인덱스가 두 번째
// 관측 행을 막고 그 호출은 롤백한 뒤 새 트랜잭션에서 기존 관측을 돌려준다 — 두 호출이 모두 성공하고 같은 seq다.
func TestAppendObservationWithoutLockReturnsTheSameObservation(t *testing.T) {
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	if dsn == "" {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres integration test")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "pqcota_nolock_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	st, err := history.NewPgStoreIn(ctx, dsn+sep+"search_path="+schema, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var arrived sync.WaitGroup
	arrived.Add(2)
	history.SetObservationTestHooks(st, true, func() {
		arrived.Done()
		arrived.Wait() // 두 호출이 모두 기존 관측을 찾지 못한 뒤에 쓰기 시작한다
	})
	res := &discoveryv1.CollectionResult{Envelope: &commonv1.Envelope{CollectorId: "network-collector", TargetNodeId: "n1"},
		ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: "10.0.0.2:443", Port: 443, ObservedCount: 1}}}
	in := history.ObservationInput{ProcessingKey: "p", Sources: []history.ReceivedSource{{
		SourceResult: history.SourceResult{HashRule: history.ResultHashRule, Hash: strings.Repeat("c", 64), NodeID: "n1", Result: res},
		Receipts:     []history.Receipt{{Verification: history.VerificationUnchecked, VerifyMode: history.VerifyModeNone, Copies: 1}},
	}}}
	refs := make([]history.ObservationRef, 2)
	errs := make([]error, 2)
	var done sync.WaitGroup
	for i := range refs {
		done.Add(1)
		go func(i int) {
			defer done.Done()
			snap := &history.Snapshot{ID: "s" + strconv.Itoa(i), NodeID: "n1", RulesetVersion: "r", Edges: res.ObservedEdges}
			refs[i], errs[i] = st.AppendObservation(snap, in)
		}(i)
	}
	done.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Fatalf("errors: %v %v", errs[0], errs[1])
	}
	if refs[0].Seq == 0 || refs[0].Seq != refs[1].Seq || refs[0].Reused == refs[1].Reused {
		t.Fatalf("refs: %+v", refs)
	}
	for tb, want := range map[string]int{"pqcota_observations": 1, "pqcota_snapshots": 1, "pqcota_source_results": 1,
		"pqcota_observation_sources": 1, "pqcota_load_attempts": 2} {
		var n int
		if err := admin.QueryRow(ctx, "SELECT count(*) FROM "+schema+"."+tb).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d rows, want %d (%v)", tb, n, want, err)
		}
	}
	var reused int
	admin.QueryRow(ctx, "SELECT count(*) FROM "+schema+".pqcota_load_attempts WHERE outcome='reused'").Scan(&reused)
	if reused != 1 {
		t.Errorf("reused attempts: %d, want 1", reused)
	}
}
