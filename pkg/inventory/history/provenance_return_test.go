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

// 처리 전환(pqcota#10, v0.27.0): 같은 원천 결과 묶음의 조건이 X → Y → X로 바뀌면 마지막 X는 새 관측이 되고 현재
// 스냅샷이 X의 판정으로 돌아온다. 다른 옛 결과를 다시 보내면(P7) 그 결과의 관측을 재사용하고 현재는 그대로다.
// 메모리·PostgreSQL 두 저장소에서 같은 시험을 돌린다.

type obsStore interface {
	AppendObservation(*history.Snapshot, history.ObservationInput) (history.ObservationRef, error)
	Observations(node string) ([]history.Observation, error)
	ObservationAttempts(seq int64) ([]history.LoadAttempt, error)
	Latest(node string) (*history.Snapshot, error)
}

// returnFixture — 결과 하나(이름 → 해시 한 글자)와, 조건마다 다른 스냅샷 내용(엣지의 상대 주소)을 만든다.
type returnFixture struct {
	t   *testing.T
	st  obsStore
	seq int
	mu  sync.Mutex
}

var returnResults = map[string]*discoveryv1.CollectionResult{}

func returnResult(name string) *discoveryv1.CollectionResult {
	if r, ok := returnResults[name]; ok {
		return r
	}
	r := &discoveryv1.CollectionResult{Envelope: &commonv1.Envelope{CollectorId: "network-collector", TargetNodeId: "n1"},
		ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: "10.0.0." + name, Port: 443, ObservedCount: 1}}}
	returnResults[name] = r
	return r
}

func returnInput(result, cond string) history.ObservationInput {
	return history.ObservationInput{ProcessingKey: cond, Sources: []history.ReceivedSource{{
		SourceResult: history.SourceResult{HashRule: history.ResultHashRule, Hash: strings.Repeat(result, 64), NodeID: "n1", Result: returnResult(result)},
		Receipts:     []history.Receipt{{Verification: history.VerificationUnchecked, VerifyMode: history.VerifyModeNone, Copies: 1}},
	}}}
}

// load — 결과 result를 조건 cond로 적재한다. 스냅샷 내용은 (결과, 조건)이 정한다 — 현재 스냅샷의 주소로 어느 판정인지 안다.
func (f *returnFixture) load(result, cond string) history.ObservationRef {
	f.t.Helper()
	f.mu.Lock()
	f.seq++
	id := "s" + strconv.Itoa(f.seq)
	f.mu.Unlock()
	snap := &history.Snapshot{ID: id, NodeID: "n1", RulesetVersion: "r",
		Edges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: result + "/" + cond, Port: 443, ObservedCount: 1}}}
	ref, err := f.st.AppendObservation(snap, returnInput(result, cond))
	if err != nil {
		f.t.Fatalf("load %s under %s: %v", result, cond, err)
	}
	return ref
}

// state — 현재 스냅샷의 판정(「결과/조건」), 관측 수, 적재 시도 수, 관측 키들.
func (f *returnFixture) state() (current string, observations, attempts int, keys []string) {
	f.t.Helper()
	snap, err := f.st.Latest("n1")
	if err != nil || snap == nil || len(snap.Edges) != 1 {
		f.t.Fatalf("latest: %+v %v", snap, err)
	}
	obs, err := f.st.Observations("n1")
	if err != nil {
		f.t.Fatal(err)
	}
	for _, o := range obs {
		at, err := f.st.ObservationAttempts(o.Seq)
		if err != nil {
			f.t.Fatal(err)
		}
		attempts += len(at)
		keys = append(keys, o.ObservationKey)
	}
	return snap.Edges[0].GetDstAddr(), len(obs), attempts, keys
}

func (f *returnFixture) expect(step, current string, observations, attempts int) {
	f.t.Helper()
	c, o, a, _ := f.state()
	if c != current || o != observations || a != attempts {
		f.t.Errorf("%s: current %s (want %s), observations %d (want %d), attempts %d (want %d)", step, c, current, o, observations, a, attempts)
	}
}

func baseKey(result, cond string) string {
	return history.ObservationKey(history.SourcesKey(returnInput(result, cond).Sources), cond)
}

// R1·R2·R4: X → Y → X, 그 X의 반복, 다시 Y → X.
func runReturnSequence(t *testing.T, st obsStore) {
	f := &returnFixture{t: t, st: st}
	x1 := f.load("a", "X")
	y := f.load("a", "Y")
	x2 := f.load("a", "X")
	if x2.Reused || x2.Seq == x1.Seq || x2.Seq <= y.Seq || x2.ObservationKey != history.ReturnObservationKeyV2(baseKey("a", "X"), y.ObservationKey) {
		t.Errorf("R1: the returned X must be a new observation under the return key: x1=%+v y=%+v x2=%+v", x1, y, x2)
	}
	if x1.ObservationKey != baseKey("a", "X") || y.ObservationKey != baseKey("a", "Y") {
		t.Errorf("R1: the first X and the first Y keep the base keys: %+v %+v", x1, y)
	}
	f.expect("R1 X→Y→X", "a/X", 3, 3)

	x3 := f.load("a", "X")
	if !x3.Reused || x3.Seq != x2.Seq {
		t.Errorf("R2: loading X again must reuse the returned X: %+v", x3)
	}
	f.expect("R2 X again", "a/X", 3, 4)

	y2 := f.load("a", "Y")
	x4 := f.load("a", "X")
	if y2.Reused || x4.Reused {
		t.Errorf("R4: each switch makes a new observation: %+v %+v", y2, x4)
	}
	f.expect("R4 X→Y→X→Y→X", "a/X", 5, 6)
	_, _, _, keys := f.state()
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k] {
			t.Errorf("R4: duplicate observation key %s in %v", k, keys)
		}
		seen[k] = true
	}
}

// R5(P7): 결과 A → 결과 B → A. A는 첫 관측을 재사용하고 현재는 B로 남는다.
func runReturnP7(t *testing.T, st obsStore) {
	f := &returnFixture{t: t, st: st}
	a1 := f.load("a", "X")
	f.load("b", "X")
	a2 := f.load("a", "X")
	if !a2.Reused || a2.Seq != a1.Seq {
		t.Errorf("R5: resending the older result must reuse its observation: %+v %+v", a1, a2)
	}
	f.expect("R5 A→B→A", "b/X", 2, 3)
}

// R3: X → Y 뒤 X를 n개 동시에. 새 관측은 하나, 나머지는 그것을 재사용한다.
func runReturnConcurrent(t *testing.T, st obsStore, n int, before func()) {
	f := &returnFixture{t: t, st: st}
	f.load("a", "X")
	f.load("a", "Y")
	if before != nil {
		before()
	}
	refs := make([]history.ObservationRef, n)
	var wg sync.WaitGroup
	for i := range refs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			refs[i] = f.load("a", "X")
		}(i)
	}
	wg.Wait()
	created := 0
	for _, r := range refs {
		if !r.Reused {
			created++
		}
		if r.Seq != refs[0].Seq {
			t.Errorf("R3: concurrent loads returned different observations: %+v", refs)
			break
		}
	}
	if created != 1 {
		t.Errorf("R3: %d concurrent loads created an observation, want 1: %+v", created, refs)
	}
	f.expect("R3 concurrent X", "a/X", 3, 2+n)
}

func TestReturnToConditionMem(t *testing.T) {
	runReturnSequence(t, history.NewMemStore())
	runReturnP7(t, history.NewMemStore())
	runReturnConcurrent(t, history.NewMemStore(), 6, nil)
}

func newReturnPg(t *testing.T) *history.PgStore {
	t.Helper()
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	if dsn == "" {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres integration test")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "pqcota_return_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") //nolint:errcheck
		admin.Close()
	})
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	st, err := history.NewPgStoreIn(ctx, dsn+sep+"search_path="+schema, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

func TestReturnToConditionPg(t *testing.T) {
	runReturnSequence(t, newReturnPg(t))
	runReturnP7(t, newReturnPg(t))
	// 잠금이 있는 정상 경로
	runReturnConcurrent(t, newReturnPg(t), 6, nil)
	// 잠금을 뺀 경로: 모두가 「전환 키의 관측 없음」을 본 뒤에 쓰기 시작한다. 유일 인덱스가 하나만 남기고, 막힌 쪽은 같은
	// 결정을 다시 따라 그 관측을 재사용한다.
	st := newReturnPg(t)
	const n = 4
	runReturnConcurrent(t, st, n, func() {
		var arrived sync.WaitGroup
		arrived.Add(n)
		history.SetObservationTestHooks(st, true, func() {
			arrived.Done()
			arrived.Wait()
		})
	})
}
