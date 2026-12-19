// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history_test

import (
	"errors"
	"testing"
	"time"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// 복원과 보존 정리(계획 2026-12-19-history-restore 9절). H8 정리 기록의 경계, H9 정리가 복원한 관측을 지움,
// H10 보통 적재 뒤의 차단이 정리 뒤에도 유지됨. 메모리·PostgreSQL 같은 함수.

type pruneRestoreStore interface {
	restoreStore
	Prune(p history.Policy, apply bool) (*history.PruneReport, error)
	RetentionEvents(node string) ([]history.RetentionEvent, error)
}

var retT0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// retObs — n1의 관측 하나: 결과 name을 조건 X로. 결과마다 원천·스냅샷 내용이 다르고, 시각은 모두 at이다.
func retObs(t *testing.T, orig int64, name string, at time.Time) history.RestoreInput {
	t.Helper()
	src := restoreSource(t, "n1", name)
	recv := []history.ReceivedSource{src}
	skey := history.SourcesKey(recv)
	snap := &history.Snapshot{ID: "ret-" + name, NodeID: "n1", RulesetVersion: "r", CreatedAt: at,
		Edges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: name + "/X", Port: 443, ObservedCount: 1}}}
	s := src.SourceResult
	s.StoredAt = at
	return history.RestoreInput{NodeID: "n1", RulesetVersion: "r", ObservationKey: history.ObservationKey(skey, "X"), ProcessingKey: "X",
		SourcesKey: skey, OriginalSeq: orig, LoadedAt: at, Sources: []history.SourceResult{s}, Snapshot: snap,
		ContentHashV1: history.ContentHashV1(snap),
		Attempts:      []history.RestoreAttempt{{At: at, Outcome: history.OutcomeCreated, Sources: recv}}}
}

// counts — n1의 관측 수, 적재 시도 수, 복원 기록 수.
func counts(t *testing.T, st pruneRestoreStore) [3]int {
	t.Helper()
	obs, err := st.Observations("n1")
	if err != nil {
		t.Fatal(err)
	}
	var c [3]int
	c[0] = len(obs)
	for _, o := range obs {
		a, err := st.ObservationAttempts(o.Seq)
		if err != nil {
			t.Fatal(err)
		}
		c[1] += len(a)
	}
	rs, err := st.RestoreState("n1")
	if err != nil {
		t.Fatal(err)
	}
	c[2] = len(rs.Records)
	return c
}

// restoreThenPrune — a(T0)·b(T0+1h)·c(T0+2h)를 복원하고 24시간보다 오래된 것을 정리한다. c가 현재·최신이라 a·b가 지워진다.
func restoreThenPrune(t *testing.T, st pruneRestoreStore) (ins []history.RestoreInput, upTo time.Time) {
	t.Helper()
	for i, n := range []string{"a", "b", "c"} {
		ins = append(ins, retObs(t, int64(i+1), n, retT0.Add(time.Duration(i)*time.Hour)))
	}
	restoreAll(t, st, ins)
	rep, err := st.Prune(history.Policy{OlderThan: 24 * time.Hour}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Nodes) != 1 || rep.Nodes[0].Snapshots != 2 || rep.Nodes[0].Observations != 2 {
		t.Fatalf("prune: %+v", rep.Nodes)
	}
	ev, err := st.RetentionEvents("n1")
	if err != nil || len(ev) != 1 {
		t.Fatalf("retention events: %+v %v", ev, err)
	}
	if !ev[0].PrunedUpTo.Equal(retT0.Add(time.Hour)) {
		t.Fatalf("pruned up to %v, want %v", ev[0].PrunedUpTo, retT0.Add(time.Hour))
	}
	return ins, ev[0].PrunedUpTo
}

// H8: 경계 이전·같음은 기본 거절(행이 늘지 않음), 허용하면 성공하고 before_retention이 남고, 반복은 AlreadyPresent.
// 경계 이후는 허용 없이 성공하고 before_retention은 거짓이다.
func runRestoreRetentionBoundary(t *testing.T, st pruneRestoreStore) {
	_, upTo := restoreThenPrune(t, st)
	cases := []struct {
		name   string
		at     time.Time
		before bool
	}{
		{"before", upTo.Add(-30 * time.Minute), true},
		{"equal", upTo, true},
		{"after", upTo.Add(10 * time.Hour), false},
	}
	for i, c := range cases {
		in := retObs(t, int64(4+i), "d"+c.name, c.at)
		if c.before {
			was := counts(t, st)
			if _, err := st.RestoreObservation(in); !errors.Is(err, history.ErrRestoreRefused) {
				t.Errorf("H8 %s: restored without being allowed: %v", c.name, err)
			}
			if now := counts(t, st); now != was {
				t.Errorf("H8 %s: a refused restore wrote rows: %v → %v", c.name, was, now)
			}
			in.AllowBeforeRetention = true
		}
		ref, err := st.RestoreObservation(in)
		if err != nil || ref.AlreadyPresent {
			t.Fatalf("H8 %s: %+v %v", c.name, ref, err)
		}
		o, err := st.Observation(ref.Seq)
		if err != nil || o == nil || o.RestoredBeforeRetention != c.before {
			t.Errorf("H8 %s: observation %+v (%v), want before_retention %v", c.name, o, err, c.before)
		}
		rs, _ := st.RestoreState("n1")
		if last := rs.Records[len(rs.Records)-1]; last.ObservationSeq != ref.Seq || last.BeforeRetention != c.before {
			t.Errorf("H8 %s: restore record %+v", c.name, last)
		}
		was := counts(t, st)
		again, err := st.RestoreObservation(in)
		if err != nil || !again.AlreadyPresent || again.Seq != ref.Seq {
			t.Errorf("H8 %s: repeating the restore: %+v %v", c.name, again, err)
		}
		if now := counts(t, st); now != was {
			t.Errorf("H8 %s: the repeat wrote rows: %v → %v", c.name, was, now)
		}
	}
}

// H9: 정리가 복원한 관측을 지우면 관측·시도·스냅샷은 없어지고 복원 기록은 남아 지워졌다고 표시된다. 그 관측을 다시 보내면
// 거절하고, 노드는 닫히지 않으며(보통 적재가 없었다) 다음 관측은 복원된다.
func runRestorePruned(t *testing.T, st pruneRestoreStore) {
	ins, upTo := restoreThenPrune(t, st)
	rs, err := st.RestoreState("n1")
	if err != nil {
		t.Fatal(err)
	}
	if len(rs.Records) != 3 || !rs.Records[0].Pruned || !rs.Records[1].Pruned || rs.Records[2].Pruned || !rs.ClosedAt.IsZero() {
		t.Fatalf("H9: restore state after pruning: %+v", rs)
	}
	for _, r := range rs.Records[:2] {
		if o, _ := st.Observation(r.ObservationSeq); o != nil {
			t.Errorf("H9: pruned observation %d is still there", r.ObservationSeq)
		}
		if a, _ := st.ObservationAttempts(r.ObservationSeq); len(a) != 0 {
			t.Errorf("H9: pruned observation %d keeps %d attempts", r.ObservationSeq, len(a))
		}
	}
	if s, _ := st.ByID("ret-a"); s != nil {
		t.Errorf("H9: pruned snapshot is still there")
	}
	was := counts(t, st)
	for _, in := range ins[:2] {
		if _, err := st.RestoreObservation(in); !errors.Is(err, history.ErrRestoreRefused) {
			t.Errorf("H9: a pruned observation was restored again: %v", err)
		}
	}
	if now := counts(t, st); now != was {
		t.Errorf("H9: refused restores wrote rows: %v → %v", was, now)
	}
	if ref, err := st.RestoreObservation(retObs(t, 4, "d", upTo.Add(10*time.Hour))); err != nil || ref.AlreadyPresent {
		t.Errorf("H9: the next observation was not restored: %+v %v", ref, err)
	}
}

// H10: 보통 적재 뒤에는 새 관측을 복원하지 않는다. 그 적재의 흔적을 정리가 지워도 그렇다.
// reused: 옛 결과 a를 다시 적재해 a의 복원 관측을 재사용(시도 하나) → 정리가 a를 지움 → 노드가 닫힌다.
// created: 새 결과를 적재해 보통 관측이 생김 → 정리는 복원 관측만 지움(보통 관측은 현재라 남는다) → 여전히 거절.
func runRestoreClosedAfterPrune(t *testing.T, reused, created pruneRestoreStore) {
	for name, st := range map[string]pruneRestoreStore{"reused": reused, "created": created} {
		restoreAll(t, st, []history.RestoreInput{retObs(t, 1, "a", retT0), retObs(t, 2, "b", retT0.Add(time.Hour))})
		result := "a"
		if name == "created" {
			result = "n"
		}
		snap := &history.Snapshot{ID: "ret-load-" + name, NodeID: "n1", RulesetVersion: "r",
			Edges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: result + "/X", Port: 443, ObservedCount: 1}}}
		ref, err := st.AppendObservation(snap, history.ObservationInput{ProcessingKey: "X", Sources: []history.ReceivedSource{restoreSource(t, "n1", result)}})
		if err != nil || ref.Reused != (name == "reused") {
			t.Fatalf("H10 %s: normal load %+v %v", name, ref, err)
		}
		next := retObs(t, 3, "d", retT0.Add(2*time.Hour))
		if _, err := st.RestoreObservation(next); !errors.Is(err, history.ErrRestoreRefused) {
			t.Errorf("H10 %s: restored after a normal load: %v", name, err)
		}
		if _, err := st.Prune(history.Policy{OlderThan: 24 * time.Hour}, true); err != nil {
			t.Fatal(err)
		}
		rs, err := st.RestoreState("n1")
		if err != nil {
			t.Fatal(err)
		}
		if closed := !rs.ClosedAt.IsZero(); closed != (name == "reused") {
			t.Errorf("H10 %s: closed %v (%q)", name, closed, rs.ClosedReason)
		}
		if len(rs.Records) != 2 || !rs.Records[0].Pruned {
			t.Errorf("H10 %s: restore records after pruning: %+v", name, rs.Records)
		}
		was := counts(t, st)
		if _, err := st.RestoreObservation(next); !errors.Is(err, history.ErrRestoreRefused) {
			t.Errorf("H10 %s: restored after pruning removed the normal load's records: %v", name, err)
		}
		if now := counts(t, st); now != was {
			t.Errorf("H10 %s: the refused restore wrote rows: %v → %v", name, was, now)
		}
	}
}

func TestRestoreRetentionMem(t *testing.T) {
	m := func() pruneRestoreStore { return history.NewMemStore() }
	runRestoreRetentionBoundary(t, m())
	runRestorePruned(t, m())
	runRestoreClosedAfterPrune(t, m(), m())
}

func TestRestoreRetentionPg(t *testing.T) {
	p := func() pruneRestoreStore { return newReturnPg(t) }
	runRestoreRetentionBoundary(t, p())
	runRestorePruned(t, p())
	runRestoreClosedAfterPrune(t, p(), p())
}
