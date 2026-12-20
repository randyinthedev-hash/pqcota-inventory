// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history_test

import (
	"errors"
	"reflect"
	"strconv"
	"sync"
	"testing"
	"time"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// 이력 복원(pqcota#11, v0.28.0). 보통 적재로 쌓은 이력을 읽어 다른 저장소에 복원하고, 같은 이력이 되는지 본다.
// 메모리·PostgreSQL 두 저장소에서 같은 시험을 돌린다(계획 2026-12-19-history-restore 6절).

type restoreStore interface {
	history.ObservationRestorer
	history.ObservationLedger
	AppendObservation(*history.Snapshot, history.ObservationInput) (history.ObservationRef, error)
	ByID(id string) (*history.Snapshot, error)
	Latest(node string) (*history.Snapshot, error)
	Snapshots(node string) ([]*history.Snapshot, error)
	history.SnapshotFingerprints
}

// restoreResult — 노드 node의 결과(이름 하나). 해시는 실제 규칙으로 계산한다 — 복원이 대조한다.
func restoreResult(node, name string) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{Envelope: &commonv1.Envelope{CollectorId: "network-collector", TargetNodeId: node},
		ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: node, DstAddr: "10.0.0." + name, Port: 443, ObservedCount: 1}}}
}

func restoreSource(t *testing.T, node, name string) history.ReceivedSource {
	t.Helper()
	r := restoreResult(node, name)
	h, err := history.ResultHash(history.ResultHashRule, r)
	if err != nil {
		t.Fatal(err)
	}
	return history.ReceivedSource{
		SourceResult: history.SourceResult{HashRule: history.ResultHashRule, Hash: h, NodeID: node, CollectorID: "network-collector", Result: r},
		Receipts: []history.Receipt{{Verification: history.VerificationVerified, VerifyMode: history.VerifyModeCollectorBound,
			KeyFingerprint: "sha256:" + name, Signature: "sig-" + name, Copies: 1}},
	}
}

// loader — 보통 적재. 스냅샷 내용은 (노드, 결과, 조건)이 정한다.
type loader struct {
	t   *testing.T
	st  restoreStore
	mu  sync.Mutex
	seq int
	tag string
}

func (l *loader) load(node, result, cond string) history.ObservationRef {
	l.t.Helper()
	l.mu.Lock()
	l.seq++
	id := l.tag + "-" + node + "-" + strconv.Itoa(l.seq)
	l.mu.Unlock()
	snap := &history.Snapshot{ID: id, NodeID: node, RulesetVersion: "r",
		Edges: []*discoveryv1.ObservedEdge{{SrcNodeId: node, DstAddr: result + "/" + cond, Port: 443, ObservedCount: 1}}}
	ref, err := l.st.AppendObservation(snap, history.ObservationInput{ProcessingKey: cond,
		Sources: []history.ReceivedSource{restoreSource(l.t, node, result)}})
	if err != nil {
		l.t.Fatalf("load %s %s under %s: %v", node, result, cond, err)
	}
	return ref
}

// exportNode — 한 노드의 이력을 복원 입력으로 읽는다(보존본을 만드는 쪽의 일). 되돌림 근거는 키를 보고 고른다.
func exportNode(t *testing.T, st restoreStore, node string) []history.RestoreInput {
	t.Helper()
	obs, err := st.Observations(node)
	if err != nil {
		t.Fatal(err)
	}
	keyOf := map[int64]string{}
	var out []history.RestoreInput
	for i, o := range obs {
		keyOf[o.Seq] = o.ObservationKey
		srcs, err := st.ObservationSources(o.Seq)
		if err != nil {
			t.Fatal(err)
		}
		var full []history.SourceResult
		var recv []history.ReceivedSource
		for _, s := range srcs {
			f, err := st.SourceResult(s.HashRule, s.Hash)
			if err != nil || f == nil {
				t.Fatalf("source %s: %v", s.Hash, err)
			}
			full = append(full, *f)
			recv = append(recv, history.ReceivedSource{SourceResult: *f})
		}
		skey := history.SourcesKey(recv)
		snap, err := st.ByID(o.SnapshotID)
		if err != nil || snap == nil {
			t.Fatalf("snapshot %s: %v", o.SnapshotID, err)
		}
		atts, err := st.ObservationAttempts(o.Seq)
		if err != nil {
			t.Fatal(err)
		}
		_, v2, ok, err := st.StoredFingerprints(o.SnapshotID)
		if err != nil || !ok {
			t.Fatalf("fingerprints of %s: %v %v", o.SnapshotID, ok, err)
		}
		in := history.RestoreInput{NodeID: node, RulesetVersion: o.RulesetVersion, ObservationKey: o.ObservationKey,
			ProcessingKey: o.ProcessingKey, SourcesKey: skey, OriginalSeq: o.Seq, LoadedAt: o.LoadedAt,
			Sources: full, Snapshot: snap, ContentHashV1: history.ContentHashV1(snap), ContentHashV2: v2}
		if o.ReprocessOf != 0 {
			in.ReprocessOfKey = keyOf[o.ReprocessOf]
		}
		base := history.ObservationKey(skey, o.ProcessingKey)
		if o.ObservationKey != base && i > 0 {
			prev := obs[i-1]
			switch o.ObservationKey {
			case history.ReturnObservationKeyV2(base, prev.ObservationKey):
				in.FromKey = prev.ObservationKey
			case history.ReturnObservationKey(base, prev.Seq):
				in.FromSeq = prev.Seq
			}
		}
		for _, a := range atts {
			in.Attempts = append(in.Attempts, history.RestoreAttempt{At: a.At, Outcome: a.Outcome, Sources: a.Sources})
		}
		out = append(out, in)
	}
	return out
}

func restoreAll(t *testing.T, st restoreStore, ins []history.RestoreInput) []history.RestoreRef {
	t.Helper()
	var refs []history.RestoreRef
	for _, in := range ins {
		ref, err := st.RestoreObservation(in)
		if err != nil {
			t.Fatalf("restore observation %d of %s: %v", in.OriginalSeq, in.NodeID, err)
		}
		refs = append(refs, ref)
	}
	return refs
}

// sameHistory — 두 저장소의 한 노드 이력이 같은가. 관측 번호·시도 id·복원 표시는 빼고 견준다.
// withTimes가 거짓이면 시각도 뺀다.
func sameHistory(t *testing.T, step string, a, b restoreStore, node string, withTimes bool) {
	t.Helper()
	ea, eb := exportNode(t, a, node), exportNode(t, b, node)
	if len(ea) != len(eb) {
		t.Fatalf("%s: %d observations, want %d", step, len(eb), len(ea))
	}
	norm := func(in history.RestoreInput) history.RestoreInput {
		in.OriginalSeq, in.FromSeq = 0, 0
		cp := *in.Snapshot
		cp.Seq, cp.Created = 0, false
		if !withTimes {
			cp.CreatedAt = time.Time{}
			in.LoadedAt = time.Time{}
			var srcs []history.SourceResult
			for _, s := range in.Sources {
				s.StoredAt = time.Time{}
				srcs = append(srcs, s)
			}
			in.Sources = srcs
			var atts []history.RestoreAttempt
			for _, at := range in.Attempts {
				at.At = time.Time{}
				atts = append(atts, at)
			}
			in.Attempts = atts
		} else {
			cp.CreatedAt = cp.CreatedAt.UTC().Truncate(time.Microsecond)
			in.LoadedAt = in.LoadedAt.UTC().Truncate(time.Microsecond)
			for i := range in.Sources {
				in.Sources[i].StoredAt = in.Sources[i].StoredAt.UTC().Truncate(time.Microsecond)
			}
			for i := range in.Attempts {
				in.Attempts[i].At = in.Attempts[i].At.UTC().Truncate(time.Microsecond)
			}
		}
		// 시도의 원천은 (규칙, 해시, 받은 꼴)만 견준다. 저장소마다 그 밖의 칸을 채우는 정도가 다르다.
		for i := range in.Attempts {
			var rs []history.ReceivedSource
			for _, r := range in.Attempts[i].Sources {
				rs = append(rs, history.ReceivedSource{SourceResult: history.SourceResult{HashRule: r.HashRule, Hash: r.Hash}, Receipts: r.Receipts})
			}
			in.Attempts[i].Sources = rs
		}
		for i := range in.Sources {
			in.Sources[i].Result = nil // 원문은 해시로 견준다
		}
		in.Snapshot = &cp
		return in
	}
	for i := range ea {
		x, y := norm(ea[i]), norm(eb[i])
		// 스냅샷은 id·생성 시각과 내용 지문(ContentHashV1)으로 견준다. 저장소마다 빈 칸의 꼴(nil·빈 목록)이 다를 수 있다.
		if x.Snapshot.ID != y.Snapshot.ID || !x.Snapshot.CreatedAt.Equal(y.Snapshot.CreatedAt) {
			t.Errorf("%s: observation %d: snapshot %s at %v, want %s at %v", step, i, y.Snapshot.ID, y.Snapshot.CreatedAt, x.Snapshot.ID, x.Snapshot.CreatedAt)
		}
		x.Snapshot, y.Snapshot = nil, nil
		if !reflect.DeepEqual(x, y) {
			t.Errorf("%s: observation %d differs:\n  want %+v\n  got  %+v", step, i, x, y)
		}
	}
	la, _ := a.Latest(node)
	lb, _ := b.Latest(node)
	if la == nil || lb == nil || la.ID != lb.ID {
		t.Errorf("%s: current snapshot %v, want %v", step, lb, la)
	}
}

// history1 — 원래 이력: n1에 X → Y → X(되돌림) → X(재사용) → Y → X, 다른 결과 b와 그 뒤의 a(P7). n2에 몇 개.
func history1(l *loader) {
	l.load("n1", "a", "X")
	l.load("n2", "c", "X")
	l.load("n1", "a", "Y")
	l.load("n1", "a", "X")
	l.load("n1", "a", "X")
	l.load("n2", "c", "Y")
	l.load("n1", "a", "Y")
	l.load("n1", "a", "X")
	l.load("n1", "b", "X")
	l.load("n1", "a", "X")
}

// H1 왕복(원래 시각) · H5 복원 뒤의 보통 적재 · H7 복원 표시.
func runRestoreRoundTrip(t *testing.T, src, dst restoreStore) {
	l := &loader{t: t, st: src, tag: "rt"}
	history1(l)
	for _, node := range []string{"n1", "n2"} {
		restoreAll(t, dst, exportNode(t, src, node))
		sameHistory(t, "H1 "+node, src, dst, node, true)
	}
	// H7: 복원한 관측은 표시가 있고 원래 번호를 든다.
	obs, _ := dst.Observations("n1")
	orig, _ := src.Observations("n1")
	for i, o := range obs {
		if o.RestoredAt.IsZero() || o.OriginalSeq != orig[i].Seq {
			t.Errorf("H7: observation %d: restored at %v, original %d (want %d)", o.Seq, o.RestoredAt, o.OriginalSeq, orig[i].Seq)
		}
	}
	if o := orig[0]; !o.RestoredAt.IsZero() || o.OriginalSeq != 0 {
		t.Errorf("H7: a normal observation carries a restore mark: %+v", o)
	}
	// H5: 같은 보통 적재를 양쪽에 하면 같은 결정이 나온다.
	// 새 스냅샷의 id가 양쪽에서 같도록 같은 이름과 같은 번호에서 시작한다.
	ld := &loader{t: t, st: dst, tag: l.tag, seq: l.seq}
	for _, step := range [][2]string{{"a", "X"}, {"a", "Y"}, {"b", "X"}, {"b", "Y"}, {"b", "X"}, {"b", "Y"}, {"a", "X"}, {"a", "Y"}} {
		want := l.load("n1", step[0], step[1])
		got := ld.load("n1", step[0], step[1])
		if want.Reused != got.Reused || want.ObservationKey != got.ObservationKey {
			t.Errorf("H5 %v: source %+v, restored %+v", step, want, got)
		}
	}
	sameHistory(t, "H5", src, dst, "n1", false)
}

// H1 같은 시각: 시각이 모두 같은 보존본도 원래 번호의 순서대로 복원되고, 현재 스냅샷은 마지막 관측의 것이다.
func runRestoreEqualTimes(t *testing.T, src, dst restoreStore) {
	l := &loader{t: t, st: src, tag: "eq"}
	history1(l)
	at := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ins := exportNode(t, src, "n1")
	for i := range ins {
		ins[i].LoadedAt = at
		cp := *ins[i].Snapshot
		cp.CreatedAt = at
		ins[i].Snapshot = &cp
		for j := range ins[i].Sources {
			ins[i].Sources[j].StoredAt = at
		}
		for j := range ins[i].Attempts {
			ins[i].Attempts[j].At = at
		}
	}
	refs := restoreAll(t, dst, ins)
	for i := 1; i < len(refs); i++ {
		if refs[i].Seq <= refs[i-1].Seq {
			t.Errorf("H1 equal times: restored out of order: %+v", refs)
		}
	}
	sameHistory(t, "H1 equal times", src, dst, "n1", false)
	obs, _ := dst.Observations("n1")
	for _, o := range obs {
		if !o.LoadedAt.Equal(at) {
			t.Errorf("H1 equal times: observation %d loaded at %v, want the time as received", o.Seq, o.LoadedAt)
		}
	}
}

// H2 멱등: 전부 복원한 뒤 처음부터 다시 보내면 모두 AlreadyPresent다. 같은 키에 다른 내용이면 거절한다.
// H2b: 보통 적재(created, reused 따로) 뒤에는 이미 복원한 관측의 재요청은 받되 새 관측은 막는다. 다른 노드는 상관없다.
func runRestoreRepeat(t *testing.T, src restoreStore, dstCreated, dstReused restoreStore) {
	l := &loader{t: t, st: src, tag: "rp"}
	history1(l)
	ins := exportNode(t, src, "n1")
	insN2 := exportNode(t, src, "n2")
	for _, dst := range []restoreStore{dstCreated, dstReused} {
		head := ins[:len(ins)-2]
		restoreAll(t, dst, head)
		for i, ref := range restoreAll(t, dst, head) {
			if !ref.AlreadyPresent {
				t.Errorf("H2: resending observation %d wrote again: %+v", i, ref)
			}
		}
		before := exportNode(t, dst, "n1")
		// 같은 키, 다른 내용: 시도 시각 하나, 원래 번호, 받은 꼴 하나.
		bad := []func(*history.RestoreInput){
			func(in *history.RestoreInput) { in.Attempts[0].At = in.Attempts[0].At.Add(time.Second) },
			func(in *history.RestoreInput) { in.OriginalSeq += 1000 },
			func(in *history.RestoreInput) {
				in.Attempts[0].Sources = []history.ReceivedSource{in.Attempts[0].Sources[0]}
				in.Attempts[0].Sources[0].Receipts = []history.Receipt{{Verification: history.VerificationUnchecked, VerifyMode: history.VerifyModeNone, Copies: 1}}
			},
			func(in *history.RestoreInput) { in.LoadedAt = in.LoadedAt.Add(time.Second) },
		}
		for i, mut := range bad {
			in := copyInput(head[1])
			mut(&in)
			if _, err := dst.RestoreObservation(in); !errors.Is(err, history.ErrRestoreRefused) {
				t.Errorf("H2: same key with different content %d was not refused: %v", i, err)
			}
		}
		if after := exportNode(t, dst, "n1"); !reflect.DeepEqual(before, after) {
			t.Errorf("H2: a refused restore changed the history")
		}
	}
	// created: 복원한 다음 관측과 다른 조건(Z)으로 보통 적재 → 새 관측.
	ld := &loader{t: t, st: dstCreated, tag: "rp-c"}
	if ref := ld.load("n1", "a", "Z"); ref.Reused {
		t.Fatalf("H2b created: the normal load reused: %+v", ref)
	}
	// reused: 마지막으로 복원한 관측과 같은 결과·조건 → 재사용(새 관측 없음, 시도만).
	lr := &loader{t: t, st: dstReused, tag: "rp-r"}
	if ref := lr.load("n1", "a", "Y"); !ref.Reused {
		t.Fatalf("H2b reused: the normal load did not reuse: %+v", ref)
	}
	head := ins[:len(ins)-2]
	for name, dst := range map[string]restoreStore{"created": dstCreated, "reused": dstReused} {
		for i, ref := range restoreAll(t, dst, head) {
			if !ref.AlreadyPresent {
				t.Errorf("H2b %s: resending restored observation %d after a normal load: %+v", name, i, ref)
			}
		}
		if _, err := dst.RestoreObservation(ins[len(ins)-2]); !errors.Is(err, history.ErrRestoreRefused) {
			t.Errorf("H2b %s: a new observation was restored after a normal load: %v", name, err)
		}
		// 다른 노드는 상관없다.
		restoreAll(t, dst, insN2)
	}
}

func copyInput(in history.RestoreInput) history.RestoreInput {
	in.Sources = append([]history.SourceResult(nil), in.Sources...)
	atts := make([]history.RestoreAttempt, len(in.Attempts))
	for i, a := range in.Attempts {
		a.Sources = append([]history.ReceivedSource(nil), a.Sources...)
		atts[i] = a
	}
	in.Attempts = atts
	cp := *in.Snapshot
	in.Snapshot = &cp
	return in
}

// H3 거절: 입력만으로 틀린 것, 저장소와 맞지 않는 것. 거절은 아무것도 쓰지 않는다.
func runRestoreRefusals(t *testing.T, src, dst, dstNormal restoreStore) {
	l := &loader{t: t, st: src, tag: "rf"}
	history1(l)
	ins := exportNode(t, src, "n1")
	// ins: 0 X, 1 Y, 2 X(되돌림), 3 Y(되돌림), 4 X(되돌림), 5 b·X, 6 a·X(P7 재사용 → 시도만 늘고 관측 없음)
	input := []struct {
		name string
		mut  func(*history.RestoreInput)
	}{
		{"result text changed", func(in *history.RestoreInput) {
			r := restoreResult("n1", "zz")
			in.Sources[0].Result = r
		}},
		{"hash changed", func(in *history.RestoreInput) { in.Sources[0].Hash = "00" + in.Sources[0].Hash[2:] }},
		{"sources key", func(in *history.RestoreInput) { in.SourcesKey = "x" }},
		{"observation key", func(in *history.RestoreInput) { in.ObservationKey = "x" }},
		{"processing key", func(in *history.RestoreInput) { in.ProcessingKey = "Q" }},
		{"content fingerprint", func(in *history.RestoreInput) { in.ContentHashV1 = "x" }},
		{"snapshot node", func(in *history.RestoreInput) { in.Snapshot.NodeID = "n2" }},
		{"no attempts", func(in *history.RestoreInput) { in.Attempts = nil }},
		{"first attempt reused", func(in *history.RestoreInput) { in.Attempts[0].Outcome = history.OutcomeReused }},
		{"no original seq", func(in *history.RestoreInput) { in.OriginalSeq = 0 }},
		{"source of another node", func(in *history.RestoreInput) { in.Sources[0].NodeID = "n2" }},
		{"no stored time", func(in *history.RestoreInput) { in.Sources[0].StoredAt = time.Time{} }},
	}
	for _, c := range input {
		in := copyInput(ins[0])
		c.mut(&in)
		if _, err := dst.RestoreObservation(in); !errors.Is(err, history.ErrRestoreRefused) {
			t.Errorf("H3 %s: not refused: %v", c.name, err)
		}
	}
	if obs, _ := dst.Observations("n1"); len(obs) != 0 {
		t.Fatalf("H3: refused inputs wrote %d observations", len(obs))
	}
	// 되돌림 근거가 앞 관측이 아니다: 두 번째(Y)를 건너뛰고 세 번째(X 되돌림)를 먼저.
	restoreAll(t, dst, ins[:1])
	if _, err := dst.RestoreObservation(ins[2]); !errors.Is(err, history.ErrRestoreRefused) {
		t.Errorf("H3 return basis: not refused: %v", err)
	}
	restoreAll(t, dst, ins[1:3])
	// 순서: 이미 복원한 것보다 앞 번호.
	early := copyInput(ins[3])
	early.OriginalSeq = ins[0].OriginalSeq
	if _, err := dst.RestoreObservation(early); !errors.Is(err, history.ErrRestoreRefused) {
		t.Errorf("H3 order: not refused: %v", err)
	}
	// 재처리 관계가 계산과 다르다.
	rp := copyInput(ins[3])
	rp.ReprocessOfKey = ins[2].ObservationKey
	if _, err := dst.RestoreObservation(rp); !errors.Is(err, history.ErrRestoreRefused) {
		t.Errorf("H3 reprocess: not refused: %v", err)
	}
	// 같은 내용의 스냅샷을 다른 id로.
	dup := copyInput(ins[3])
	dup.Snapshot.ID = "other-id"
	if _, err := dst.RestoreObservation(dup); !errors.Is(err, history.ErrRestoreRefused) {
		t.Errorf("H3 snapshot id: not refused: %v", err)
	}
	restoreAll(t, dst, ins[3:])
	sameHistory(t, "H3 after refusals", src, dst, "n1", true)

	// 보통 적재로 이력이 있는 노드에는 복원하지 않는다.
	ln := &loader{t: t, st: dstNormal, tag: "rf-n"}
	ln.load("n1", "a", "X")
	if _, err := dstNormal.RestoreObservation(ins[0]); !errors.Is(err, history.ErrRestoreRefused) {
		t.Errorf("H3 normal node: not refused: %v", err)
	}
}

// H4 요구 6: v1 되돌림 키(직전 관측 번호)로 적은 보존본을 번호가 다른 저장소에 복원한 뒤, 보통 적재가 새로 계산한
// 키가 복원한 옛 키와 우연히 같아지면 안 된다. 원래 이력: 다른 노드 관측 넷(1~4) 뒤 n1에 X(5) → Y(6) → X(7, v1
// 되돌림 근거 6). 빈 저장소에 n1만 복원하면 1·2·3이 된다. 그 뒤 Y·X·Y·X를 적재하면 X 직전의 Y가 6번이 된다.
func runRestoreKeyCollision(t *testing.T, dst restoreStore) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	src := restoreSource(t, "n1", "a")
	recv := []history.ReceivedSource{src}
	skey := history.SourcesKey(recv)
	mk := func(orig int64, cond, key string, fromSeq int64, reprocess string) history.RestoreInput {
		snap := &history.Snapshot{ID: "h4-" + strconv.FormatInt(orig, 10), NodeID: "n1", RulesetVersion: "r",
			CreatedAt: at.Add(time.Duration(orig) * time.Minute),
			Edges:     []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: "a/" + cond, Port: 443, ObservedCount: 1}}}
		s := src.SourceResult
		s.StoredAt = at
		return history.RestoreInput{NodeID: "n1", RulesetVersion: "r", ObservationKey: key, ProcessingKey: cond, SourcesKey: skey,
			OriginalSeq: orig, LoadedAt: snap.CreatedAt, FromSeq: fromSeq, ReprocessOfKey: reprocess,
			Sources: []history.SourceResult{s}, Snapshot: snap, ContentHashV1: history.ContentHashV1(snap),
			Attempts: []history.RestoreAttempt{{At: snap.CreatedAt, Outcome: history.OutcomeCreated, Sources: recv}}}
	}
	bx, by := history.ObservationKey(skey, "X"), history.ObservationKey(skey, "Y")
	x5 := mk(5, "X", bx, 0, "")
	y6 := mk(6, "Y", by, 0, bx)
	x7 := mk(7, "X", history.ReturnObservationKey(bx, 6), 6, by)
	x7.Snapshot = x5.Snapshot // 같은 내용은 같은 스냅샷이다
	x7.ContentHashV1 = x5.ContentHashV1
	restoreAll(t, dst, []history.RestoreInput{x5, y6, x7})
	l := &loader{t: t, st: dst, tag: "h4"}
	for i, c := range []string{"Y", "X", "Y", "X"} {
		snap := &history.Snapshot{ID: "h4-load-" + strconv.Itoa(i), NodeID: "n1", RulesetVersion: "r",
			Edges: []*discoveryv1.ObservedEdge{{SrcNodeId: "n1", DstAddr: "a/" + c, Port: 443, ObservedCount: 1}}}
		ref, err := l.st.AppendObservation(snap, history.ObservationInput{ProcessingKey: c, Sources: []history.ReceivedSource{restoreSource(t, "n1", "a")}})
		if err != nil {
			t.Fatal(err)
		}
		if ref.Reused {
			t.Errorf("H4: load %d (%s) after the restore reused observation %d — a switch must make a new observation", i, c, ref.Seq)
		}
	}
	cur, _ := dst.Latest("n1")
	if cur == nil || cur.Edges[0].GetDstAddr() != "a/X" {
		t.Errorf("H4: current snapshot %v, want the X verdict", cur)
	}
}

// H6 V2 키: X → Y → X → Y → X의 키가 모두 다르고 다음 키는 직전 관측의 키로 정해진다. 동시 적재는 return_test의 R3.
func runReturnKeysV2(t *testing.T, st restoreStore) {
	l := &loader{t: t, st: st, tag: "v2"}
	var refs []history.ObservationRef
	for _, c := range []string{"X", "Y", "X", "Y", "X"} {
		refs = append(refs, l.load("n1", "a", c))
	}
	skey := history.SourcesKey([]history.ReceivedSource{restoreSource(t, "n1", "a")})
	seen := map[string]bool{}
	for i, r := range refs {
		if seen[r.ObservationKey] || r.Reused {
			t.Errorf("H6: switch %d reused or repeated a key: %+v", i, r)
		}
		seen[r.ObservationKey] = true
		if i >= 2 {
			cond := []string{"X", "Y"}[i%2]
			if want := history.ReturnObservationKeyV2(history.ObservationKey(skey, cond), refs[i-1].ObservationKey); r.ObservationKey != want {
				t.Errorf("H6: switch %d key is not the v2 return key of the previous observation", i)
			}
		}
	}
}

func TestRestoreMem(t *testing.T) {
	m := history.NewMemStore
	runRestoreRoundTrip(t, m(), m())
	runRestoreEqualTimes(t, m(), m())
	runRestoreRepeat(t, m(), m(), m())
	runRestoreRefusals(t, m(), m(), m())
	runRestoreKeyCollision(t, m())
	runReturnKeysV2(t, m())
}

func TestRestorePg(t *testing.T) {
	p := func() restoreStore { return newReturnPg(t) }
	runRestoreRoundTrip(t, p(), p())
	runRestoreEqualTimes(t, p(), p())
	runRestoreRepeat(t, p(), p(), p())
	runRestoreRefusals(t, p(), p(), p())
	runRestoreKeyCollision(t, p())
	runReturnKeysV2(t, p())
	// 원본은 메모리, 복원은 PostgreSQL — 두 저장소가 같은 이력을 만든다.
	runRestoreRoundTrip(t, history.NewMemStore(), p())
}
