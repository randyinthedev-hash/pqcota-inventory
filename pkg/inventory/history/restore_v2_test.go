// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history_test

import (
	"errors"
	"strings"
	"testing"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// v0.29.0은 v2 지문으로 접는다. v1은 새 JCA 칸(예: providers_summary)을 덮지 않으므로, 원래 이력에 v1이 같고 v2가
// 다른 스냅샷 둘이 따로 있을 수 있다. 복원은 그 둘을 각각 복원해야 하고, 원래 저장소가 접었을 스냅샷만 거절해야 한다.

// jcaSnap — v1이 같고 summary로만 v2가 갈리는 스냅샷.
func jcaSnap(id, node, summary string) *history.Snapshot {
	return &history.Snapshot{ID: id, NodeID: node, RulesetVersion: "r", Findings: []*discoveryv1.Finding{{Id: "j",
		RuntimeAxes: &discoveryv1.Finding_Jca{Jca: &discoveryv1.JcaAxes{AppKeyKind: "jar-path", ProvidersSummary: summary}}}}}
}

// loadSnap — 보통 적재 하나. 돌려주는 것은 그 관측이 가리킨 스냅샷 id다(접혔으면 앞 스냅샷의 id).
func loadSnap(t *testing.T, st restoreStore, snap *history.Snapshot, result string) string {
	t.Helper()
	id := snap.ID
	if _, err := st.AppendObservation(snap, history.ObservationInput{ProcessingKey: "X",
		Sources: []history.ReceivedSource{restoreSource(t, snap.NodeID, result)}}); err != nil {
		t.Fatalf("load %s: %v", id, err)
	}
	return snap.ID
}

func snapCount(t *testing.T, st restoreStore, node string) int {
	t.Helper()
	ss, err := st.Snapshots(node)
	if err != nil {
		t.Fatal(err)
	}
	return len(ss)
}

// R1 — v1이 같고 v2가 다른 스냅샷 둘(A, B)과 A로 접힌 관측 하나. 복원본이 원본과 같고, 복원 뒤 보통 적재도 같은
// 스냅샷으로 접힌다.
func runRestoreSameV1OtherV2(t *testing.T, src, dst restoreStore) {
	a, b := jcaSnap("v2-a", "n1", ""), jcaSnap("v2-b", "n1", "varies (2 variants)")
	if history.ContentHashV1(a) != history.ContentHashV1(b) || history.ContentHashV2(a) == history.ContentHashV2(b) {
		t.Fatal("fixture: want the same v1 and different v2")
	}
	loadSnap(t, src, a, "a")
	loadSnap(t, src, b, "b")
	if got := loadSnap(t, src, jcaSnap("v2-a2", "n1", ""), "c"); got != "v2-a" {
		t.Fatalf("fixture: the third load folded into %s, want v2-a", got)
	}
	if n := snapCount(t, src, "n1"); n != 2 {
		t.Fatalf("fixture: %d snapshots, want 2", n)
	}
	ins := exportNode(t, src, "n1")
	restoreAll(t, dst, ins)
	sameHistory(t, "R1", src, dst, "n1", true)
	// 복원 뒤 보통 적재: 원본과 같은 스냅샷(B)으로 접힌다.
	rs := loadSnap(t, src, jcaSnap("v2-b2", "n1", "varies (2 variants)"), "d")
	rd := loadSnap(t, dst, jcaSnap("v2-b2", "n1", "varies (2 variants)"), "d")
	if rs != "v2-b" || rd != rs {
		t.Errorf("R1: a load after the restore folded into %s (original %s), want v2-b", rd, rs)
	}
}

// R2 — 업그레이드를 걸친 이력: v0.29.0 전에 쓴 행(v2 없음)과, 업그레이드 뒤 첫 적재가 만든 같은 내용의 행(v2 있음).
// 둘 다 복원되고, 앞 행의 v2는 빈 채로 남는다. 그다음 적재는 뒤 행으로 접힌다.
func runRestoreAcrossUpgrade(t *testing.T, pre, src, dst restoreStore) {
	loadSnap(t, pre, jcaSnap("up-old", "n1", ""), "a")
	old := exportNode(t, pre, "n1")
	old[0].ContentHashV2 = "" // v0.28.0이 쓴 행
	restoreAll(t, src, old)
	if got := loadSnap(t, src, jcaSnap("up-new", "n1", ""), "b"); got != "up-new" {
		t.Fatalf("fixture: the first load after the upgrade folded into %s, want a new snapshot", got)
	}
	ins := exportNode(t, src, "n1")
	if len(ins) != 2 || ins[0].ContentHashV2 != "" || ins[1].ContentHashV2 == "" || ins[0].ContentHashV1 != ins[1].ContentHashV1 {
		t.Fatalf("fixture: want an old row without v2 and a new row with v2 and the same v1, got %d inputs", len(ins))
	}
	restoreAll(t, dst, ins)
	sameHistory(t, "R2", src, dst, "n1", true)
	if _, v2, _, _ := dst.StoredFingerprints("up-old"); v2 != "" {
		t.Errorf("R2: the old row was restored with v2 %s, want none", v2)
	}
	rs := loadSnap(t, src, jcaSnap("up-3", "n1", ""), "c")
	rd := loadSnap(t, dst, jcaSnap("up-3", "n1", ""), "c")
	if rs != "up-new" || rd != rs {
		t.Errorf("R2: a later load folded into %s (original %s), want up-new", rd, rs)
	}
}

// R3 — 거절: 원래 저장소가 접었을 스냅샷, 맞지 않는 v2. 거절은 아무것도 쓰지 않고, 그 뒤 맞는 입력은 복원된다.
func runRestoreV2Refusals(t *testing.T, src, dst restoreStore) {
	loadSnap(t, src, jcaSnap("rf-a", "n1", ""), "a")
	loadSnap(t, src, jcaSnap("rf-b", "n1", "varies (2 variants)"), "b")
	ins := exportNode(t, src, "n1")
	restoreAll(t, dst, ins[:1])

	refused := func(name string, in history.RestoreInput, want string) {
		t.Helper()
		before := snapCount(t, dst, "n1")
		_, err := dst.RestoreObservation(in)
		if !errors.Is(err, history.ErrRestoreRefused) || !strings.Contains(err.Error(), want) {
			t.Errorf("R3 %s: got %v, want a refusal with %q", name, err, want)
		}
		if n := snapCount(t, dst, "n1"); n != before {
			t.Errorf("R3 %s: %d snapshots after the refusal, want %d", name, n, before)
		}
	}
	// 기록의 v2가 내용과 다르다.
	in := copyInput(ins[1])
	in.ContentHashV2 = ins[0].ContentHashV2
	refused("wrong v2", in, "v2 content fingerprint")
	// v2가 같은 다른 id — v0.29.0 저장소는 그것을 접었다.
	in = copyInput(ins[1])
	in.Snapshot = jcaSnap("rf-a-again", "n1", "")
	in.Snapshot.CreatedAt = ins[1].Snapshot.CreatedAt
	in.ContentHashV1, in.ContentHashV2 = ins[0].ContentHashV1, ins[0].ContentHashV2
	refused("same v2, other id", in, "already has snapshot rf-a")
	// v2가 없는 행(v0.28.0 이전)인데 v1이 같은 스냅샷이 이미 있다 — 그 판은 v1으로 접었다.
	in = copyInput(ins[1])
	in.ContentHashV2 = ""
	refused("old row, same v1", in, "already has snapshot rf-a")

	restoreAll(t, dst, ins[1:])
	sameHistory(t, "R3", src, dst, "n1", true)
}

func TestRestoreV2Mem(t *testing.T) {
	m := history.NewMemStore
	runRestoreSameV1OtherV2(t, m(), m())
	runRestoreAcrossUpgrade(t, m(), m(), m())
	runRestoreV2Refusals(t, m(), m())
}

func TestRestoreV2Pg(t *testing.T) {
	p := func() restoreStore { return newReturnPg(t) }
	runRestoreSameV1OtherV2(t, p(), p())
	runRestoreAcrossUpgrade(t, p(), p(), p())
	runRestoreV2Refusals(t, p(), p())
}
