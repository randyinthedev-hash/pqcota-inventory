// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package inventory_test

import (
	"strings"
	"testing"
	"time"

	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// H7: 복원한 관측은 목록과 상세에서 복원 표시를 단다. 복원 전 시각의 시도는 「복원 전에 기록」이고, 복원 뒤 보통
// 적재의 시도는 표시가 없다. 보통 관측에는 표시가 없다.
func TestRenderRestoredObservation(t *testing.T) {
	restored := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	o := history.Observation{Seq: 3, NodeID: "n1", SnapshotID: "s1", RulesetVersion: "r", LoadedAt: restored.Add(-48 * time.Hour),
		ObservationKey: "k", RestoredAt: restored, OriginalSeq: 41}
	list := inventory.RenderObservations("n1", []history.Observation{o, {Seq: 4, NodeID: "n1", ObservationKey: "k2"}})
	if !strings.Contains(list, "restored 2026-12-19T12:00:00Z (observation 41 of the original history)") {
		t.Errorf("list has no restore mark:\n%s", list)
	}
	if strings.Count(list, "restored ") != 1 {
		t.Errorf("a normal observation carries a restore mark:\n%s", list)
	}
	rc := []history.ReceivedSource{{SourceResult: history.SourceResult{Hash: strings.Repeat("a", 64)},
		Receipts: []history.Receipt{{Verification: history.VerificationVerified, VerifyMode: history.VerifyModeNodeBound, Copies: 1}}}}
	atts := []history.LoadAttempt{
		{ID: 7, At: restored.Add(-48 * time.Hour), Outcome: history.OutcomeCreated, Sources: rc},
		{ID: 9, At: restored.Add(time.Hour), Outcome: history.OutcomeReused, Sources: rc},
	}
	one := inventory.RenderObservation(&o, nil, atts)
	if !strings.Contains(one, "restored 2026-12-19T12:00:00Z from a kept copy — observation 41 of the original history") {
		t.Errorf("detail has no restore line:\n%s", one)
	}
	if strings.Contains(one, "older than a pruning cut") || strings.Contains(list, "older than a pruning cut") {
		t.Errorf("a restore that was not before a pruning cut is marked as one:\n%s\n%s", list, one)
	}
	if !strings.Contains(one, "#7 2026-12-17T12:00:00Z created this observation (recorded before the restore)") {
		t.Errorf("the restored attempt is not marked:\n%s", one)
	}
	if strings.Contains(one, "returned this observation (recorded before the restore)") {
		t.Errorf("an attempt after the restore is marked as restored:\n%s", one)
	}
	o.RestoredBeforeRetention = true
	if l := inventory.RenderObservations("n1", []history.Observation{o}); !strings.Contains(l, "; older than a pruning cut") {
		t.Errorf("list has no pruning-cut mark:\n%s", l)
	}
	if d := inventory.RenderObservation(&o, nil, nil); !strings.Contains(d, "older than a pruning cut on this node") {
		t.Errorf("detail has no pruning-cut line:\n%s", d)
	}
}
