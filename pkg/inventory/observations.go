// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package inventory

import (
	"fmt"
	"strings"
	"time"

	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// 관측과 그 출처의 화면(-observations, -observation; v0.21.0, pqcota#9). 읽기 전용이고 판정하지 않는다.
// 시각은 두 가지를 나눠 적는다: loaded = 적재 시각(관측 시각이 아니다), collected = 원천 결과에 적힌 원래 관측 시각.

func ts(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func short16(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// RenderObservations — 한 노드의 관측 목록(오래된 것부터).
func RenderObservations(node string, obs []history.Observation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "observations of %s (%d) — loaded = load time, not observation time; collected = the time in the source results\n\n", node, len(obs))
	if len(obs) == 0 {
		b.WriteString("  (none)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "  %-6s %-20s %-26s %-7s %-41s %-9s %s\n", "seq", "loaded", "snapshot", "sources", "collected", "attempts", "note")
	for _, o := range obs {
		collected := "-"
		if !o.CollectedMin.IsZero() {
			collected = ts(o.CollectedMin)
			if !o.CollectedMax.Equal(o.CollectedMin) {
				collected += " … " + ts(o.CollectedMax)
			}
		}
		var note []string
		if o.ObservationKey == "" {
			note = append(note, "no source record (loaded before v0.21.0)")
		}
		if o.ReprocessOf != 0 {
			note = append(note, fmt.Sprintf("reprocessing of %d (other ruleset or asset policy)", o.ReprocessOf))
		}
		if !o.RestoredAt.IsZero() {
			note = append(note, fmt.Sprintf("restored %s (observation %d of the original history)", ts(o.RestoredAt), o.OriginalSeq))
			if o.RestoredBeforeRetention {
				note = append(note, "older than a pruning cut")
			}
		}
		fmt.Fprintf(&b, "  %-6d %-20s %-26s %-7d %-41s %-9d %s\n", o.Seq, ts(o.LoadedAt), o.SnapshotID, o.Sources, collected, o.Attempts, strings.Join(note, "; "))
	}
	return b.String()
}

// RenderObservation — 관측 하나의 원천 결과와 적재 시도. 시도마다 받은 결과의 검증 사실(키는 지문만)을 적는다.
func RenderObservation(o *history.Observation, sources []history.SourceResult, attempts []history.LoadAttempt) string {
	var b strings.Builder
	fmt.Fprintf(&b, "observation %d · node %s · snapshot %s · ruleset %s\n", o.Seq, o.NodeID, o.SnapshotID, o.RulesetVersion)
	fmt.Fprintf(&b, "  loaded %s (load time, not observation time)\n", ts(o.LoadedAt))
	if o.ReprocessOf != 0 {
		fmt.Fprintf(&b, "  reprocessing of observation %d — the same source results under another ruleset or asset policy\n", o.ReprocessOf)
	}
	if !o.RestoredAt.IsZero() {
		// 복원한 관측(v0.28.0): 시각과 검증 사실은 보존본에 적힌 그대로다. 복원은 서명을 다시 검증하지 않는다.
		fmt.Fprintf(&b, "  restored %s from a kept copy — observation %d of the original history; the times and verification results\n", ts(o.RestoredAt), o.OriginalSeq)
		b.WriteString("  below are as recorded there, not checked again\n")
		if o.RestoredBeforeRetention {
			b.WriteString("  it is older than a pruning cut on this node and was restored only because that was allowed; the next pruning may remove it again\n")
		}
	}
	if o.ObservationKey == "" {
		b.WriteString("  no source record: this observation was loaded before v0.21.0\n")
		return b.String()
	}
	fmt.Fprintf(&b, "\n  source results (%d)\n", len(sources))
	fmt.Fprintf(&b, "    %-20s %-22s %-28s %s\n", "collected", "collector", "rule", "hash")
	for _, s := range sources {
		c := s.CollectorID
		if c == "" {
			c = "(not stated)"
		}
		// 해시는 64자 전부다. `-source-result <규칙>:<해시>`에 그대로 넣어 원천 결과를 꺼낸다.
		fmt.Fprintf(&b, "    %-20s %-22s %-28s %s\n", ts(s.CollectedAt), c, s.HashRule, s.Hash)
	}
	fmt.Fprintf(&b, "\n  load attempts (%d)\n", len(attempts))
	for _, a := range attempts {
		what := "created this observation"
		if a.Outcome == history.OutcomeReused {
			what = "same results under the same conditions — returned this observation"
		}
		if !o.RestoredAt.IsZero() && !a.At.After(o.RestoredAt) {
			what += " (recorded before the restore)"
		}
		fmt.Fprintf(&b, "    #%d %s %s\n", a.ID, ts(a.At), what)
		for _, s := range a.Sources {
			// 같은 결과를 서명이 다른 사본으로 받았으면 꼴마다 한 줄이다.
			for _, rc := range s.Receipts {
				key := ""
				if rc.KeyFingerprint != "" {
					key = " key " + rc.KeyFingerprint
				}
				copies := ""
				if rc.Copies > 1 {
					copies = fmt.Sprintf(" (received %d times)", rc.Copies)
				}
				fmt.Fprintf(&b, "      %s %s · %s%s%s\n", short16(s.Hash), rc.Verification, rc.VerifyMode, key, copies)
			}
		}
	}
	return b.String()
}
