// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"time"

	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/version"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/cbomexport"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/ingest"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/sourceevidence/view"
)

// -cbom: 저장된 스냅샷 하나를 CycloneDX 1.6으로 내보낸다(계획 2026-12-17-cbom-export §9, 2단계).
// 대상은 늘 노드 하나다. 노드만 주면 그 노드의 현재 스냅샷이고, 「<노드>@<스냅샷 id>」면 그 스냅샷이다.
// 여러 노드를 한 문서로 묶지 않는다 — 노드마다 시각이 달라 metadata.timestamp 하나로 나타낼 수 없다.

// cbomTarget — "<node>[@<snapshot id>]"를 나눈다. 노드 이름에는 @가 없다고 보고 첫 @에서 자른다.
func cbomTarget(t string) (node, snap string, err error) {
	node, snap, named := strings.Cut(t, "@")
	if node == "" || (named && snap == "") {
		return "", "", fmt.Errorf(`-cbom takes "<node>" or "<node>@<snapshot id>" (got %q)`, view.Safe(t))
	}
	return node, snap, nil
}

// cbomArgs — -cbom의 짝을 본다. 모양 오류는 종료 2다(접속하기 전에).
func cbomArgs(target, out string, partSet bool) (int, error) {
	if target == "" {
		return 0, nil
	}
	if partSet {
		return 2, fmt.Errorf("-part only works with -source-result; -cbom writes one CycloneDX document")
	}
	if out == "" {
		return 2, fmt.Errorf("-cbom needs -out <file>: the document is written to a file and not printed to the terminal")
	}
	if _, _, err := cbomTarget(target); err != nil {
		return 2, err
	}
	return 0, nil
}

// writeCBOM — 대상 스냅샷과 그 출처를 읽어 문서를 만들고 새 파일에 쓴다. 실패하면 아무 파일도 남기지 않는다.
func writeCBOM(store history.Store, target, out string, now time.Time, stderr io.Writer) error {
	node, snapID, _ := cbomTarget(target)
	var snap *history.Snapshot
	selection := cbomexport.SelectedNamed
	if snapID == "" {
		selection = cbomexport.SelectedCurrent
		s, err := store.Latest(node)
		if err != nil {
			return fmt.Errorf("reading the current snapshot of %s: %w", view.Safe(node), err)
		}
		if s == nil {
			return fmt.Errorf("no snapshot for node %s — nothing written", view.Safe(node))
		}
		snap = s
	} else {
		s, err := store.ByID(snapID)
		if err != nil {
			return fmt.Errorf("reading snapshot %s: %w", view.Safe(snapID), err)
		}
		if s == nil {
			return fmt.Errorf("no such snapshot: %s — nothing written", view.Safe(snapID))
		}
		if s.NodeID != node {
			return fmt.Errorf("snapshot %s belongs to node %s, not %s — nothing written", view.Safe(snapID), view.Safe(s.NodeID), view.Safe(node))
		}
		snap = s
	}

	var obs []cbomexport.ObservationSource
	if led, ok := store.(history.ObservationLedger); ok {
		all, err := led.Observations(node)
		if err != nil {
			return fmt.Errorf("reading observations: %w", err)
		}
		for _, o := range all {
			if o.SnapshotID != snap.ID {
				continue
			}
			var srcs []history.SourceResult
			if o.ObservationKey != "" {
				if srcs, err = led.ObservationSources(o.Seq); err != nil {
					return fmt.Errorf("reading the source results of observation %d: %w", o.Seq, err)
				}
			}
			obs = append(obs, cbomexport.ObservationSource{Observation: o, Sources: srcs})
		}
	}

	data, sum, err := cbomexport.Build(cbomexport.Input{Snapshot: snap, Selection: selection, Observations: obs,
		ToolVersion: toolVersion(), ExportedAt: now})
	if err != nil {
		return fmt.Errorf("building the document: %w", err)
	}
	if v := ingest.ValidateCBOM(data); !v.OK {
		return fmt.Errorf("the document failed its own check (%s) — nothing written", v.Reason)
	}
	if err := writeNew(out, data); err != nil {
		return err
	}

	ws := sha256.Sum256(data)
	how := "named"
	if selection == cbomexport.SelectedCurrent {
		how = "the node's current snapshot"
	}
	fmt.Fprintf(stderr, "node %s · snapshot %s (%s) · stored %s (load time) · %d observation(s)\n",
		view.Safe(snap.NodeID), view.Safe(snap.ID), how, tsOrNot(snap.CreatedAt), len(obs))
	fmt.Fprintf(stderr, "  %d libraries · %d applications · %d algorithms", sum.Libraries, sum.Applications, sum.Algorithms)
	if sum.SkippedFindings > 0 {
		fmt.Fprintf(stderr, " · %d findings not listed (runtime not identified; see -source-result)", sum.SkippedFindings)
	}
	if sum.Edges > 0 {
		fmt.Fprintf(stderr, " · %d connection records (this node's own; not a count of connections)", sum.Edges)
	}
	fmt.Fprintln(stderr)
	fmt.Fprintf(stderr, "wrote CycloneDX %s (%d bytes) to %s · sha256 %s\n", cbomexport.SpecVersion, len(data), view.Safe(out), hex.EncodeToString(ws[:]))
	return nil
}

// toolVersion — --version 줄에서 명령 이름을 뺀 것(릴리스면 「v0.23.0 (go… linux/amd64)」).
func toolVersion() string {
	bi, ok := debug.ReadBuildInfo()
	return strings.TrimPrefix(version.Line(bi, ok, "pqcota-inventory"), "pqcota-inventory ")
}
