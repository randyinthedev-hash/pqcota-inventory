// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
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

// cbomList — 되풀이할 수 있는 -cbom. 노드 ID에는 글자 제한이 없어(쉼표도 들어갈 수 있다) 한 값 안에서
// 대상을 가르지 않는다(계획 2026-12-18-cbom-followups §7.2).
type cbomList []string

func (l *cbomList) String() string     { return strings.Join(*l, " ") }
func (l *cbomList) Set(v string) error { *l = append(*l, v); return nil }

// cbomArgs — -cbom·-out·-out-dir의 짝을 본다. 모양 오류는 종료 2다(접속하기 전에).
func cbomArgs(targets []string, out, outDir string, partSet bool) (int, error) {
	if len(targets) == 0 {
		if outDir != "" {
			return 2, fmt.Errorf("-out-dir only works with -cbom")
		}
		return 0, nil
	}
	if partSet {
		return 2, fmt.Errorf("-part only works with -source-result; -cbom writes CycloneDX documents")
	}
	if out != "" && outDir != "" {
		return 2, fmt.Errorf("use -out for one target or -out-dir for several, not both")
	}
	if outDir == "" {
		if len(targets) > 1 {
			return 2, fmt.Errorf("several -cbom targets need -out-dir <directory>; -out writes one document")
		}
		if out == "" {
			return 2, fmt.Errorf("-cbom needs -out <file> (or -out-dir <directory>): the document is written to a file and not printed to the terminal")
		}
	} else if code, err := outDirArg(outDir); err != nil {
		return code, err
	}
	seen := map[string]bool{}
	for _, t := range targets {
		if _, _, err := cbomTarget(t); err != nil {
			return 2, err
		}
		if seen[t] {
			return 2, fmt.Errorf("target %s is given twice", view.Safe(t))
		}
		seen[t] = true
	}
	return 0, nil
}

// outDirArg — -out-dir의 모양. Linux 밖에서는 바꾸지 않는 rename이 없어 받지 않는다.
func outDirArg(dir string) (int, error) {
	if !outDirSupported {
		return 2, fmt.Errorf("-out-dir is supported only on Linux: it needs a rename that never replaces an existing directory; use -out for one target")
	}
	if strings.TrimSpace(dir) == "" {
		return 2, fmt.Errorf("-out-dir needs a directory path")
	}
	switch filepath.Base(dir) { // 정리하기 전의 마지막 이름(「x/..」도 막는다)
	case ".", "..", string(filepath.Separator):
		return 2, fmt.Errorf("-out-dir must name a new directory (got %q)", view.Safe(dir))
	}
	return 0, nil
}

// cbomPick — 대상 하나에 대해 고른 스냅샷과 그 관측. 한 번 고르면 끝까지 이 값을 쓴다(§7.8의 4).
type cbomPick struct {
	Node, Selection, Target, SnapshotArg string
	Snapshot                             *history.Snapshot
	Observations                         []cbomexport.ObservationSource
}

// pickCBOM — 대상의 스냅샷을 한 번 읽어 고정하고, 그 스냅샷을 가리키는 관측과 원천 결과를 모은다.
func pickCBOM(store history.Store, target string) (*cbomPick, error) {
	node, snapID, _ := cbomTarget(target)
	p := &cbomPick{Node: node, Target: target, SnapshotArg: snapID, Selection: cbomexport.SelectedNamed}
	if snapID == "" {
		p.Selection = cbomexport.SelectedCurrent
		s, err := store.Latest(node)
		if err != nil {
			return nil, fmt.Errorf("reading the current snapshot of %s: %w", view.Safe(node), err)
		}
		if s == nil {
			return nil, fmt.Errorf("no snapshot for node %s — nothing written", view.Safe(node))
		}
		p.Snapshot = s
	} else {
		s, err := store.ByID(snapID)
		if err != nil {
			return nil, fmt.Errorf("reading snapshot %s: %w", view.Safe(snapID), err)
		}
		if s == nil {
			return nil, fmt.Errorf("no such snapshot: %s — nothing written", view.Safe(snapID))
		}
		if s.NodeID != node {
			return nil, fmt.Errorf("snapshot %s belongs to node %s, not %s — nothing written", view.Safe(snapID), view.Safe(s.NodeID), view.Safe(node))
		}
		p.Snapshot = s
	}
	if led, ok := store.(history.ObservationLedger); ok {
		all, err := led.Observations(node)
		if err != nil {
			return nil, fmt.Errorf("reading observations: %w", err)
		}
		for _, o := range all {
			if o.SnapshotID != p.Snapshot.ID {
				continue
			}
			var srcs []history.SourceResult
			if o.ObservationKey != "" {
				if srcs, err = led.ObservationSources(o.Seq); err != nil {
					return nil, fmt.Errorf("reading the source results of observation %d: %w", o.Seq, err)
				}
			}
			p.Observations = append(p.Observations, cbomexport.ObservationSource{Observation: o, Sources: srcs})
		}
	}
	return p, nil
}

// buildCBOM — 고른 스냅샷으로 문서를 만들고 스스로 검사한다. 저장소를 다시 읽지 않는다.
func buildCBOM(p *cbomPick, now time.Time) ([]byte, cbomexport.Summary, error) {
	data, sum, err := cbomexport.Build(cbomexport.Input{Snapshot: p.Snapshot, Selection: p.Selection, Observations: p.Observations,
		ToolVersion: toolVersion(), ExportedAt: now})
	if err != nil {
		return nil, sum, fmt.Errorf("building the document: %w", err)
	}
	if v := ingest.ValidateCBOM(data); !v.OK {
		return nil, sum, fmt.Errorf("the document failed its own check (%s) — nothing written", v.Reason)
	}
	return data, sum, nil
}

// writeCBOM — 대상 스냅샷과 그 출처를 읽어 문서를 만들고 새 파일에 쓴다. 실패하면 아무 파일도 남기지 않는다.
func writeCBOM(store history.Store, target, out string, now time.Time, stderr io.Writer) error {
	p, err := pickCBOM(store, target)
	if err != nil {
		return err
	}
	data, sum, err := buildCBOM(p, now)
	if err != nil {
		return err
	}
	if err := writeNew(out, data); err != nil {
		return err
	}
	cbomSummary(stderr, p, sum)
	ws := sha256.Sum256(data)
	fmt.Fprintf(stderr, "wrote CycloneDX %s (%d bytes) to %s · sha256 %s\n", cbomexport.SpecVersion, len(data), view.Safe(out), hex.EncodeToString(ws[:]))
	return nil
}

// cbomSummary — 문서 하나의 요약 두 줄(표준 오류).
func cbomSummary(w io.Writer, p *cbomPick, sum cbomexport.Summary) {
	how := "named"
	if p.Selection == cbomexport.SelectedCurrent {
		how = "the node's current snapshot"
	}
	fmt.Fprintf(w, "node %s · snapshot %s (%s) · stored %s (load time) · %d observation(s)\n",
		view.Safe(p.Snapshot.NodeID), view.Safe(p.Snapshot.ID), how, tsOrNot(p.Snapshot.CreatedAt), len(p.Observations))
	fmt.Fprintf(w, "  %d libraries · %d applications · %d algorithms", sum.Libraries, sum.Applications, sum.Algorithms)
	if sum.SkippedFindings > 0 {
		fmt.Fprintf(w, " · %d findings not listed (runtime not identified; see -source-result)", sum.SkippedFindings)
	}
	if sum.Edges > 0 {
		fmt.Fprintf(w, " · %d connection records (this node's own; not a count of connections)", sum.Edges)
	}
	fmt.Fprintln(w)
}

// toolVersion — --version 줄에서 명령 이름을 뺀 것(릴리스면 「v0.23.0 (go… linux/amd64)」).
func toolVersion() string {
	bi, ok := debug.ReadBuildInfo()
	return strings.TrimPrefix(version.Line(bi, ok, "pqcota-inventory"), "pqcota-inventory ")
}
