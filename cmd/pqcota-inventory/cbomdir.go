// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/cbomexport"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/sourceevidence/view"
)

// -cbom … -out-dir: 대상마다 문서 하나와 manifest.json을 새 디렉터리에 쓴다(계획 2026-12-18-cbom-followups §7).
//
// 전부 쓰거나 아무것도 공개하지 않는다. 모든 대상을 먼저 읽어 문서를 만들고, 같은 상위 디렉터리의 임시
// 디렉터리에 다 쓴 뒤, 있는 것을 바꾸지 않는 rename으로 -out-dir 자리에 놓는다. rename이 공개 시점이다.
//   - rename 전 실패: 자기 임시 디렉터리만 지우고 종료 1.
//   - rename 뒤 상위 디렉터리 fsync 실패: 완성된 -out-dir은 그대로 두고 종료 1. 성공 메시지는 내지 않는다.
//   - 끊긴 실행이 남긴 .pqcota-cbom-* 는 자동으로 지우지 않는다(다른 실행의 것일 수 있다).

const (
	cbomManifestName   = "manifest.json"
	cbomManifestFormat = "pqcota-cbom-manifest/v1"
	cbomTempPrefix     = ".pqcota-cbom-"
	cbomPrefixMax      = 48
)

// 시험용 고리. 운영에서는 바꾸지 않는다.
var (
	cbomNameHash    = targetHash
	renameNoReplace = renameNoReplaceOS
	syncDir         = syncDirOS
	cbomWriteFile   = writeSynced
	cbomStage       = func(stage string) {} // "before-rename"·"after-rename"
)

var (
	errOutExists          = errors.New("the destination already exists")
	errNoReplaceNotOnHere = errors.New("this file system cannot rename without replacing")
)

type cbomManifest struct {
	Format    string              `json:"format"`
	Tool      string              `json:"tool"`
	WrittenAt string              `json:"written_at"`
	Note      string              `json:"note"`
	Documents []cbomManifestEntry `json:"documents"`
}

type cbomManifestEntry struct {
	Node             string `json:"node"`
	Selection        string `json:"selection"`
	SnapshotID       string `json:"snapshot_id"`
	SnapshotStoredAt string `json:"snapshot_stored_at,omitempty"`
	File             string `json:"file"`
	SHA256           string `json:"sha256"`
	Components       int    `json:"components"`
	EdgesExported    int    `json:"edges_exported"`
}

const cbomManifestNote = "each document is one snapshot of one node; the snapshots were stored at different times, " +
	"and client and server communication records in different documents are not paired or added up"

// targetHash — 대상(노드, 고른 방식, 준 스냅샷 id)의 경계를 보존한 해시 앞 12자.
func targetHash(node, selection, snapArg string) string {
	b, _ := json.Marshal([]string{node, selection, snapArg})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])[:12]
}

// safePrefix — 노드 ID를 파일 이름 앞부분으로. 소문자, [a-z0-9._-] 밖은 「_」, 앞의 「.」은 「_」, 48바이트까지.
func safePrefix(node string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(node) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	s := []byte(b.String())
	for i := 0; i < len(s) && s[i] == '.'; i++ {
		s[i] = '_'
	}
	if len(s) > cbomPrefixMax {
		s = s[:cbomPrefixMax]
	}
	if len(s) == 0 {
		return "node"
	}
	return string(s)
}

func cbomFileName(p *cbomPick) string {
	return safePrefix(p.Node) + "-" + cbomNameHash(p.Node, p.Selection, p.SnapshotArg) + ".cdx.json"
}

// writeCBOMDir — 여러 대상을 -out-dir에 쓴다. 오류면 종료 1이다.
func writeCBOMDir(store history.Store, targets []string, outDir string, now time.Time, stderr io.Writer) error {
	outDir = filepath.Clean(outDir)
	if _, err := os.Lstat(outDir); err == nil {
		return fmt.Errorf("%s already exists — nothing written", view.Safe(outDir))
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("checking %s: %w", view.Safe(outDir), err)
	}
	parent := filepath.Dir(outDir)
	if fi, err := os.Stat(parent); err != nil || !fi.IsDir() {
		return fmt.Errorf("the parent directory %s does not exist — nothing written (it is not created for you)", view.Safe(parent))
	}

	// 1. 모든 대상을 읽고 문서를 만든다. 스냅샷은 대상마다 한 번 고르고 끝까지 그 값을 쓴다.
	type doc struct {
		pick *cbomPick
		data []byte
		sum  cbomexport.Summary
		name string
	}
	docs := make([]doc, 0, len(targets))
	for _, t := range targets {
		p, err := pickCBOM(store, t)
		if err != nil {
			return err
		}
		data, sum, err := buildCBOM(p, now)
		if err != nil {
			return fmt.Errorf("%s: %w", view.Safe(t), err)
		}
		docs = append(docs, doc{pick: p, data: data, sum: sum, name: cbomFileName(p)})
	}

	// 2. 이름 충돌: 대소문자를 가리지 않는 파일 시스템에서도 겹치지 않아야 한다.
	seen := map[string]string{strings.ToLower(cbomManifestName): "the manifest"}
	for _, d := range docs {
		k := strings.ToLower(d.name)
		if other, dup := seen[k]; dup {
			return fmt.Errorf("file names collide: %s (target %s and %s) — nothing written", view.Safe(d.name), view.Safe(d.pick.Target), view.Safe(other))
		}
		seen[k] = d.pick.Target
	}

	// 3. 목록 파일. 문서와 같은 스냅샷 값과 같은 바이트에서 만든다.
	m := cbomManifest{Format: cbomManifestFormat, Tool: toolVersion(), WrittenAt: now.UTC().Format(time.RFC3339), Note: cbomManifestNote}
	for _, d := range docs {
		h := sha256.Sum256(d.data)
		var body struct {
			Components []json.RawMessage `json:"components"`
		}
		if err := json.Unmarshal(d.data, &body); err != nil {
			return fmt.Errorf("reading back %s: %w", view.Safe(d.name), err)
		}
		e := cbomManifestEntry{Node: d.pick.Node, Selection: d.pick.Selection, SnapshotID: d.pick.Snapshot.ID,
			File: d.name, SHA256: hex.EncodeToString(h[:]), Components: len(body.Components), EdgesExported: d.sum.Edges}
		if !d.pick.Snapshot.CreatedAt.IsZero() {
			e.SnapshotStoredAt = d.pick.Snapshot.CreatedAt.UTC().Format(time.RFC3339)
		}
		m.Documents = append(m.Documents, e)
	}
	mdata, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding the manifest: %w", err)
	}
	mdata = append(mdata, '\n')

	// 4. 임시 디렉터리에 다 쓴다(0700, 파일은 0600, 각각 fsync).
	tmp, err := os.MkdirTemp(parent, cbomTempPrefix)
	if err != nil {
		return fmt.Errorf("creating a temporary directory next to %s: %w — nothing written", view.Safe(outDir), err)
	}
	fail := func(err error) error { // rename 전: 자기 임시 디렉터리만 지운다
		os.RemoveAll(tmp)
		return err
	}
	for _, d := range docs {
		if err := cbomWriteFile(filepath.Join(tmp, d.name), d.data); err != nil {
			return fail(fmt.Errorf("writing %s: %w — nothing written", view.Safe(d.name), err))
		}
	}
	if err := cbomWriteFile(filepath.Join(tmp, cbomManifestName), mdata); err != nil {
		return fail(fmt.Errorf("writing the manifest: %w — nothing written", err))
	}
	if err := syncDir(tmp); err != nil {
		return fail(fmt.Errorf("syncing the temporary directory: %w — nothing written", err))
	}

	// 5. 공개: 있는 것을 바꾸지 않는 rename.
	cbomStage("before-rename")
	if err := renameNoReplace(tmp, outDir); err != nil {
		switch {
		case errors.Is(err, errOutExists):
			return fail(fmt.Errorf("%s appeared while writing — nothing written, and what is there was left as it is", view.Safe(outDir)))
		case errors.Is(err, errNoReplaceNotOnHere):
			return fail(fmt.Errorf("%s: %w; it was not replaced with an ordinary rename — nothing written. Write to a directory on another file system", view.Safe(outDir), err))
		default:
			return fail(fmt.Errorf("moving the documents into %s: %w — nothing written", view.Safe(outDir), err))
		}
	}
	cbomStage("after-rename")

	// 6. 공개 뒤: 상위 디렉터리를 fsync한다. 실패해도 완성된 출력은 지우지 않는다.
	if err := syncDir(parent); err != nil {
		return fmt.Errorf("the output in %s is complete, but whether it was durably written to disk could not be confirmed (%v); the directory is kept", view.Safe(outDir), err)
	}

	for i, d := range docs {
		cbomSummary(stderr, d.pick, d.sum)
		fmt.Fprintf(stderr, "  → %s · sha256 %s\n", view.Safe(d.name), m.Documents[i].SHA256)
	}
	fmt.Fprintf(stderr, "wrote %d CycloneDX %s document(s) and %s to %s\n", len(docs), cbomexport.SpecVersion, cbomManifestName, view.Safe(outDir))
	return nil
}

// writeSynced — 새 파일(0600)에 쓰고 fsync한다. 있는 파일은 건드리지 않는다.
func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
