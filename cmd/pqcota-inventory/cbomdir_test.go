// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// -cbom … -out-dir(계획 2026-12-18-cbom-followups §7). 번호는 그 계획서 §7.6·§7.8의 시험 표다.

var mdNow = time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)

// mdStore — 노드 둘(n1은 스냅샷 둘, n2는 하나)을 담은 메모리 저장소.
func mdStore(t *testing.T) *history.MemStore {
	t.Helper()
	st, _ := history.NewMemStoreIn("acme")
	srLoad(t, st, "a", cbCollectorResult("n1", "3.0.13"))
	srLoad(t, st, "b", cbCollectorResult("n1", "3.5.1"))
	srLoad(t, st, "c", cbCollectorResult("n2", "3.5.1"))
	return st
}

func readManifest(t *testing.T, dir string) cbomManifest {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, cbomManifestName))
	if err != nil {
		t.Fatal(err)
	}
	var m cbomManifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// checkManifest — 목록의 파일·SHA-256·스냅샷 ID가 디렉터리의 문서와 맞는다. 디렉터리에 다른 것은 없다.
func checkManifest(t *testing.T, dir string) cbomManifest {
	t.Helper()
	m := readManifest(t, dir)
	want := map[string]bool{cbomManifestName: true}
	for _, e := range m.Documents {
		want[e.File] = true
		b, err := os.ReadFile(filepath.Join(dir, e.File))
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != e.SHA256 {
			t.Errorf("%s: sha256 in the manifest differs from the file", e.File)
		}
		if got := docSnapshot(t, b); got != e.SnapshotID {
			t.Errorf("%s: document snapshot %q, manifest %q", e.File, got, e.SnapshotID)
		}
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != len(want) {
		t.Errorf("directory has %d entries, manifest names %d", len(ents), len(want))
	}
	return m
}

func docSnapshot(t *testing.T, b []byte) string {
	t.Helper()
	var d struct {
		Metadata struct {
			Properties []struct{ Name, Value string } `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	for _, p := range d.Metadata.Properties {
		if p.Name == "pqcota:snapshot.id" {
			return p.Value
		}
	}
	return ""
}

// leftovers — 상위 디렉터리의 임시 디렉터리 이름들.
func leftovers(t *testing.T, parent string) []string {
	t.Helper()
	ents, _ := os.ReadDir(parent)
	var out []string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), cbomTempPrefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

func restoreHooks(t *testing.T) {
	h, r, s, w, g := cbomNameHash, renameNoReplace, syncDir, cbomWriteFile, cbomStage
	t.Cleanup(func() { cbomNameHash, renameNoReplace, syncDir, cbomWriteFile, cbomStage = h, r, s, w, g })
}

// M1: 두 노드의 현재 스냅샷. 문서 둘과 목록, 목록의 SHA-256과 스냅샷 ID가 문서와 맞는다. 권한 0700·0600.
func TestCBOMDirTwoNodes(t *testing.T) {
	st := mdStore(t)
	parent := t.TempDir()
	out := filepath.Join(parent, "export")
	var e bytes.Buffer
	if err := writeCBOMDir(st, []string{"n1", "n2"}, out, mdNow, &e); err != nil {
		t.Fatal(err)
	}
	m := checkManifest(t, out)
	if len(m.Documents) != 2 || m.Documents[0].Node != "n1" || m.Documents[1].Node != "n2" {
		t.Fatalf("documents %+v", m.Documents)
	}
	for _, d := range m.Documents {
		if d.Selection != "current" || d.SnapshotStoredAt == "" || d.Components == 0 {
			t.Errorf("entry %+v", d)
		}
		if fi, _ := os.Stat(filepath.Join(out, d.File)); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", d.File, fi.Mode().Perm())
		}
	}
	l1, _ := st.Latest("n1")
	if m.Documents[0].SnapshotID != l1.ID {
		t.Errorf("n1 snapshot %s, want current %s", m.Documents[0].SnapshotID, l1.ID)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", fi.Mode().Perm())
	}
	if m.Format != cbomManifestFormat || m.WrittenAt != "2026-12-19T00:00:00Z" || !strings.Contains(m.Note, "different times") {
		t.Errorf("manifest header %+v", m)
	}
	if !strings.Contains(e.String(), "wrote 2 CycloneDX") || len(leftovers(t, parent)) != 0 {
		t.Errorf("stderr %q leftovers %v", e.String(), leftovers(t, parent))
	}
}

// M2: 한 노드의 현재와 지정. 파일 이름이 다르고, 목록에 고른 방식이 각각 적힌다.
func TestCBOMDirSameNodeTwice(t *testing.T) {
	st := mdStore(t)
	snaps, _ := st.Snapshots("n1")
	old := snaps[0].ID
	if l, _ := st.Latest("n1"); l.ID == old {
		old = snaps[1].ID
	}
	out := filepath.Join(t.TempDir(), "export")
	if err := writeCBOMDir(st, []string{"n1", "n1@" + old}, out, mdNow, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	m := checkManifest(t, out)
	if m.Documents[0].File == m.Documents[1].File || m.Documents[0].Selection != "current" || m.Documents[1].Selection != "named" || m.Documents[1].SnapshotID != old {
		t.Errorf("documents %+v", m.Documents)
	}
}

// M3: 대상 하나라도 없는 노드·없는 스냅샷·다른 노드의 스냅샷이면 -out-dir도 임시 디렉터리도 없다.
func TestCBOMDirRefusals(t *testing.T) {
	st := mdStore(t)
	n2, _ := st.Latest("n2")
	for name, targets := range map[string][]string{
		"missing node":             {"n1", "nope"},
		"missing snapshot":         {"n1", "n2@" + strings.Repeat("f", 64)},
		"snapshot of another node": {"n2", "n1@" + n2.ID},
	} {
		parent := t.TempDir()
		out := filepath.Join(parent, "export")
		if err := writeCBOMDir(st, targets, out, mdNow, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: no error", name)
		}
		if ents, _ := os.ReadDir(parent); len(ents) != 0 {
			t.Errorf("%s: parent has %d entries", name, len(ents))
		}
	}
}

// M4: -out-dir 자리에 빈 디렉터리·파일·끊어진 심볼릭 링크가 있으면 종료 1이고 그대로다.
func TestCBOMDirExisting(t *testing.T) {
	st := mdStore(t)
	for name, mk := range map[string]func(string) error{
		"empty directory": func(p string) error { return os.Mkdir(p, 0o755) },
		"file":            func(p string) error { return os.WriteFile(p, []byte("mine"), 0o644) },
		"dangling link":   func(p string) error { return os.Symlink(filepath.Join(filepath.Dir(p), "nowhere"), p) },
	} {
		parent := t.TempDir()
		out := filepath.Join(parent, "export")
		if err := mk(out); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Lstat(out)
		if err := writeCBOMDir(st, []string{"n1"}, out, mdNow, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "already exists") {
			t.Errorf("%s: %v", name, err)
		}
		after, _ := os.Lstat(out)
		if before.Mode() != after.Mode() || before.ModTime() != after.ModTime() || len(leftovers(t, parent)) != 0 {
			t.Errorf("%s: changed or left a temporary directory", name)
		}
	}
	// 상위 디렉터리가 없으면 만들지 않는다.
	if err := writeCBOMDir(st, []string{"n1"}, filepath.Join(t.TempDir(), "no", "export"), mdNow, &bytes.Buffer{}); err == nil {
		t.Error("missing parent: no error")
	}
}

// M5: 각 문서가 같은 대상·같은 내보낸 시각의 단일 -out 결과와 바이트가 같다.
func TestCBOMDirSameBytesAsSingle(t *testing.T) {
	st := mdStore(t)
	out := filepath.Join(t.TempDir(), "export")
	targets := []string{"n1", "n2"}
	if err := writeCBOMDir(st, targets, out, mdNow, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	m := readManifest(t, out)
	for i, tg := range targets {
		single := filepath.Join(t.TempDir(), "one.cdx.json")
		if err := writeCBOM(st, tg, single, mdNow, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		a, _ := os.ReadFile(single)
		b, _ := os.ReadFile(filepath.Join(out, m.Documents[i].File))
		if !bytes.Equal(a, b) {
			t.Errorf("%s: -out-dir document differs from -out", tg)
		}
	}
}

// M6: 안전화가 같게 만드는 이름, 대소문자, 「.」·「..」, 빈 앞부분, 긴 이름, 예약 이름이 모두 다른 파일이다.
func TestCBOMDirFileNames(t *testing.T) {
	long := strings.Repeat("x", 60)
	nodes := []string{"a/b", "a_b", "a b", "Web", "web", "..", ".hidden", "///", "", long + "1", long + "2", "CON", "nul"}
	seen := map[string]string{strings.ToLower(cbomManifestName): "manifest"}
	for _, n := range nodes {
		name := cbomFileName(&cbomPick{Node: n, Selection: "current"})
		if !strings.HasSuffix(name, ".cdx.json") || strings.HasPrefix(name, ".") || strings.ContainsAny(name, "/ \\") {
			t.Errorf("%q → %q", n, name)
		}
		if len(strings.TrimSuffix(name, ".cdx.json")) > cbomPrefixMax+13 {
			t.Errorf("%q → %q is too long", n, name)
		}
		k := strings.ToLower(name)
		if other, dup := seen[k]; dup {
			t.Errorf("%q and %q both → %q", n, other, name)
		}
		seen[k] = n
	}
	// 명령 참조의 예시 이름
	if n := cbomFileName(&cbomPick{Node: "web-01", Selection: "current"}); n != "web-01-24af8593ab98.cdx.json" {
		t.Errorf("web-01 → %q (the command reference shows web-01-24af8593ab98.cdx.json)", n)
	}
	if p := safePrefix("///"); p != "___" {
		t.Errorf("/// → %q", p)
	}
	if p := safePrefix(""); p != "node" {
		t.Errorf("empty → %q", p)
	}
	if p := safePrefix(".."); p != "__" {
		t.Errorf(".. → %q", p)
	}
	// 실제로 써 본다: 안전화하면 같아지는 노드와 대소문자만 다른 노드.
	st, _ := history.NewMemStoreIn("acme")
	written := []string{"a/b", "a_b", "Web", "web"}
	for i, n := range written {
		srLoad(t, st, string(rune('p'+i)), cbCollectorResult(n, "3.5.1"))
	}
	out := filepath.Join(t.TempDir(), "export")
	if err := writeCBOMDir(st, written, out, mdNow, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if m := checkManifest(t, out); len(m.Documents) != 4 {
		t.Errorf("documents %d", len(m.Documents))
	}
}

// M7: 해시가 겹쳐 두 대상이 같은 이름이 되면(시험용 고리) 아무것도 쓰지 않는다.
func TestCBOMDirNameCollision(t *testing.T) {
	restoreHooks(t)
	cbomNameHash = func(string, string, string) string { return "000000000000" }
	st := mdStore(t)
	parent := t.TempDir()
	err := writeCBOMDir(st, []string{"n1", "n1@" + func() string { s, _ := st.Latest("n1"); return s.ID }()}, filepath.Join(parent, "export"), mdNow, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "collide") {
		t.Fatalf("err %v", err)
	}
	if ents, _ := os.ReadDir(parent); len(ents) != 0 {
		t.Errorf("parent has %d entries", len(ents))
	}
}

// M8: 읽고 쓴 뒤 rename 전에 -out-dir이 생기면(빈 디렉터리·파일이 든 디렉터리·파일) 종료 1, 그것은
// 그대로이고 임시 디렉터리는 지워진다. 보통 rename이면 빈 디렉터리를 바꿔치웠을 경우다.
func TestCBOMDirRace(t *testing.T) {
	restoreHooks(t)
	st := mdStore(t)
	for name, mk := range map[string]func(string) error{
		"empty directory": func(p string) error { return os.Mkdir(p, 0o755) },
		"directory with a file": func(p string) error {
			if err := os.Mkdir(p, 0o755); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(p, "theirs"), []byte("theirs"), 0o644)
		},
		"file": func(p string) error { return os.WriteFile(p, []byte("theirs"), 0o644) },
	} {
		parent := t.TempDir()
		out := filepath.Join(parent, "export")
		cbomStage = func(s string) {
			if s == "before-rename" {
				if err := mk(out); err != nil {
					t.Fatal(err)
				}
			}
		}
		err := writeCBOMDir(st, []string{"n1"}, out, mdNow, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "appeared while writing") {
			t.Errorf("%s: %v", name, err)
		}
		if len(leftovers(t, parent)) != 0 {
			t.Errorf("%s: temporary directory left", name)
		}
		fi, _ := os.Lstat(out)
		if fi.IsDir() {
			ents, _ := os.ReadDir(out)
			if (name == "empty directory" && len(ents) != 0) || (name != "empty directory" && (len(ents) != 1 || ents[0].Name() != "theirs")) {
				t.Errorf("%s: directory changed: %v", name, ents)
			}
		} else if b, _ := os.ReadFile(out); string(b) != "theirs" {
			t.Errorf("%s: file changed", name)
		}
	}
}

// M9: 같은 -out-dir로 여럿이 동시에 쓰면 정확히 하나만 성공하고, 결과는 그 하나의 것이다.
func TestCBOMDirConcurrent(t *testing.T) {
	st := mdStore(t)
	for round := 0; round < 20; round++ {
		parent := t.TempDir()
		out := filepath.Join(parent, "export")
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if writeCBOMDir(st, []string{"n1", "n2"}, out, mdNow, &bytes.Buffer{}) == nil {
					mu.Lock()
					ok++
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if ok != 1 {
			t.Fatalf("round %d: %d writers succeeded", round, ok)
		}
		checkManifest(t, out)
		if l := leftovers(t, parent); len(l) != 0 {
			t.Fatalf("round %d: temporary directories left %v", round, l)
		}
	}
}

// M10: 파일 시스템이 바꾸지 않는 rename을 지원하지 않으면 실패하고, 보통 rename으로 물러서지 않는다.
func TestCBOMDirNoReplaceUnsupported(t *testing.T) {
	restoreHooks(t)
	renameNoReplace = func(string, string) error { return errNoReplaceNotOnHere }
	parent := t.TempDir()
	err := writeCBOMDir(mdStore(t), []string{"n1"}, filepath.Join(parent, "export"), mdNow, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "cannot rename without replacing") {
		t.Fatalf("err %v", err)
	}
	if ents, _ := os.ReadDir(parent); len(ents) != 0 {
		t.Errorf("parent has %d entries", len(ents))
	}
}

// M11: 인자 오류는 접속하기 전에 종료 2이고 아무것도 만들지 않는다.
func TestCBOMDirArguments(t *testing.T) {
	unreachable := "postgres://nobody@127.0.0.1:1/none?connect_timeout=1"
	dir := t.TempDir()
	out, outDir := filepath.Join(dir, "o"), filepath.Join(dir, "d")
	for name, args := range map[string][]string{
		"two targets with -out":   {"-cbom", "n1", "-cbom", "n2", "-out", out},
		"-out and -out-dir":       {"-cbom", "n1", "-out", out, "-out-dir", outDir},
		"-out-dir alone":          {"-out-dir", outDir},
		"same target twice":       {"-cbom", "n1", "-cbom", "n1", "-out-dir", outDir},
		"-out-dir .":              {"-cbom", "n1", "-out-dir", "."},
		"-out-dir ..":             {"-cbom", "n1", "-out-dir", dir + "/.."},
		"with -part":              {"-cbom", "n1", "-out-dir", outDir, "-part", "cbom"},
		"with -history":           {"-cbom", "n1", "-out-dir", outDir, "-history", "n1"},
		"malformed second target": {"-cbom", "n1", "-cbom", "n2@", "-out-dir", outDir},
		"with -init-schema":       {"-init-schema", "-cbom", "n1", "-out-dir", outDir},
	} {
		if code, _, errOut := runInventory(t, unreachable, args...); code != 2 {
			t.Errorf("%s: exit %d (%q)", name, code, errOut)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("created %d entries", len(ents))
	}
}

// M12: 쉼표·공백이 든 노드 ID도 -cbom 하나로 지정된다.
func TestCBOMDirCommaNodes(t *testing.T) {
	var l cbomList
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.Var(&l, "cbom", "")
	if err := fs.Parse([]string{"-cbom", "a,b", "-cbom", "x y"}); err != nil || len(l) != 2 || l[0] != "a,b" || l[1] != "x y" {
		t.Fatalf("parsed %q (%v)", l, err)
	}
	st, _ := history.NewMemStoreIn("acme")
	srLoad(t, st, "p", cbCollectorResult("a,b", "3.5.1"))
	srLoad(t, st, "q", cbCollectorResult("x y", "3.5.1"))
	out := filepath.Join(t.TempDir(), "export")
	if err := writeCBOMDir(st, l, out, mdNow, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	m := checkManifest(t, out)
	if m.Documents[0].Node != "a,b" || m.Documents[1].Node != "x y" {
		t.Errorf("documents %+v", m.Documents)
	}
}

// M13: rename 뒤 상위 디렉터리 fsync가 실패하면 출력은 그대로 두고 종료 1, 성공 메시지는 없다.
func TestCBOMDirSyncAfterPublish(t *testing.T) {
	restoreHooks(t)
	parent := t.TempDir()
	syncDir = func(d string) error {
		if d == parent {
			return errors.New("input/output error")
		}
		return syncDirOS(d)
	}
	out := filepath.Join(parent, "export")
	var e bytes.Buffer
	err := writeCBOMDir(mdStore(t), []string{"n1", "n2"}, out, mdNow, &e)
	if err == nil || !strings.Contains(err.Error(), "is complete, but whether it was durably written to disk could not be confirmed") {
		t.Fatalf("err %v", err)
	}
	if m := checkManifest(t, out); len(m.Documents) != 2 {
		t.Errorf("documents %d", len(m.Documents))
	}
	if e.Len() != 0 {
		t.Errorf("printed on failure: %q", e.String())
	}
}

// M14·M15 하위 프로세스: 정해진 단계에서 os.Exit로 죽는다(지연 정리가 돌지 않는 진짜 중단).
func TestCBOMDirChild(t *testing.T) {
	stage, out := os.Getenv("PQCOTA_CBOM_DIE"), os.Getenv("PQCOTA_CBOM_OUT")
	if stage == "" {
		t.Skip("run by M14·M15 as a child process")
	}
	cbomStage = func(s string) {
		if s == stage {
			os.Exit(3)
		}
	}
	if err := writeCBOMDir(mdStore(t), []string{"n1", "n2"}, out, mdNow, os.Stderr); err != nil {
		t.Fatal(err)
	}
}

func dieAt(t *testing.T, stage, out string) (int, string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCBOMDirChild$")
	cmd.Env = append(os.Environ(), "PQCOTA_CBOM_DIE="+stage, "PQCOTA_CBOM_OUT="+out)
	var e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &e, &e
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("child did not exit with a status: %v (%s)", err, e.String())
	}
	return ee.ExitCode(), e.String()
}

// M14: rename 직후 중단. 완성된 -out-dir이 남고(목록 = 문서), 임시 디렉터리는 없고, 성공 메시지는 없다.
func TestCBOMDirInterruptedAfterRename(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "export")
	code, msg := dieAt(t, "after-rename", out)
	if code != 3 || strings.Contains(msg, "wrote") {
		t.Fatalf("exit %d, output %q", code, msg)
	}
	if m := checkManifest(t, out); len(m.Documents) != 2 {
		t.Errorf("documents %d", len(m.Documents))
	}
	if l := leftovers(t, parent); len(l) != 0 {
		t.Errorf("temporary directories %v", l)
	}
}

// M15: rename 직전 중단. -out-dir은 없고 임시 디렉터리 하나가 남는다(자동으로 지우지 않는다).
// 같은 -out-dir로 다시 돌리면 성공하고, 남은 임시 디렉터리는 그대로다.
func TestCBOMDirInterruptedBeforeRename(t *testing.T) {
	parent := t.TempDir()
	out := filepath.Join(parent, "export")
	if code, msg := dieAt(t, "before-rename", out); code != 3 || strings.Contains(msg, "wrote") {
		t.Fatalf("exit %d, output %q", code, msg)
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("-out-dir exists after an interruption before rename")
	}
	left := leftovers(t, parent)
	if len(left) != 1 {
		t.Fatalf("temporary directories %v", left)
	}
	if err := writeCBOMDir(mdStore(t), []string{"n1", "n2"}, out, mdNow, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	checkManifest(t, out)
	if now := leftovers(t, parent); len(now) != 1 || now[0] != left[0] {
		t.Errorf("temporary directories %v, want %v kept", now, left)
	}
}

// pinStore — Latest를 센다. 노드의 첫 Latest 뒤에 그 노드에 새 결과를 적재한다(그 사이의 적재).
type pinStore struct {
	*history.MemStore
	t     *testing.T
	calls map[string]int
}

func (p *pinStore) Latest(node string) (*history.Snapshot, error) {
	s, err := p.MemStore.Latest(node)
	p.calls[node]++
	if p.calls[node] == 1 {
		srLoad(p.t, p.MemStore, "z"+node, cbCollectorResult(node, "9.9.9"))
	}
	return s, err
}

// M16: current 대상은 한 번 고른 스냅샷을 끝까지 쓴다. 그 사이 적재가 있어도 문서·목록의 스냅샷 ID와
// SHA-256이 맞고, 그 ID는 처음 고른 것이다.
func TestCBOMDirPinsSnapshot(t *testing.T) {
	ms := mdStore(t)
	first1, _ := ms.Latest("n1")
	first2, _ := ms.Latest("n2")
	p := &pinStore{MemStore: ms, t: t, calls: map[string]int{}}
	out := filepath.Join(t.TempDir(), "export")
	if err := writeCBOMDir(p, []string{"n1", "n2"}, out, mdNow, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if p.calls["n1"] != 1 || p.calls["n2"] != 1 {
		t.Errorf("Latest calls %v", p.calls)
	}
	m := checkManifest(t, out)
	if m.Documents[0].SnapshotID != first1.ID || m.Documents[1].SnapshotID != first2.ID {
		t.Errorf("manifest snapshots %s %s, picked %s %s", m.Documents[0].SnapshotID, m.Documents[1].SnapshotID, first1.ID, first2.ID)
	}
	if now1, _ := ms.Latest("n1"); now1.ID == first1.ID {
		t.Fatal("the load in between did not make a new snapshot; the test proves nothing")
	}
}

// M17: rename 전 실패(목록 파일 쓰기 실패)에서 자기 임시 디렉터리만 지우고, 다른 실행의 것은 그대로다.
func TestCBOMDirFailureKeepsOthers(t *testing.T) {
	restoreHooks(t)
	parent := t.TempDir()
	other := filepath.Join(parent, cbomTempPrefix+"other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	cbomWriteFile = func(path string, data []byte) error {
		if filepath.Base(path) == cbomManifestName {
			return errors.New("no space left on device")
		}
		return writeSynced(path, data)
	}
	err := writeCBOMDir(mdStore(t), []string{"n1"}, filepath.Join(parent, "export"), mdNow, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "nothing written") {
		t.Fatalf("err %v", err)
	}
	if l := leftovers(t, parent); len(l) != 1 || l[0] != filepath.Base(other) {
		t.Errorf("temporary directories %v", l)
	}
	if _, err := os.Lstat(filepath.Join(parent, "export")); !os.IsNotExist(err) {
		t.Error("-out-dir exists")
	}
}
