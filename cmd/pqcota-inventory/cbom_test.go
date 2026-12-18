// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/ingest"
)

// -cbom(계획 2026-12-17-cbom-export §9, 2단계). 번호는 그 계획서의 시험 표다.

func cbCollectorResult(node, version string) *discoveryv1.CollectionResult {
	cbom := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"libcrypto.so.3","properties":[` +
		`{"name":"pqcota:crypto_runtime","value":"openssl"},{"name":"pqcota:openssl.version","value":"` + version + `"},` +
		`{"name":"pqcota:openssl.path","value":"/usr/lib/libcrypto.so.3"},{"name":"pqcota:app_keys","value":"systemd:nginx.service"}]}]}`
	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{CollectorId: "openssl-collector", TargetNodeId: node,
			CollectedAt:     timestamppb.New(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)),
			DetectionMethod: commonv1.DetectionMethod_DETECTION_METHOD_RUNTIME_INTROSPECTION},
		CbomCyclonedx: []byte(cbom), CyclonedxSpecVersion: "1.6",
	}
}

func cbWrite(t *testing.T, st history.Store, target string) (string, []byte, string, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "doc.cdx.json")
	var e bytes.Buffer
	err := writeCBOM(st, target, out, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), &e)
	data, _ := os.ReadFile(out)
	return out, data, e.String(), err
}

// C10: 노드만 주면 현재 스냅샷, 「노드@id」면 그 스냅샷이다. 고른 방식과 원천 결과가 문서에 실린다.
// 다른 스냅샷을 가리키는 관측과 그 원천 결과는 싣지 않는다.
func TestCBOMCurrentAndNamed(t *testing.T) {
	st, _ := history.NewMemStoreIn("acme")
	old := cbCollectorResult("n1", "3.0.13")
	srLoad(t, st, "a", old)
	newer := cbCollectorResult("n1", "3.5.1")
	srLoad(t, st, "b", newer)
	snaps, _ := st.Snapshots("n1")
	if len(snaps) != 2 {
		t.Fatalf("snapshots %d", len(snaps))
	}
	_, cur, errOut, err := cbWrite(t, st, "n1")
	if err != nil || !bytes.Contains(cur, []byte(`"version": "3.5.1"`)) || !bytes.Contains(cur, []byte(`"value": "current"`)) ||
		!strings.Contains(errOut, "1 libraries · 1 applications · 0 algorithms") || !strings.Contains(errOut, "wrote CycloneDX 1.6") {
		t.Fatalf("current: %v %q\n%s", err, errOut, cur)
	}
	_, named, _, err := cbWrite(t, st, "n1@"+snaps[0].ID)
	if err != nil || !bytes.Contains(named, []byte(`"version": "3.0.13"`)) || !bytes.Contains(named, []byte(`"value": "named"`)) ||
		!bytes.Contains(named, []byte(history.ResultHashRule+":"+srHash(old)+"; observation=")) ||
		!bytes.Contains(named, []byte("collected=2026-12-01T09:00:00Z")) || bytes.Contains(named, []byte(srHash(newer))) ||
		bytes.Count(named, []byte(`"name": "pqcota:observation"`)) != 1 {
		t.Fatalf("named: %v\n%s", err, named)
	}
	if v := ingest.ValidateCBOM(named); !v.OK {
		t.Errorf("validate %+v", v)
	}
}

// C11: 없는 노드·없는 스냅샷·다른 노드의 스냅샷은 실패하고 파일을 만들지 않는다. 있는 파일은 그대로 둔다.
func TestCBOMRefusals(t *testing.T) {
	st, _ := history.NewMemStoreIn("acme")
	srLoad(t, st, "a", cbCollectorResult("n1", "3.0.13"))
	srLoad(t, st, "a", cbCollectorResult("n2", "3.0.13"))
	n2, _ := st.Latest("n2")
	for target, msg := range map[string]string{"nobody": "no snapshot for node", "n1@missing": "no such snapshot",
		"n1@" + n2.ID: "belongs to node n2"} {
		out, data, _, err := cbWrite(t, st, target)
		if err == nil || !strings.Contains(err.Error(), msg) || !strings.Contains(err.Error(), "nothing written") || data != nil {
			t.Errorf("%s: %v", target, err)
		}
		if _, serr := os.Stat(out); !os.IsNotExist(serr) {
			t.Errorf("%s: a file was created", target)
		}
	}
	out := filepath.Join(t.TempDir(), "kept")
	os.WriteFile(out, []byte("mine"), 0o600)
	if err := writeCBOM(st, "n1", out, time.Now(), &bytes.Buffer{}); err == nil {
		t.Error("an existing file was overwritten")
	}
	if b, _ := os.ReadFile(out); string(b) != "mine" {
		t.Errorf("existing file changed: %q", b)
	}
}

// C12: 인자 오류는 접속하기 전에 종료 2다.
func TestCBOMArguments(t *testing.T) {
	unreachable := "postgres://nobody@127.0.0.1:1/none?connect_timeout=1"
	out := filepath.Join(t.TempDir(), "o")
	for name, args := range map[string][]string{
		"no -out":             {"-cbom", "n1"},
		"with -part":          {"-cbom", "n1", "-out", out, "-part", "cbom"},
		"empty node":          {"-cbom", "@snap", "-out", out},
		"empty snapshot":      {"-cbom", "n1@", "-out", out},
		"with -source-result": {"-cbom", "n1", "-out", out, "-source-result", history.ResultHashRule + ":" + strings.Repeat("a", 64)},
		"with -history":       {"-cbom", "n1", "-out", out, "-history", "n1"},
		"with argument":       {"-cbom", "n1", "-out", out, "extra"},
		"with -init-schema":   {"-init-schema", "-cbom", "n1", "-out", out},
		"-out alone":          {"-out", out},
	} {
		if code, _, errOut := runInventory(t, unreachable, args...); code != 2 {
			t.Errorf("%s: exit %d (%q)", name, code, errOut)
		}
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("a file was created")
	}
}

// C13: Postgres에서도 같은 문서다(내보낸 시각만 다르다). 실패하면 종료 1이고 파일이 없다.
func TestCBOMPostgres(t *testing.T) {
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	if dsn == "" {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres integration test")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := "pqcota_cbomcmd_" + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	scoped := dsn + sep + "search_path=" + schema
	if code, _, errOut := runInventory(t, scoped, "-init-schema"); code != 0 {
		t.Fatalf("-init-schema: %d %q", code, errOut)
	}
	st, err := history.NewPgStoreIn(ctx, scoped, "acme")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	mem, _ := history.NewMemStoreIn("acme")
	res := cbCollectorResult("n1", "3.0.13")
	srLoad(t, st, "a", res, srEdgesOnly("n1"))
	srLoad(t, mem, "a", proto.Clone(res).(*discoveryv1.CollectionResult), srEdgesOnly("n1"))

	path := filepath.Join(t.TempDir(), "pg.cdx.json")
	code, _, errOut := runInventory(t, scoped, "-cbom", "n1", "-out", path)
	if code != 0 || !strings.Contains(errOut, "1 connection records (this node's own; not a count of connections)") {
		t.Fatalf("exit %d %q", code, errOut)
	}
	pg, _ := os.ReadFile(path)
	_, m, _, err := cbWrite(t, mem, "n1")
	if err != nil {
		t.Fatal(err)
	}
	// 시각(내보낸 시각·저장 시각·적재 시각)과 스냅샷 id만 다르다. 둘을 가리고 견준다.
	mask := regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ|\d{8}T\d{6}(\.\d+)?Z`)
	if a, b := mask.ReplaceAll(pg, []byte("T")), mask.ReplaceAll(m, []byte("T")); !bytes.Equal(a, b) {
		t.Errorf("Postgres and the in-memory store differ:\n%s\n---\n%s", pg, m)
	}
	if code, _, errOut := runInventory(t, scoped, "-cbom", "nobody", "-out", filepath.Join(t.TempDir(), "x")); code != 1 || !strings.Contains(errOut, "nothing written") {
		t.Errorf("unknown node: exit %d %q", code, errOut)
	}
	if code, _, _ := runInventory(t, scoped, "-cbom", "n1", "-out", path); code != 1 {
		t.Errorf("existing file: exit %d", code)
	}
}
