// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// pgSchema — 시험마다 새 스키마를 만들고 그 search_path를 쓰는 DSN을 돌려준다. PQCOTA_TEST_DSN이 없으면 건너뛴다.
func pgSchema(t *testing.T, prefix string) (scoped string, admin *pgxpool.Pool, schema string) {
	t.Helper()
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	if dsn == "" {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres run")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema = prefix + strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE") //nolint:errcheck
		admin.Close()
	})
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "search_path=" + schema, admin, schema
}

// twoLibResult — openssl 자산 둘(libcrypto.so.3, libssl.so.3)을 담은 노드 하나의 결과.
func twoLibResult(node string) *discoveryv1.CollectionResult {
	comp := func(lib string) string {
		return `{"type":"cryptographic-asset","name":"` + lib + `","properties":[
        {"name":"pqcota:crypto_runtime","value":"openssl"},
        {"name":"pqcota:detection_method","value":"runtime-introspection"},
        {"name":"pqcota:app_keys","value":"/usr/sbin/nginx"}]}`
	}
	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{CollectorId: "openssl-collector", TargetNodeId: node,
			CollectedAt: timestamppb.New(time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC))},
		CbomCyclonedx:        []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + comp("libcrypto.so.3") + "," + comp("libssl.so.3") + `]}`),
		CyclonedxSpecVersion: "1.6",
	}
}

func writeResults(t *testing.T, nodes ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, n := range nodes {
		b, err := protojson.Marshal(twoLibResult(n))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func writePolicy(t *testing.T, csv string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "scope.csv")
	if err := os.WriteFile(p, []byte(csv), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// T-A(pqcota#10): 노드 규칙을 더하고, 고치고, 지울 때마다 무관한 노드(web-01 — 적용되는 규칙이 하나도 없다)는
// 기존 관측을 reused하고, 대상 노드(pay-db)만 다시 처리해 현재 스냅샷이 그 정책의 판정을 따른다.
func TestNodeRuleReprocessesOnlyItsNode(t *testing.T) {
	scoped, _, _ := pgSchema(t, "pqcota_scopenode_")
	st, err := history.NewPgStoreIn(context.Background(), scoped, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dir := writeResults(t, "web-01", "pay-db")
	header := "action,runtime,lib,app_key,note,node\n"

	type want struct {
		obs  int      // 그 노드의 관측 수(reused면 늘지 않는다)
		libs []string // 현재 스냅샷의 자산
	}
	check := func(step string, wantReused int, w map[string]want, policy string) {
		t.Helper()
		args := []string{dir}
		if policy != "" {
			args = []string{"-scope-assets", writePolicy(t, policy), dir}
		}
		code, out, errOut := runIngestEnv(t, []string{"PQCOTA_DSN=" + scoped}, args...)
		if code != 0 {
			t.Fatalf("%s: exit %d\n%s%s", step, code, out, errOut)
		}
		if wantReused > 0 && !strings.Contains(out, "reused: "+strconv.Itoa(wantReused)+" node(s)") ||
			wantReused == 0 && strings.Contains(out, "reused:") {
			t.Errorf("%s: want %d reused\n%s", step, wantReused, out)
		}
		for node, w := range w {
			obs, err := st.Observations(node)
			if err != nil {
				t.Fatal(err)
			}
			snap, err := st.Latest(node)
			if err != nil || snap == nil {
				t.Fatalf("%s: %s latest: %v", step, node, err)
			}
			var libs []string
			for _, f := range snap.Findings {
				libs = append(libs, f.GetOpenssl().GetLib())
			}
			sort.Strings(libs)
			if len(obs) != w.obs || strings.Join(libs, ",") != strings.Join(w.libs, ",") {
				t.Errorf("%s: %s observations %d (want %d), current assets %v (want %v)", step, node, len(obs), w.obs, libs, w.libs)
			}
		}
	}
	both := []string{"libcrypto.so.3", "libssl.so.3"}

	check("L0 no policy", 0, map[string]want{"web-01": {1, both}, "pay-db": {1, both}}, "")
	check("L1 add a pay-db rule", 1, map[string]want{"web-01": {1, both}, "pay-db": {2, []string{"libssl.so.3"}}},
		header+"exclude,openssl,libcrypto*,,OS package,pay-db\n")
	check("L1 again", 2, map[string]want{"web-01": {1, both}, "pay-db": {2, []string{"libssl.so.3"}}},
		header+"exclude,openssl,libcrypto*,,note changed — not a condition,pay-db\n")
	check("L2 change the pay-db rule", 1, map[string]want{"web-01": {1, both}, "pay-db": {3, []string{"libcrypto.so.3"}}},
		header+"exclude,openssl,libssl*,,OS package,pay-db\n")
	// 지우기: pay-db 규칙을 지우고, 이번 적재에 없는 노드의 규칙만 남긴다. 두 노드 모두 적용되는 규칙이 없다.
	code, out, _ := runIngestEnv(t, []string{"PQCOTA_DSN=" + scoped}, "-scope-assets",
		writePolicy(t, header+"exclude,openssl,libssl*,,,db-99\n"), dir)
	if code != 0 || !strings.Contains(out, `note: asset scope rule 1 names node "db-99", which is not in this load`) {
		t.Errorf("a rule for a node not in the load must give a note and keep exit 0: exit %d\n%s", code, out)
	}
	check("L3 after deleting the pay-db rule (current state)", 2, map[string]want{"web-01": {1, both}, "pay-db": {4, both}},
		header+"exclude,openssl,libssl*,,,db-99\n")
}

// T-B(pqcota#10): 정책 CSV가 틀리면 적재를 시작하기 전에 멈춘다. 원천 결과·관측·스냅샷이 하나도 생기지 않는다.
func TestBadPolicyWritesNothing(t *testing.T) {
	scoped, admin, schema := pgSchema(t, "pqcota_scopebad_")
	dir := writeResults(t, "web-01", "pay-db")
	for name, csv := range map[string]string{
		"reordered header":                       "action,runtime,lib,note,app_key\nexclude,openssl,libcrypto*,,\n",
		"renamed header":                         "action,runtime,lib,app_key,note,host\nexclude,openssl,libcrypto*,,,pay-db\n",
		"seventh value":                          "action,runtime,lib,app_key,note,node\nexclude,openssl,libcrypto*,,OS package,pay-db,extra\n",
		"sixth value under a five-column header": "action,runtime,lib,app_key,note\nexclude,openssl,libcrypto*,,OS package,pay-db\n",
		"comma in an unquoted note, no header":   "exclude,openssl,libcrypto*,,OS package, legacy\n",
	} {
		code, out, errOut := runIngestEnv(t, []string{"PQCOTA_DSN=" + scoped}, "-scope-assets", writePolicy(t, csv), dir)
		if code != 2 || !strings.Contains(errOut, "asset scope row") || strings.Contains(out, "ingest result") {
			t.Errorf("%s: exit %d\nstdout:\n%s\nstderr:\n%s", name, code, out, errOut)
		}
		for _, table := range []string{"pqcota_source_results", "pqcota_observations", "pqcota_snapshots"} {
			var n int
			var reg *string
			if err := admin.QueryRow(context.Background(), "SELECT to_regclass($1)::text", schema+"."+table).Scan(&reg); err != nil {
				t.Fatal(err)
			}
			if reg != nil {
				if err := admin.QueryRow(context.Background(), "SELECT count(*) FROM "+schema+"."+table).Scan(&n); err != nil {
					t.Fatal(err)
				}
			}
			if n != 0 {
				t.Errorf("%s: %s has %d rows", name, table, n)
			}
		}
	}
}
