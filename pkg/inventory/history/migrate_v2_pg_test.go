// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history_test

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
)

// v0.28 모양 — content_hash_v1은 있고 content_hash_v2가 **없는** 스냅샷 표.
const v028Snapshots = `
CREATE TABLE pqcota_snapshots (
    seq               BIGSERIAL PRIMARY KEY,
    id                TEXT NOT NULL,
    node_id           TEXT NOT NULL,
    ruleset_ver       TEXT NOT NULL,
    findings          JSONB NOT NULL,
    completeness      JSONB,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    edges             JSONB,
    content_hash      TEXT,
    excluded_by_scope INT NOT NULL DEFAULT 0,
    content_hash_v1   TEXT,
    org               TEXT NOT NULL DEFAULT 'default'
);`

// ★ P7 — v0.28.x가 쓴 행이 있는 DB를 v0.29.0 코드로 연다(계획 pipe-separator §3·§5).
//
// 열이 더해지고 옛 행의 v2는 빈 채 남는다(소급하지 않는다). 같은 내용의 첫 적재는 새 스냅샷 하나를 만들고(일회성),
// 둘째 적재부터 그 행으로 접힌다. v1 조회는 옛 행과 새 행 가운데 최근 것을 찾고, v2 조회는 새 행을 찾는다.
// 전용 스키마에서 돈다. PQCOTA_TEST_DSN이 있을 때만.
func TestPgUpgradeFromV028AddsV2(t *testing.T) {
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	if dsn == "" {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres integration test")
	}
	ctx := context.Background()
	schema := "mig2" + strconv.FormatInt(time.Now().UnixNano(), 36)
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")

	scoped := withSearchPath(t, dsn, schema)
	old, err := pgxpool.New(ctx, scoped)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(ctx, v028Snapshots); err != nil {
		t.Fatal(err)
	}
	mk := func(id string) *history.Snapshot {
		return &history.Snapshot{ID: id, NodeID: "n1", RulesetVersion: "pqcota-enrich/v5",
			Findings: []*discoveryv1.Finding{{Id: "f1", Algorithm: "X25519"}}}
	}
	legacy := mk("ingest-old:n1")
	if _, err := old.Exec(ctx,
		`INSERT INTO pqcota_snapshots(org,id,node_id,ruleset_ver,findings,completeness,edges,content_hash,excluded_by_scope,content_hash_v1)
		 VALUES('default',$1,$2,$3,'[{"id":"f1","algorithm":"X25519"}]'::jsonb,NULL,NULL,$4,0,$5)`,
		legacy.ID, legacy.NodeID, legacy.RulesetVersion, history.ContentHash(legacy), history.ContentHashV1(legacy)); err != nil {
		t.Fatal(err)
	}
	old.Close()

	st, err := history.NewPgStore(ctx, scoped)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var _ history.SnapshotLookupV2 = st

	check, _ := pgxpool.New(ctx, scoped)
	defer check.Close()
	var n int
	if err := check.QueryRow(ctx, "SELECT count(*) FROM information_schema.columns WHERE table_schema=$1 AND table_name='pqcota_snapshots' AND column_name='content_hash_v2'", schema).Scan(&n); err != nil || n != 1 {
		t.Fatalf("content_hash_v2 열이 더해지지 않았다: %d %v", n, err)
	}
	if err := check.QueryRow(ctx, "SELECT count(*) FROM pg_indexes WHERE schemaname=$1 AND indexname='idx_pqcota_snap_ref2'", schema).Scan(&n); err != nil || n != 1 {
		t.Fatalf("v2 조회 인덱스가 없다: %d %v", n, err)
	}
	var v2 *string
	if err := check.QueryRow(ctx, "SELECT content_hash_v2 FROM pqcota_snapshots WHERE id=$1", legacy.ID).Scan(&v2); err != nil {
		t.Fatal(err)
	}
	if v2 != nil {
		t.Errorf("옛 행의 v2를 소급해 채웠다: %q", *v2)
	}

	first := mk("ingest-new1:n1")
	if err := st.Append(first); err != nil {
		t.Fatal(err)
	}
	if !first.Created || first.ID == legacy.ID {
		t.Fatal("v2가 빈 옛 행을 재사용했다 — 그 노드는 v2로 영원히 접히지 않는다")
	}
	second := mk("ingest-new2:n1")
	if err := st.Append(second); err != nil {
		t.Fatal(err)
	}
	if second.Created || second.ID != first.ID {
		t.Fatalf("둘째 적재가 접히지 않았다: created=%v id=%s", second.Created, second.ID)
	}
	if hit, err := st.ByContentHashV1("n1", "pqcota-enrich/v5", history.ContentHashV1(legacy)); err != nil || hit == nil || hit.ID != first.ID {
		t.Fatalf("v1 조회가 최근 행을 찾지 못했다: %v %v", hit, err)
	}
	if hit, err := st.ByContentHashV2("n1", "pqcota-enrich/v5", history.ContentHashV2(first)); err != nil || hit == nil || hit.ID != first.ID {
		t.Fatalf("v2 조회가 새 행을 찾지 못했다: %v %v", hit, err)
	}
}
