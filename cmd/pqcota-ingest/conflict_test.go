// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/normalize"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// S10(명령): 저장된 v1 원천 결과와 v1 해시만 같은 결과를 받은 노드는 아무것도 쓰지 않고, 다른 노드는 적재하고,
// 명령은 종료 1로 끝난다. 충돌은 표준 오류에 규칙·해시와 함께 나온다.
func TestSourceConflictExitsOne(t *testing.T) {
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	if dsn == "" {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres run")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := "pqcota_conflict_" + strconv.FormatInt(time.Now().UnixNano(), 36)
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
	scoped := dsn + sep + "search_path=" + schema
	st, err := history.NewPgStoreIn(ctx, scoped, "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	edge := func(node, key, kind string) *discoveryv1.CollectionResult {
		return &discoveryv1.CollectionResult{
			Envelope: &commonv1.Envelope{CollectorId: "network-collector", TargetNodeId: node,
				CollectedAt: timestamppb.New(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC))},
			ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: node, DstAddr: "10.0.0.5", Port: 443,
				Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS, AppKey: key, AppKeyKind: kind}},
		}
	}
	stored := edge("web-01", "/usr/sbin/nginx", "exe-path")
	shifted := edge("web-01", "/usr/sbin", "nginx/exe-path")
	v1 := fmt.Sprintf("%x", sha256.Sum256(sign.Canonical(stored)))
	src := history.ReceivedSource{SourceResult: history.SourceResult{HashRule: history.ResultHashRuleV1, Hash: v1, NodeID: "web-01", Result: stored},
		Receipts: []history.Receipt{{Verification: history.VerificationUnchecked, VerifyMode: history.VerifyModeNone, Copies: 1}}}
	if _, _, err := normalize.NormalizeObserved("old:web-01", "web-01", "pqcota-enrich/v4", st, nil,
		history.ObservationInput{Sources: []history.ReceivedSource{src}}); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	for name, r := range map[string]*discoveryv1.CollectionResult{"a.json": shifted, "b.json": edge("web-02", "/usr/bin/curl", "exe-path")} {
		b, err := protojson.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut := runIngestEnv(t, []string{"PQCOTA_DSN=" + scoped}, dir)
	if code != 1 || !strings.Contains(errOut, "node web-01: stored first-received result differs under "+history.ResultHashRuleV1) ||
		!strings.Contains(errOut, v1) || !strings.Contains(errOut, "nothing was written for this node") ||
		strings.Contains(errOut, "could not record") || !strings.Contains(out, "web-02") || strings.Contains(out, "• web-01") {
		t.Errorf("exit %d\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	obs, err := st.Observations("web-01")
	if err != nil || len(obs) != 1 {
		t.Errorf("web-01 must keep only the observation made before: %d (%v)", len(obs), err)
	}
}

// S12: 전환 점검과 기존 목록 모드 적재가 서명의 판을 보이고, v1 서명인데 경계가 하나로 정해지지 않는 결과는 필드
// 경로를 붙여 거부한다. 경계를 옮기지 않은 v1 결과와 v2 결과는 받는다.
func TestVerifyKeysShowsTheSignedForm(t *testing.T) {
	pub, priv, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := base64.StdEncoding.DecodeString(priv)
	signV1 := func(r *discoveryv1.CollectionResult) {
		r.Envelope.Signature = sign.Prefix + base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(sk), sign.Canonical(r)))
	}
	mk := func(key, kind string) *discoveryv1.CollectionResult {
		return &discoveryv1.CollectionResult{
			Envelope: &commonv1.Envelope{CollectorId: "network-collector", TargetNodeId: "web-01"},
			ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: "web-01", DstAddr: "10.0.0.5", Port: 443,
				Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS, AppKey: key, AppKeyKind: kind}},
		}
	}
	v1ok := mk("/usr/sbin/nginx", "exe-path")
	signV1(v1ok)
	shifted := mk("/usr/sbin/nginx", "exe-path")
	signV1(shifted)
	shifted.ObservedEdges[0].AppKey, shifted.ObservedEdges[0].AppKeyKind = "/usr/sbin", "nginx/exe-path"
	v2 := mk("/usr/bin/curl", "exe-path")
	if err := sign.SignAll(priv, []*discoveryv1.CollectionResult{v2}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, r := range map[string]*discoveryv1.CollectionResult{"1.json": v1ok, "2.json": shifted, "3.json": v2} {
		b, _ := protojson.Marshal(r)
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut := runIngest(t, pub, "-verify-keys", dir)
	if code != 1 || !strings.Contains(out, " v1 ") || !strings.Contains(out, " v2 ") ||
		!strings.Contains(out, "observed_edges[0].app_key_kind contains '/'") || !strings.Contains(out, "accept 2 · reject 1") {
		t.Errorf("-verify-keys: exit %d\n%s%s", code, out, errOut)
	}
	code, out, errOut = runIngest(t, pub, dir)
	if code != 0 || !strings.Contains(out, "accepted 2") || !strings.Contains(out, "signature-rejected 1") ||
		!strings.Contains(out, "observed_edges[0].app_key_kind contains '/'") {
		t.Errorf("ingest: exit %d\n%s%s", code, out, errOut)
	}
}
