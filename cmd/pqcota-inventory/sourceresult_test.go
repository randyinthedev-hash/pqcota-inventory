// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/ingest"
)

// -source-result(계획 2026-12-17-cbom-export §3). 번호는 그 계획서의 시험 표다.

const srCBOM = `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"cryptographic-asset","name":"libcrypto.so.3","properties":[{"name":"pqcota:crypto_runtime","value":"openssl"},{"name":"pqcota:openssl.version","value":"3.0.13"}]}]}`

func srCollectorResult(node string) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{CollectorId: "openssl-collector", TargetNodeId: node, Signature: "first-copy-signature",
			CollectedAt:     timestamppb.New(time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)),
			DetectionMethod: commonv1.DetectionMethod_DETECTION_METHOD_RUNTIME_INTROSPECTION},
		CbomCyclonedx:        []byte(srCBOM),
		CyclonedxSpecVersion: "1.6",
		RawCapture:           []byte("raw\x00capture\nbytes"),
		RawFormat:            "openssl-collector/native-v1",
	}
}

func srEdgesOnly(node string) *discoveryv1.CollectionResult {
	return &discoveryv1.CollectionResult{
		Envelope: &commonv1.Envelope{CollectorId: "network-collector", TargetNodeId: node},
		ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: node, DstAddr: "10.0.0.2:443", Port: 443,
			Role: discoveryv1.EdgeRole_EDGE_ROLE_CLIENT, Protocol: discoveryv1.NetworkProtocol_NETWORK_PROTOCOL_TLS, ObservedCount: 1}},
	}
}

func srHash(res *discoveryv1.CollectionResult) string {
	s := sha256.Sum256(sign.CanonicalV2(res))
	return hex.EncodeToString(s[:])
}

// srLoad — 결과를 한 번 적재한다.
func srLoad(t *testing.T, st history.Store, prefix string, res ...*discoveryv1.CollectionResult) {
	t.Helper()
	if _, err := ingest.IngestWith(res, ingest.IngestOptions{SnapshotPrefix: prefix, RulesetVersion: "pqcota-enrich/v4", Store: st}); err != nil {
		t.Fatal(err)
	}
}

func srWrite(t *testing.T, led history.ObservationLedger, hash, part string) (string, []byte, string, error) {
	t.Helper()
	out := filepath.Join(t.TempDir(), part+".out")
	var e bytes.Buffer
	err := writeSourceResult(led, history.ResultHashRule, hash, part, out, &e)
	data, _ := os.ReadFile(out)
	return out, data, e.String(), err
}

// X1·X3·X10: 수집기 결과를 두 번 적재해도 원천 결과는 하나이고, 세 부분이 저장된 그대로 나온다.
func TestSourceResultParts(t *testing.T) {
	st, _ := history.NewMemStoreIn("acme")
	res := srCollectorResult("n1")
	srLoad(t, st, "a", res)
	srLoad(t, st, "b", res) // 같은 결과를 다시 — reused
	h := srHash(res)

	_, data, errOut, err := srWrite(t, st, h, partResult)
	if err != nil {
		t.Fatal(err)
	}
	var back discoveryv1.CollectionResult
	if err := protojson.Unmarshal(data, &back); err != nil {
		t.Fatalf("the result file is not a CollectionResult: %v", err)
	}
	if srHash(&back) != h {
		t.Error("X1: the written result does not hash to the stored hash")
	}
	if back.GetEnvelope().GetSignature() != "first-copy-signature" {
		t.Errorf("the result lost the first copy's signature: %q", back.GetEnvelope().GetSignature())
	}
	for _, want := range []string{"node n1", "collector openssl-collector", "collected 2026-12-01T09:00:00Z",
		"the signature in this file is the one on the first copy received", "load attempt (-observation)", "the result's hash was checked first"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("X10: result explanation is missing %q:\n%s", want, errOut)
		}
	}

	if _, data, _, err := srWrite(t, st, h, partCBOM); err != nil || string(data) != srCBOM {
		t.Errorf("cbom: err=%v, bytes differ: %q", err, data)
	}
	_, data, errOut, err = srWrite(t, st, h, partRaw)
	if err != nil || !bytes.Equal(data, res.GetRawCapture()) {
		t.Errorf("raw: err=%v, bytes differ: %q", err, data)
	}
	if !strings.Contains(errOut, "raw_format openssl-collector/native-v1") {
		t.Errorf("X10: raw explanation is missing raw_format:\n%s", errOut)
	}
	sum := sha256.Sum256(res.GetRawCapture())
	if !strings.Contains(errOut, hex.EncodeToString(sum[:])) {
		t.Errorf("the explanation does not give the sha256 of the bytes written:\n%s", errOut)
	}
}

// X2: 외부 CBOM을 관측으로 적재하면 -part cbom이 받은 파일과 바이트가 같다(1.6·1.7).
func TestSourceResultExternalCBOM(t *testing.T) {
	for _, v := range []string{"1.6", "1.7"} {
		st, _ := history.NewMemStoreIn("acme")
		raw := []byte(strings.Replace(srCBOM, `"specVersion":"1.6"`, `"specVersion":"`+v+`"`, 1) + "\n")
		if d, err := ingest.IngestCBOM(raw, "cbom-node", nil, "cbom", "pqcota-enrich/v4", st); err != nil || d != ingest.Accepted {
			t.Fatalf("%s: ingest %v %v", v, d, err)
		}
		obs, _ := st.Observations("cbom-node")
		srcs, _ := st.ObservationSources(obs[len(obs)-1].Seq)
		if len(srcs) != 1 {
			t.Fatalf("%s: %d source results", v, len(srcs))
		}
		_, data, errOut, err := srWrite(t, st, srcs[0].Hash, partCBOM)
		if err != nil || !bytes.Equal(data, raw) {
			t.Errorf("%s: err=%v, the CBOM differs from the file received", v, err)
		}
		if !strings.Contains(errOut, "collector (not stated)") {
			t.Errorf("%s: a CBOM load states no collector, and the explanation must say so:\n%s", v, errOut)
		}
	}
}

// X4: 꺼낼 부분이 비어 있으면 실패하고 파일을 만들지 않는다.
func TestSourceResultEmptyPart(t *testing.T) {
	st, _ := history.NewMemStoreIn("acme")
	edges := srEdgesOnly("n1")
	srLoad(t, st, "a", edges)
	for _, part := range []string{partCBOM, partRaw} {
		out, _, _, err := srWrite(t, st, srHash(edges), part)
		if err == nil || !strings.Contains(err.Error(), "nothing written") {
			t.Errorf("%s of an edges-only result: err=%v", part, err)
		}
		if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
			t.Errorf("%s: a file was created", part)
		}
	}
}

// tamperedLedger — 저장된 결과가 바뀐 저장소. 해시는 그대로 두고 내용만 바꾼다.
type tamperedLedger struct {
	history.ObservationLedger
	edit func(*discoveryv1.CollectionResult)
}

func (l tamperedLedger) SourceResult(rule, hash string) (*history.SourceResult, error) {
	sr, err := l.ObservationLedger.SourceResult(rule, hash)
	if sr != nil {
		l.edit(sr.Result)
	}
	return sr, err
}

// X5: 저장된 결과가 바뀌면 세 부분 모두 쓰지 않는다. cbom·raw는 바뀌지 않은 부분이어도 결과 전체로 잰다.
func TestSourceResultTamperedAllParts(t *testing.T) {
	st, _ := history.NewMemStoreIn("acme")
	res := srCollectorResult("n1")
	srLoad(t, st, "a", res)
	edits := map[string]func(*discoveryv1.CollectionResult){
		"cbom changed":       func(r *discoveryv1.CollectionResult) { r.CbomCyclonedx = []byte(`{"bomFormat":"CycloneDX"}`) },
		"raw format changed": func(r *discoveryv1.CollectionResult) { r.RawFormat = "other" },
		"node changed":       func(r *discoveryv1.CollectionResult) { r.Envelope.TargetNodeId = "n2" },
	}
	for name, edit := range edits {
		for _, part := range []string{partResult, partCBOM, partRaw} {
			out, _, _, err := srWrite(t, tamperedLedger{st, edit}, srHash(res), part)
			if err == nil || !strings.Contains(err.Error(), "does not match its hash") {
				t.Errorf("%s, %s: err=%v", name, part, err)
			}
			if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
				t.Errorf("%s, %s: a file was created", name, part)
			}
		}
	}
	// 서명만 바뀐 것은 해시가 덮지 않는다(계획서에 적은 한계). 대조는 통과한다.
	sigOnly := tamperedLedger{st, func(r *discoveryv1.CollectionResult) { r.Envelope.Signature = "other" }}
	if _, _, _, err := srWrite(t, sigOnly, srHash(res), partResult); err != nil {
		t.Errorf("the signature is outside the hash, so this is expected to pass: %v", err)
	}
}

// X6·X9: 없는 해시, 다른 조직의 해시, 모르는 해시 규칙.
func TestSourceResultMissingAndUnknownRule(t *testing.T) {
	acme, _ := history.NewMemStoreIn("acme")
	other, _ := history.NewMemStoreIn("other")
	res := srCollectorResult("n1")
	srLoad(t, other, "a", res)
	for name, led := range map[string]history.ObservationLedger{"absent": acme} {
		out, _, _, err := srWrite(t, led, srHash(res), partResult)
		if err == nil || !strings.Contains(err.Error(), "no source result") || !strings.Contains(err.Error(), "before v0.21.0") {
			t.Errorf("%s: err=%v", name, err)
		}
		if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
			t.Errorf("%s: a file was created", name)
		}
	}
	out := filepath.Join(t.TempDir(), "x")
	err := writeSourceResult(other, "pqcota-result-canonical/v3", srHash(res), partResult, out, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "not one this version can check") {
		t.Errorf("X9: err=%v", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Error("X9: a file was created")
	}
}

// X7(파일): 있는 파일은 덮어쓰지 않는다. 명령으로는 종료 1이다(실행 중 출력 오류, TestSourceResultPostgres).
func TestSourceResultKeepsExistingFile(t *testing.T) {
	st, _ := history.NewMemStoreIn("acme")
	res := srCollectorResult("n1")
	srLoad(t, st, "a", res)
	out := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(out, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeSourceResult(st, history.ResultHashRule, srHash(res), partCBOM, out, &bytes.Buffer{}); err == nil {
		t.Error("an existing file was accepted")
	}
	if b, _ := os.ReadFile(out); string(b) != "mine" {
		t.Errorf("the existing file was changed: %q", b)
	}
}

// X7(인자): 접속하기 전에 종료 2. 모르는 규칙은 접속하기 전에 종료 1.
func TestSourceResultArguments(t *testing.T) {
	unreachable := "postgres://nobody@127.0.0.1:1/none?connect_timeout=1"
	h := strings.Repeat("a", 64)
	ref := history.ResultHashRule + ":" + h
	out := filepath.Join(t.TempDir(), "o")
	for name, args := range map[string][]string{
		"no -out":           {"-source-result", ref},
		"bad part":          {"-source-result", ref, "-out", out, "-part", "edges"},
		"no colon":          {"-source-result", h, "-out", out},
		"short hash":        {"-source-result", history.ResultHashRule + ":" + h[:16], "-out", out},
		"upper-case hash":   {"-source-result", history.ResultHashRule + ":" + strings.ToUpper(h), "-out", out},
		"-out alone":        {"-out", out},
		"-part alone":       {"-part", "cbom"},
		"with -observation": {"-source-result", ref, "-out", out, "-observation", "3"},
		"with argument":     {"-source-result", ref, "-out", out, "extra"},
		"with -init-schema": {"-init-schema", "-source-result", ref, "-out", out},
	} {
		if code, _, errOut := runInventory(t, unreachable, args...); code != 2 {
			t.Errorf("%s: exit %d (%q)", name, code, errOut)
		}
	}
	code, _, errOut := runInventory(t, unreachable, "-source-result", "pqcota-result-canonical/v3:"+h, "-out", out)
	if code != 1 || !strings.Contains(errOut, "not one this version can check") || strings.Contains(errOut, "connect") {
		t.Errorf("unknown rule: exit %d %q", code, errOut)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("a file was created")
	}
}

// X5·X8·X11 (PostgreSQL): -observation의 64자 해시로 꺼내고, 메모리 저장소와 같은 바이트이며, 저장 행을 바꾸면 세 부분 모두 실패한다.
func TestSourceResultPostgres(t *testing.T) {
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
	schema := "pqcota_srccmd_" + strconv.FormatInt(time.Now().UnixNano(), 36)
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
	res := srCollectorResult("n1")
	srLoad(t, st, "a", res)
	srLoad(t, mem, "a", proto.Clone(res).(*discoveryv1.CollectionResult))
	h := srHash(res)

	obs, err := st.Observations("n1")
	if err != nil || len(obs) != 1 {
		t.Fatalf("observations: %v %v", obs, err)
	}
	code, out, errOut := runInventory(t, scoped, "-observation", strconv.FormatInt(obs[0].Seq, 10))
	if code != 0 || !strings.Contains(out, h) {
		t.Fatalf("X11: -observation does not show the full hash %s (exit %d %q):\n%s", h, code, errOut, out)
	}

	dir := t.TempDir()
	for _, part := range []string{partResult, partCBOM, partRaw} {
		path := filepath.Join(dir, "pg-"+part)
		code, _, errOut := runInventory(t, scoped, "-source-result", history.ResultHashRule+":"+h, "-part", part, "-out", path)
		if code != 0 {
			t.Fatalf("%s: exit %d %q", part, code, errOut)
		}
		got, _ := os.ReadFile(path)
		_, want, _, err := srWrite(t, mem, h, part)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("X8 %s: PostgreSQL and memory stores differ (err=%v)\n%s\n%s", part, err, got, want)
		}
	}

	if _, err := admin.Exec(ctx, `UPDATE `+schema+`.pqcota_source_results SET result = jsonb_set(result, '{rawFormat}', '"edited"') WHERE result_hash=$1`, h); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{partResult, partCBOM, partRaw} {
		path := filepath.Join(dir, "edited-"+part)
		code, _, errOut := runInventory(t, scoped, "-source-result", history.ResultHashRule+":"+h, "-part", part, "-out", path)
		if code != 1 || !strings.Contains(errOut, "does not match its hash") {
			t.Errorf("X5 %s: exit %d %q", part, code, errOut)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("X5 %s: a file was created", part)
		}
	}
	if code, _, errOut := runInventory(t, scoped, "-source-result", history.ResultHashRule+":"+strings.Repeat("0", 64), "-out", filepath.Join(dir, "none")); code != 1 || !strings.Contains(errOut, "no source result") {
		t.Errorf("X6: exit %d %q", code, errOut)
	}
	// X7: 있는 파일은 실행 중 출력 오류다 — 종료 1, 덮어쓰지 않는다. 해시가 맞는 결과로 시험해야 쓰기 단계까지 간다.
	if _, err := admin.Exec(ctx, `UPDATE `+schema+`.pqcota_source_results SET result = jsonb_set(result, '{rawFormat}', '"openssl-collector/native-v1"') WHERE result_hash=$1`, h); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runInventory(t, scoped, "-source-result", history.ResultHashRule+":"+h, "-part", partCBOM, "-out", existing); code != 1 || !strings.Contains(errOut, "exists") {
		t.Errorf("X7: exit %d %q", code, errOut)
	}
	if b, _ := os.ReadFile(existing); string(b) != "mine" {
		t.Errorf("X7: the existing file was changed: %q", b)
	}
}

// S13: v0.26.0까지 v1 규칙으로 저장한 원천 결과도 그 규칙으로 꺼내고 대조한다. 규칙을 바꿔 부르면 없다고 한다.
func TestSourceResultV1Row(t *testing.T) {
	st, _ := history.NewMemStoreIn("acme")
	res := srCollectorResult("n1")
	v1 := sha256.Sum256(sign.Canonical(res))
	h := hex.EncodeToString(v1[:])
	src := history.ReceivedSource{SourceResult: history.SourceResult{HashRule: history.ResultHashRuleV1, Hash: h, NodeID: "n1", Result: res},
		Receipts: []history.Receipt{{Verification: history.VerificationUnchecked, VerifyMode: history.VerifyModeNone, Copies: 1}}}
	if _, err := st.AppendObservation(&history.Snapshot{ID: "s1", NodeID: "n1"}, history.ObservationInput{Sources: []history.ReceivedSource{src}}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "cbom")
	if err := writeSourceResult(st, history.ResultHashRuleV1, h, partCBOM, out, &bytes.Buffer{}); err != nil {
		t.Fatalf("v1 row: %v", err)
	}
	if data, _ := os.ReadFile(out); string(data) != srCBOM {
		t.Errorf("v1 row: cbom %q", data)
	}
	err := writeSourceResult(st, history.ResultHashRule, h, partCBOM, filepath.Join(t.TempDir(), "x"), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "no source result") {
		t.Errorf("the v1 hash under the v2 rule: %v", err)
	}
}
