// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

// Command pqcota-ingest — 중앙(인벤토리 호스트)에서 실행. 엣지 노드들이 낸 CollectionResult
// JSON들을 취합해 스코프 게이트 → 정규화 → append-only 히스토리에 적재한다(§1.4·§2.4⑥).
// 엣지↔중앙 경계를 넘어온 정규화된 계약을 실제로 "적재"하는 관문 — 데모의 휘발성 뷰를
// 누적 중앙 인벤토리로 승격시킨다.
//
// usage: pqcota-ingest [-scope-assets <csv>] <results-dir> [scope-master-file]
//
//	pqcota-ingest -verify-keys <results-dir>
//
//	results-dir       : *.json(단일 객체)·*.jsonl(한 줄=한 결과) — Ansible/업로드로 회수된 것.
//	                    형식은 확장자가 아니라 내용으로 판별한다(pkg/inventory/resultio).
//	                    **해독하지 못한 입력이 하나라도 있으면 적재하지 않는다** — 반쪽짜리
//	                    적재는 빠진 자산과 없는 자산을 구별할 수 없게 만든다(§2.6).
//	scope-master-file : (선택) 등재 노드 ID 목록(한 줄에 하나). 없으면 게이트 생략(로컬/데모).
//	-scope-assets     : (선택) 자산 스코프 정책 CSV. 노드는 등재됐어도 그 안에서 **계속 관리할
//	                    자산만** 남긴다(§1.4 노드 게이트를 자산 단위로). 제외분은 적재되지 않되
//	                    몇 건인지 고지된다 — 제외는 부재가 아니다(§2.6).
//	env PQCOTA_DSN     : (선택) 있으면 Postgres 영속화, 없으면 인메모리(요약만).
//	-verify-keys      : 전환 점검. 저장하지 않고, 결과마다 collector_id·서명 여부·맞은 키의 지문·판정을 낸다.
//	                    스코프 게이트도 보지 않는다. 거부가 하나라도 있으면 종료 코드 1.
//	env PQCOTA_VERIFY_KEY        : (선택) 서명 검증 키. 꼴이 모드를 정한다.
//	                               `<collector-id>:<base64 공개키>,...` → ID 결합 모드. 결과의 collector_id에
//	                               등록된 키로만 검증하고, **서명이 언제나 필수다**(PQCOTA_REQUIRE_SIGNATURE와 무관).
//	                               같은 ID를 여러 번 적으면 교체용으로 키를 함께 받는다.
//	                               `<base64 공개키>,...` → 기존 목록 모드. 아무 키로든 맞으면 통과(경고를 낸다).
//	                               두 꼴이 섞이거나 키가 틀리면 결과를 읽기 전에 종료 코드 2.
//	env PQCOTA_VERIFY_KEY_FILE   : (선택) 노드에 묶은 키 파일. 줄마다 `<노드 ID> <수집기 ID,…> <base64 공개키>`.
//	                               결과의 (collector_id, target_node_id)에 등록된 키로만 검증하고, 엣지의 src_node_id가
//	                               그 노드여야 한다. 시작할 때 한 번 읽은 바이트로 판정한다. PQCOTA_VERIFY_KEY와 함께 쓰거나
//	                               읽기·파싱이 안 되면 결과를 읽기 전에 종료 코드 2.
//	env PQCOTA_REQUIRE_SIGNATURE : "1"이면 검증할 키가 없을 때 **적재를 시작하지 않는다.**
//	                               알리지 않고 통과하는 경로를 닫아야 하는 배포용(§2.6).
//	env PQCOTA_ORG               : (선택) 이 적재가 속할 조직. 여러 조직이 한 저장소를 쓰면 필수.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/scope"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/version"
	"github.com/randyinthedev-hash/pqcota-common/pkg/org"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/ingest"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/normalize"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/resultio"
)

func main() {
	version.ExitIfRequested(os.Args[1:]) // 단독 --version·-version만 처리한다. 섞인 호출은 아래 규칙대로
	scopeAssets := flag.String("scope-assets", "",
		"asset scope policy CSV — what stays managed within a node (action,runtime,lib,app_key,note[,node])")
	verifyKeys := flag.Bool("verify-keys", false,
		"migration check: for each result print collector_id, signed or not, the fingerprint of the matching key and the verdict — stores nothing")
	flag.Parse()
	args := flag.Args()
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: pqcota-ingest [-scope-assets <csv>] <results-dir> [scope-master-file]")
		fmt.Fprintln(os.Stderr, "       pqcota-ingest -verify-keys <results-dir>")
		os.Exit(2)
	}
	dir := args[0]

	// 키 설정은 결과를 하나도 읽기 전에 본다. 틀린 설정으로 일부만 적재하지 않는다.
	keys, err := loadVerifyKeys()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	label := "PQCOTA_VERIFY_KEY"
	if keys.nodes != nil {
		label = keyFileEnv
	}
	for _, w := range keys.warnings() {
		fmt.Fprintf(os.Stderr, "⚠ %s: %s\n", label, w)
	}
	// 파일 권한은 설정 오류와 따로 알린다. 막지 않는다(혼자 쓰는 설치가 있다).
	if keys.nodes != nil {
		for _, w := range keyFilePermWarnings(keys.file) {
			fmt.Fprintf(os.Stderr, "⚠ %s permissions: %s\n", keyFileEnv, w)
		}
	}
	requireSig := os.Getenv("PQCOTA_REQUIRE_SIGNATURE") == "1"

	// 자산 스코프 — 노드는 등재됐어도 그 안의 자산 중 관리 대상만 남긴다(§1.4를 자산 단위로).
	// 저장소를 열기 전에 읽는다. 틀린 정책 파일이면 아무것도 쓰지 않고 멈춘다.
	assetPolicy, err := loadAssetPolicy(*scopeAssets)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	var master *scope.Master
	if len(args) > 1 {
		ids, err := readScope(args[1])
		if err != nil {
			fmt.Fprintln(os.Stderr, "reading scope:", err)
			os.Exit(1)
		}
		master = scope.NewMaster(ids)
		for _, w := range keys.scopeWarnings(ids) {
			fmt.Fprintf(os.Stderr, "⚠ %s: %s\n", keyFileEnv, w)
		}
	}

	results, flaws := resultio.LoadDir(dir)
	// **해독하지 못한 입력에서 멈춘다.** 예전에는 알리지 않고 건너뛰었는데, 그러면 그 파일에 있던
	// 자산이 화면에서 "처음부터 없던 것"과 똑같이 보인다 — 성공처럼 보이는 실패다(§2.6).
	// 판단은 여기서 한다: 디코더는 읽은 것과 못 읽은 것을 함께 돌려주고, 관문인 이쪽이 막는다.
	for _, f := range flaws {
		fmt.Fprintln(os.Stderr, "could not decode:", f)
	}
	if len(flaws) > 0 {
		fmt.Fprintf(os.Stderr, "%d input(s) could not be decoded — refusing to ingest a partial set. Fix or remove them, then run again.\n", len(flaws))
		os.Exit(1)
	}
	if len(results) == 0 {
		fmt.Fprintf(os.Stderr, "no result found: %s/*.json or %s/*.jsonl\n", dir, dir)
		os.Exit(1)
	}
	if *verifyKeys {
		os.Exit(checkKeys(os.Stdout, results, keys))
	}

	store, closeFn, persistent := openStore()
	defer closeFn()

	// 서명 검증(§2.6). ID 결합 모드면 collector_id에 묶인 키로만, 기존 목록 모드면 아무 키로든. 키가 없으면 생략.
	var verifySig func(*discoveryv1.CollectionResult) bool
	var verifyCollector func(*discoveryv1.CollectionResult) error
	switch {
	case keys.nodes != nil, keys.bound != nil:
		verifyCollector = keys.verifier()
	case len(keys.legacy) > 0:
		verifySig = func(r *discoveryv1.CollectionResult) bool { return sign.Verify(keys.legacy, r) }
	}

	// 밀리초까지 — 스냅샷 id(prefix+":"+node)는 -snapshot·-diff가 쓰는 사용자 손잡이라
	// 유일해야 한다. 초 단위면 같은 초에 두 번 적재할 때 id가 충돌한다.
	prefix := "ingest-" + time.Now().UTC().Format("20060102T150405.000Z")
	opts := ingest.IngestOptions{
		Master: master, VerifySig: verifySig, VerifyCollector: verifyCollector, SnapshotPrefix: prefix,
		RulesetVersion: normalize.RulesetVersion, Store: store, AssetPolicy: assetPolicy,
		RequireSignature: requireSig,
		// 적재 시도별 검증 사실(방식과 맞은 키의 지문)을 남긴다. 키 값은 저장하지 않는다.
		VerifyMode: keys.mode(), MatchKey: keys.matchKey(),
	}
	// 거절 기록은 남길 수 있을 때만 남긴다 — 인메모리 저장소도 같은 규칙을 만족하므로
	// 데모에서도 같은 경로를 탄다(실제에 없는 경로를 타지 않게).
	if rs, ok := store.(ingest.RejectionStore); ok {
		opts.Rejections = rs
	}
	rep, err := ingest.IngestWith(results, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ingest:", err)
		os.Exit(1)
	}

	fmt.Println("╔══════════════════════════════════════════════════╗")
	fmt.Println("║  pqcota central ingest (discovery → history)      ║")
	fmt.Println("╚══════════════════════════════════════════════════╝")
	backing := "in-memory (summary only — gone when the process exits)"
	if persistent {
		backing = "Postgres (append-only, persistent)"
	}
	fmt.Printf("input: %d CollectionResults · store: %s\n", len(results), backing)
	if master != nil {
		fmt.Printf("scope gate: only registered nodes are ingested (the rest become registration requests)\n")
	} else {
		fmt.Printf("scope gate: skipped (no CMDB given)\n")
	}
	if keys.nodes != nil {
		n, nk, anyN := keys.fileStats()
		fmt.Printf("signature check: bound to nodes (%d nodes, %d keys, %d entries for any node) — a signature is required; each result is checked only against the keys registered for its collector_id on its target_node_id, and its edges must leave that node\n", n, nk, anyN)
	} else if verifyCollector != nil {
		fmt.Printf("signature check: bound to collector IDs (%d IDs, %d keys) — a signature is required; each result is checked only against the keys registered for its collector_id\n", len(keys.bound), keys.count())
	} else if verifySig != nil {
		fmt.Printf("signature check: verified with PQCOTA_VERIFY_KEY (mismatches are rejected, §2.6)\n")
		fmt.Printf("           the keys are not bound to collector IDs — any listed key passes for any collector. Use <collector-id>:<key>.\n")
	} else {
		fmt.Printf("signature check: **not done** — no public key to verify with. The assumption is that transport security covers it.\n")
		fmt.Printf("           where that assumption does not hold, block it with PQCOTA_REQUIRE_SIGNATURE=1.\n")
	}
	// 스냅샷은 실질 내용이 바뀐 노드에만 새로 생긴다 — 나머지는 관측 기록만 남아
	// "봤다"는 사실은 보존하되 같은 상태를 중복 저장하지 않는다.
	fmt.Printf("\ningest result: accepted %d · unregistered/no-anchor %d · signature-rejected %d → %d nodes observed (changed %d · identical %d)\n",
		rep.Accepted, rep.OffScope, rep.Rejected, rep.Snapshots, rep.Changed, rep.Snapshots-rep.Changed-rep.Reused)
	if rep.Reused > 0 {
		// 같은 원천 결과 묶음을 같은 처리 조건으로 다시 적재했다 — 새 관측을 만들지 않았고, 현재 스냅샷도 그대로다.
		fmt.Printf("reused: %d node(s) — the same results were loaded again under the same conditions; the existing observation was returned (no new observation)\n", rep.Reused)
	}
	if rep.Duplicates > 0 {
		fmt.Printf("duplicates: %d result(s) appeared more than once for a node and were counted once\n", rep.Duplicates)
	}
	if rep.Unverified > 0 {
		// 확인하지 못한 것을 통과와 같은 자리에 두지 않는다 — 서명거부와도 다르다(§2.6).
		fmt.Printf("unverified signatures: %d — this does not mean they are wrong, it means **they were never checked**.\n", rep.Unverified)
	}
	if rep.ExcludedByScope > 0 {
		// 제외는 "없음"이 아니다 — 몇 건을 왜 뺐는지 반드시 밝힌다(§2.6).
		fmt.Printf("asset scope: %d excluded as out of scope (observed, but not ingested)\n", rep.ExcludedByScope)
	}
	// 노드 조건이 이번 적재에 없는 노드를 가리키면 알린다(오타를 잡기 위해). 일부 노드만 적재하는 운영에서는
	// 늘 나올 수 있으므로 안내일 뿐이고, 종료 코드는 바꾸지 않는다.
	for _, n := range absentScopeNodes(assetPolicy, results) {
		fmt.Printf("note: %s\n", n)
	}

	for _, node := range rep.Nodes {
		snap, _ := store.Latest(node)
		if snap == nil {
			continue
		}
		fmt.Printf("  • %-12s assets %d · observed edges %d\n", node, len(snap.Findings), len(snap.Edges))
	}
	for _, n := range rep.Notes {
		fmt.Printf("  ⚠ %s\n", n)
	}
	for _, c := range rep.Conflicts {
		if c.Kind == "duplicate" {
			fmt.Printf("  ⚠ duplicate: physical machine %s registered under several node_ids → %v (same machine, different names)\n", c.Key, c.Members)
		} else {
			fmt.Printf("  ⚠ collision: node_id %s points at several machines → %v (suspect a re-image or a mislabel)\n", c.Key, c.Members)
		}
	}
	// 원천 결과 충돌: 그 노드는 아무것도 쓰지 않았다. 다른 노드는 적재했지만 명령은 실패로 끝낸다.
	for _, c := range rep.SourceConflicts {
		fmt.Fprintf(os.Stderr, "ingest: %s — nothing was written for this node; the other nodes were loaded\n", c.Message)
		if c.RecordErr != "" {
			fmt.Fprintf(os.Stderr, "ingest: could not record the source-conflict rejection for node %s: %s\n", c.Node, c.RecordErr)
		}
	}
	if len(rep.SourceConflicts) > 0 {
		os.Exit(1)
	}
}

func openStore() (history.Store, func(), bool) {
	dsn := os.Getenv("PQCOTA_DSN")
	if dsn == "" {
		mem, err := history.NewMemStoreIn(org.FromEnv())
		if err != nil {
			fmt.Fprintln(os.Stderr, "organization:", err)
			os.Exit(2)
		}
		return mem, func() {}, false
	}
	pg, err := history.NewPgStoreIn(context.Background(), dsn, org.FromEnv())
	if err != nil {
		// **인메모리로 대체하지 않는다.** v0.1.x는 여기서 폴백했는데, 그러면 적재된 줄 알았던
		// 것이 프로세스와 함께 사라지고 화면에는 성공이 찍힌다 — 성공처럼 보이는 실패다.
		// DSN을 준 것은 영속을 요구한 것이고, 그 요구를 못 들어주면 멈추는 것이 맞다.
		fmt.Fprintln(os.Stderr, "could not open the store:", err)
		os.Exit(1)
	}
	return pg, pg.Close, true
}

func readScope(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ids []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ids = append(ids, line)
	}
	return ids, sc.Err()
}

// absentScopeNodes — 노드 조건이 가리키는데 이번 입력 결과의 target_node_id에 없는 노드를 규칙 번호와 함께 적는다.
// 노드 ID 순서로 정렬한다.
func absentScopeNodes(p *scope.AssetPolicy, results []*discoveryv1.CollectionResult) []string {
	named := p.NamedNodes()
	if len(named) == 0 {
		return nil
	}
	present := map[string]bool{}
	for _, r := range results {
		present[r.GetEnvelope().GetTargetNodeId()] = true
	}
	var nodes []string
	for n := range named {
		if !present[n] {
			nodes = append(nodes, n)
		}
	}
	sort.Strings(nodes)
	var out []string
	for _, n := range nodes {
		rows := make([]string, len(named[n]))
		for i, r := range named[n] {
			rows[i] = strconv.Itoa(r)
		}
		subject := "rule " + rows[0] + " names"
		if len(rows) > 1 {
			subject = "rules " + strings.Join(rows, ", ") + " name"
		}
		out = append(out, fmt.Sprintf("asset scope %s node %q, which is not in this load — it decided nothing here", subject, n))
	}
	return out
}

// loadAssetPolicy — 자산 스코프 정책 CSV를 읽는다. 경로가 비면 nil(전부 관리 대상).
func loadAssetPolicy(path string) (*scope.AssetPolicy, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening the asset scope: %w", err)
	}
	defer f.Close()
	return scope.LoadAssetPolicy(f)
}
