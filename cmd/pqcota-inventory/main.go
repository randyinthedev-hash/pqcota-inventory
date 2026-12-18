// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

// Command pqcota-inventory — 중앙에서 실행. pqcota-ingest가 적재한 append-only 히스토리를 읽어
// 누적 인벤토리(발견 자산 + 관측 엣지 등급)를 조회한다. 읽기전용·무판단(§2.1).
// 파일 취합(discover-view, 휘발성)과 달리 영속 저장소에서 읽으므로 Postgres가 필요하다.
//
// 이력 열람·스냅샷 간 변화 diff는 관측 사실 서술이라 이 리포 범위 안이다(아키텍처 §6 기준).
// 선언(CMDB) 대조·리뷰확정 판정은 하지 않는다.
//
//	pqcota-inventory                       # 전 노드 최신 누적 뷰
//	pqcota-inventory -history node-db      # 그 노드의 스냅샷 이력(오래된 것부터)
//	pqcota-inventory -snapshot <id>        # 스냅샷 단건 상세(자산 + 관측 엣지)
//	pqcota-inventory -diff <과거id>,<최신id> # 두 스냅샷 사이의 변화(첫=과거·둘째=최신; 역순이면 경고)
//	pqcota-inventory -init-schema          # 인벤토리 단계의 표 전부를 만들고 끝난다(한 트랜잭션)
//	pqcota-inventory -source-result <규칙>:<해시> -out <파일> [-part result|cbom|raw]  # 원천 결과 하나를 꺼낸다
//	pqcota-inventory -cbom <노드>[@<스냅샷 id>] -out <파일>  # 스냅샷 하나를 CycloneDX 1.6으로 내보낸다
//	pqcota-inventory -cbom <대상> [-cbom <대상>…] -out-dir <디렉터리>  # 대상마다 문서 하나와 manifest.json(Linux)
//
// env PQCOTA_DSN 필수 — pqcota-ingest와 같은 저장소.
//
// 조회는 DDL을 돌리지 않는다(v0.16.0부터). 표가 없으면 만들지 않고 -init-schema를 안내하며 멈춘다.
// v0.15.0까지는 조회도 적재와 같은 방식으로 저장소를 열어 빈 DB에 표를 만들었다 — 계약이 아니라 부수 효과였다.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/version"
	"github.com/randyinthedev-hash/pqcota-common/pkg/org"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/pgschema"
	sestore "github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/sourceevidence/store"

	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	version.ExitIfRequested(os.Args[1:]) // 단독 --version·-version만 처리한다. 섞인 호출은 아래 규칙대로
	histNode := flag.String("history", "", "list a node's snapshot history (append-only measurement log)")
	snapID := flag.String("snapshot", "", "detail for one snapshot — assets and observed edges")
	diffPair := flag.String("diff", "", `changes between two snapshots — "older-id,newer-id" (first=older, second=newer; observations only, not a verdict)`)
	obsNode := flag.String("observations", "", "list a node's observations with their load time, source results and original observation times")
	obsSeq := flag.Int64("observation", 0, "one observation: its source results and each load attempt with its signature check (key fingerprints only)")
	topology := flag.String("topology", "", `write the observed topology as DOT to this path ("-" = standard output): one line per stored record, each node's current snapshot`)
	srcRef := flag.String("source-result", "", `write one stored source result to -out: "<hash rule>:<hash>" as -observation shows them; the hash is checked before anything is written`)
	srcPart := flag.String("part", partResult, "with -source-result: result (the whole result as JSON) · cbom (the CycloneDX body as stored) · raw (the raw capture as stored)")
	srcOut := flag.String("out", "", "with -source-result or -cbom: the file to write; an existing file is not overwritten")
	var cbomTgts cbomList
	flag.Var(&cbomTgts, "cbom", `export a stored snapshot as CycloneDX 1.6: "<node>" (its current snapshot) or "<node>@<snapshot id>"; one target with -out, or repeat -cbom with -out-dir`)
	cbomDir := flag.String("out-dir", "", "with -cbom: a new directory for one document per target and manifest.json; it must not exist (Linux only)")
	initSchema := flag.Bool("init-schema", false, "create every inventory table (history, metadata, source evidence) in one transaction and exit; run it as the schema owner, and again after each upgrade")
	flag.Parse()

	if *initSchema {
		if *histNode != "" || *snapID != "" || *diffPair != "" || *topology != "" || *obsNode != "" || *obsSeq != 0 || *srcRef != "" || len(cbomTgts) > 0 || *cbomDir != "" || flag.NArg() > 0 {
			fmt.Fprintln(os.Stderr, "-init-schema only creates the schema; it does not take -history, -snapshot, -diff, -topology, -observations, -observation, -source-result, -cbom or arguments")
			os.Exit(2)
		}
	}
	if picked := countSet(*histNode != "", *snapID != "", *diffPair != "", *topology != "", *obsNode != "", *obsSeq != 0, *srcRef != "", len(cbomTgts) > 0); picked > 1 || (picked == 1 && flag.NArg() > 0) {
		fmt.Fprintln(os.Stderr, "use one of -history, -snapshot, -diff, -topology, -observations, -observation, -source-result, -cbom at a time, without arguments")
		os.Exit(2)
	}
	// -source-result의 인자는 접속하기 전에 본다. 모양이 틀리면 종료 2, 모르는 해시 규칙이면 종료 1.
	var srcRule, srcHash string
	if code, err := sourceResultArgs(*srcRef, *srcPart, *srcOut, flagSet("part"), len(cbomTgts) > 0, &srcRule, &srcHash); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(code)
	}
	if code, err := cbomArgs(cbomTgts, *srcOut, *cbomDir, flagSet("part")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(code)
	}

	dsn := os.Getenv("PQCOTA_DSN")
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "PQCOTA_DSN is required — it must point at the same Postgres that pqcota-ingest wrote to.")
		fmt.Fprintln(os.Stderr, "(the in-memory store is not shared across processes, so the query views assume a persistent store)")
		os.Exit(2)
	}
	if *initSchema {
		os.Exit(initialize(dsn))
	}
	// 조회는 DDL 없이 연다 — 빈 DB에 표를 만들지 않고, 읽기 권한만 있는 계정으로도 열린다.
	hist, err := history.OpenPgStoreIn(context.Background(), dsn, org.FromEnv())
	if err != nil {
		fmt.Fprintln(os.Stderr, "opening the history store:", err)
		os.Exit(1)
	}
	defer hist.Close()

	if *srcRef != "" {
		if err := writeSourceResult(hist, srcRule, srcHash, *srcPart, *srcOut, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *cbomDir != "" {
		if err := writeCBOMDir(hist, cbomTgts, *cbomDir, time.Now(), os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if len(cbomTgts) > 0 {
		if err := writeCBOM(hist, cbomTgts[0], *srcOut, time.Now(), os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *topology != "" {
		os.Exit(writeTopology(hist, dsn, *topology, os.Stdout, os.Stderr))
	}
	if *obsNode != "" || *obsSeq != 0 {
		out, err := observations(hist, *obsNode, *obsSeq)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(out)
		return
	}

	out, err := run(hist, dsn, *histNode, *snapID, *diffPair)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Print(out)
}

func run(store history.Store, dsn, histNode, snapID, diffPair string) (string, error) {
	switch {
	case histNode != "":
		snaps, err := store.Snapshots(histNode)
		if err != nil {
			return "", fmt.Errorf("reading history: %w", err)
		}
		stats, err := store.ObservationStats(histNode)
		if err != nil {
			return "", fmt.Errorf("reading observation stats: %w", err)
		}
		// 절단 기록은 있으면 곁들인다 — 조회 도구는 Pruner를 요구하지 않는다(파괴적 동작과 분리).
		var pruned []history.RetentionEvent
		if pr, ok := store.(history.Pruner); ok {
			if pruned, err = pr.RetentionEvents(histNode); err != nil {
				return "", fmt.Errorf("reading retention events: %w", err)
			}
		}
		// 지금 상태는 맨 아래 행이 아닐 수 있다(같은 내용이 돌아오면 옛 스냅샷을 다시 쓴다) — 따로 표시한다.
		current := ""
		if cur, err := store.Latest(histNode); err != nil {
			return "", fmt.Errorf("reading the current snapshot: %w", err)
		} else if cur != nil {
			current = cur.ID
		}
		return inventory.RenderHistoryWithCurrent(histNode, snaps, stats, pruned, current), nil

	case snapID != "":
		snap, err := mustSnapshot(store, snapID)
		if err != nil {
			return "", err
		}
		// 사람이 선언한 앱을 **읽을 때만** 얹는다 — 저장된 관측 엣지는 그대로다.
		return inventory.RenderDetailWith(snap, declaredOverlay(store)), nil

	case diffPair != "":
		ids := strings.Split(diffPair, ",")
		if len(ids) != 2 || strings.TrimSpace(ids[0]) == "" || strings.TrimSpace(ids[1]) == "" {
			return "", fmt.Errorf(`-diff takes "id1,id2" (got %q)`, diffPair)
		}
		a, err := mustSnapshot(store, strings.TrimSpace(ids[0]))
		if err != nil {
			return "", err
		}
		b, err := mustSnapshot(store, strings.TrimSpace(ids[1]))
		if err != nil {
			return "", err
		}
		if a.NodeID != b.NodeID {
			return "", fmt.Errorf("snapshots from different nodes are not compared (%s vs %s)", a.NodeID, b.NodeID)
		}
		return inventory.RenderDiff(a, b), nil
	}

	// 기본 — 전 노드 최신 누적 뷰. 머신 메타데이터(엔드포인트·프로필)를 헤더에 곁들인다(인벤토리 설계 §2.0).
	meta, err := inventory.OpenPgMetaStoreIn(context.Background(), dsn, org.FromEnv())
	if err != nil {
		return "", fmt.Errorf("metadata store: %w", err)
	}
	defer meta.Close()
	out, err := inventory.RenderStore(store, meta)
	if err != nil {
		return "", fmt.Errorf("render: %w", err)
	}
	return out, nil
}

// declaredOverlay — 선언 저장소에서 색인을 만든다. 담지 못하는 저장소면 빈 색인이다.
func declaredOverlay(store history.Store) *inventory.AttributionOverlay {
	as, _ := store.(history.AttributionStore)
	return inventory.BuildAttributionOverlay(as)
}

func mustSnapshot(store history.Store, id string) (*history.Snapshot, error) {
	s, err := store.ByID(id)
	if err != nil {
		return nil, fmt.Errorf("reading snapshot (%s): %w", id, err)
	}
	if s == nil {
		return nil, fmt.Errorf("no such snapshot: %s", id)
	}
	return s, nil
}

// initialize — -init-schema. 성공 줄은 커밋하고 표·열을 다시 확인한 뒤에만 낸다.
func initialize(dsn string) int {
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connecting to Postgres:", err)
		return 1
	}
	defer pool.Close()
	return runInit(ctx, pool, os.Stdout, os.Stderr)
}

// runInit — 연결을 받아 초기화하고 출력한다(시험이 연결을 바꿔 끼운다).
func runInit(ctx context.Context, c pgschema.Conn, stdout, stderr io.Writer) int {
	rep, err := pgschema.Init(ctx, c, history.Schema(), inventory.MetaSchema(), sestore.Schema())
	if err != nil {
		fmt.Fprintln(stderr, "initializing the schema failed:", err)
		if pgschema.IsPrivilegeError(err) {
			fmt.Fprintln(stderr, "(this account may not own the existing pqcota tables, or lacks USAGE/CREATE on the schema. "+
				"Run -init-schema as the role that owns them, or move their ownership to the schema role first: "+
				"https://github.com/randyinthedev-hash/pqcota-inventory/blob/main/cmd/README.md#setting-up-the-database)")
		}
		return 1
	}
	fmt.Fprint(stdout, pgschema.FormatReport(rep))
	return 0
}

// writeTopology — -topology. 저장된 관측을 그대로 DOT로(계획 2026-11-23-inventory-topology). path가 "-"면 DOT는
// 표준 출력, 요약 한 줄은 표준 오류로 간다. 아니면 파일에 쓰고 요약은 표준 출력이다.
func writeTopology(store history.Store, dsn, path string, stdout, stderr io.Writer) int {
	meta, err := inventory.OpenPgMetaStoreIn(context.Background(), dsn, org.FromEnv())
	if err != nil {
		fmt.Fprintln(stderr, "metadata store:", err)
		return 1
	}
	defer meta.Close()
	return topologyTo(store, meta, path, stdout, stderr)
}

// topologyTo — writeTopology의 저장소를 받는 쪽(시험이 메모리 저장소로 부른다).
func topologyTo(store history.Store, eps inventory.EndpointLister, path string, stdout, stderr io.Writer) int {
	in, err := inventory.LoadTopology(store, eps)
	if err != nil {
		fmt.Fprintln(stderr, "reading the inventory:", err)
		return 1
	}
	dot, sum := inventory.RenderTopology(in)
	line := fmt.Sprintf("topology: %d nodes · %d lines (one per stored record) · %d address boxes", sum.Nodes, sum.Edges, sum.Addresses)
	if path == "-" {
		fmt.Fprint(stdout, dot)
		fmt.Fprintln(stderr, line)
		return 0
	}
	if err := os.WriteFile(path, []byte(dot), 0o644); err != nil {
		fmt.Fprintln(stderr, "writing the topology:", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s → %s\n", line, path)
	return 0
}

// countSet — 참인 것의 수.
func countSet(bs ...bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}

// observations — -observations <node>, -observation <seq>(관측과 그 출처, v0.21.0).
func observations(store history.Store, node string, seq int64) (string, error) {
	led, ok := store.(history.ObservationLedger)
	if !ok {
		return "", fmt.Errorf("this store does not keep observation sources")
	}
	if node != "" {
		obs, err := led.Observations(node)
		if err != nil {
			return "", fmt.Errorf("reading observations: %w", err)
		}
		return inventory.RenderObservations(node, obs), nil
	}
	o, err := led.Observation(seq)
	if err != nil {
		return "", fmt.Errorf("reading observation %d: %w", seq, err)
	}
	if o == nil {
		return "", fmt.Errorf("no observation %d", seq)
	}
	srcs, err := led.ObservationSources(seq)
	if err != nil {
		return "", fmt.Errorf("reading source results: %w", err)
	}
	atts, err := led.ObservationAttempts(seq)
	if err != nil {
		return "", fmt.Errorf("reading load attempts: %w", err)
	}
	return inventory.RenderObservation(o, srcs, atts), nil
}

// flagSet — 명령줄에 그 플래그가 실제로 주어졌나(기본값과 같은 값을 준 경우도 참이다).
func flagSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// sourceResultArgs — -source-result·-part·-out의 짝을 본다. 오류면 종료 코드와 함께 돌려준다.
// -out은 -cbom과도 쓰므로, -cbom이 있으면 -out만으로는 막지 않는다(-cbom의 짝은 [cbomArgs]가 본다).
func sourceResultArgs(ref, part, out string, partSet, cbom bool, rule, hash *string) (int, error) {
	if ref == "" {
		if !cbom && (partSet || out != "") {
			return 2, fmt.Errorf("-part and -out only work with -source-result or -cbom")
		}
		return 0, nil
	}
	switch part {
	case partResult, partCBOM, partRaw:
	default:
		return 2, fmt.Errorf("-part takes result, cbom or raw (got %q)", part)
	}
	if out == "" {
		return 2, fmt.Errorf("-source-result needs -out <file>: the bytes are written to a file and not printed to the terminal")
	}
	r, h, err := sourceResultRef(ref)
	if err != nil {
		return 2, err
	}
	if err := checkHashRule(r); err != nil {
		return 1, err
	}
	*rule, *hash = r, h
	return 0, nil
}
