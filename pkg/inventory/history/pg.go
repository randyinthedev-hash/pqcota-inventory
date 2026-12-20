// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/org"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"
)

const schemaSQL = `
CREATE TABLE IF NOT EXISTS pqcota_snapshots (
    seq          BIGSERIAL PRIMARY KEY,
    id           TEXT NOT NULL,
    node_id      TEXT NOT NULL,
    ruleset_ver  TEXT NOT NULL,
    findings     JSONB NOT NULL,
    completeness JSONB,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_pqcota_snap_node ON pqcota_snapshots(node_id, seq);
-- 통신 엣지 레인(인벤토리 설계 §6). 기존 테이블에도 멱등 추가.
ALTER TABLE pqcota_snapshots ADD COLUMN IF NOT EXISTS edges JSONB;
-- 내용 지문 — 같은 상태의 반복 관측을 접기 위함. 기존 행은 NULL(지문 미상 → 항상 새로 만듦).
ALTER TABLE pqcota_snapshots ADD COLUMN IF NOT EXISTS content_hash TEXT;
-- 자산 스코프로 제외한 finding 수(제외 ≠ 부재 — 뷰가 고지해야 한다).
ALTER TABLE pqcota_snapshots ADD COLUMN IF NOT EXISTS excluded_by_scope INT NOT NULL DEFAULT 0;
-- 참조용 지문(규격 pqcota-snapshot-content/v1). 다운스트림이 같은 스냅샷을 같은 규칙으로 만들어
-- 같은 값을 내고, 이력이 이 값으로 찾는다. **접는 기준도 이것이다** — content_hash 는 보존하되
-- 키가 아니다. 옛 지문으로 접으면 v1 이 없는 옛 행이 재사용되어 v1 참조가 영원히 찾히지 않는다.
-- 기존 행은 NULL 이고 소급하지 않는다: 어느 규칙으로 계산했는지 값이 말하지 못한다.
ALTER TABLE pqcota_snapshots ADD COLUMN IF NOT EXISTS content_hash_v1 TEXT;
-- 내용 지문 v2(규격 pqcota-snapshot-content/v2, v0.29.0). **v0.29.0부터 접는 기준은 이것이다.** v1은 참조와 호환을
-- 위해 그대로 계산해 저장한다. 기존 행은 NULL 이고 소급하지 않는다 — 그래서 업그레이드 뒤 노드마다 첫 적재 한 번은
-- 내용이 같아도 새 스냅샷이 생긴다(v1을 들일 때와 같은 일회성 비용).
ALTER TABLE pqcota_snapshots ADD COLUMN IF NOT EXISTS content_hash_v2 TEXT;

-- 관측 기록(가벼움) — 적재할 때마다 1행. 스냅샷은 변화 시에만 쌓이므로,
-- "언제·몇 번 관측했나"(관측 증명)는 이쪽이 보존한다.
CREATE TABLE IF NOT EXISTS pqcota_observations (
    seq         BIGSERIAL PRIMARY KEY,
    node_id     TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,  -- 이 관측이 확인한 상태
    ruleset_ver TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_pqcota_obs_node ON pqcota_observations(node_id, seq);

-- 절단 기록 — 보존 정책으로 지운 사실. 없으면 이력의 구멍이 "관측을 안 함"과 구분되지 않는다.
CREATE TABLE IF NOT EXISTS pqcota_retention_events (
    seq          BIGSERIAL PRIMARY KEY,
    node_id      TEXT NOT NULL,
    pruned_upto  TIMESTAMPTZ NOT NULL,
    snapshots    INT NOT NULL,
    observations INT NOT NULL,
    policy       TEXT NOT NULL,
    executed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_pqcota_ret_node ON pqcota_retention_events(node_id, seq);

-- 조직 축(v0.2.0). 기본값을 두는 이유는 **기존 행을 채우기 위해서다** — 옛 데이터가 어느 조직
-- 것인지 기계는 모르므로 org.Default로 넣고, 그 사실이 값으로 남는다.
-- 여러 조직을 한 저장소에 담는 배포는 이행 후 기본값을 뗀다(docs/compatibility.md §5):
--   ALTER TABLE <t> ALTER COLUMN org DROP DEFAULT;
-- 그러면 조직을 모르는 옛 바이너리의 INSERT가 NOT NULL 위반으로 터진다 — 조용한 오염 대신
-- 시끄러운 실패다.
ALTER TABLE pqcota_snapshots        ADD COLUMN IF NOT EXISTS org TEXT NOT NULL DEFAULT 'default';
ALTER TABLE pqcota_observations     ADD COLUMN IF NOT EXISTS org TEXT NOT NULL DEFAULT 'default';
ALTER TABLE pqcota_retention_events ADD COLUMN IF NOT EXISTS org TEXT NOT NULL DEFAULT 'default';
-- 인덱스 선두가 org다. 조직이 하나뿐인 저장소에서도 손해가 없고(선두 컬럼이 상수), 여럿이면
-- 조직 안에서만 훑는다. 옛 인덱스는 지우지 않는다 — 지우는 것은 되돌릴 수 없다.
CREATE INDEX IF NOT EXISTS idx_pqcota_snap_org ON pqcota_snapshots(org, node_id, seq);
-- 참조 조회 (org, node, ruleset, v1 지문). org 열이 위에서 생긴 뒤에 만들어야 한다 — 새 DB 에서
-- 이 줄이 org 보다 앞에 있으면 "column org does not exist" 로 스키마 전체가 멈춘다(CI 에서 그랬다).
CREATE INDEX IF NOT EXISTS idx_pqcota_snap_ref ON pqcota_snapshots(org, node_id, ruleset_ver, content_hash_v1);
CREATE INDEX IF NOT EXISTS idx_pqcota_snap_ref2 ON pqcota_snapshots(org, node_id, ruleset_ver, content_hash_v2);
CREATE INDEX IF NOT EXISTS idx_pqcota_obs_org  ON pqcota_observations(org, node_id, seq);
CREATE INDEX IF NOT EXISTS idx_pqcota_ret_org  ON pqcota_retention_events(org, node_id, seq);

-- 원천 결과와 관측의 연결(v0.21.0, pqcota#9). 표와 열은 더하기만 한다. 기존 관측 행은 출처 열이 NULL로 남고
-- 소급하지 않는다(어느 결과로 만든 관측인지 그때 적지 않았다).
--
-- 원천 결과: 적재된 결과 하나에 한 행, 같은 결과는 한 번만. 식별자는 (hash_rule, result_hash)다 —
-- result_hash = sha256(sign.Canonical(result)), hash_rule은 그 정준화 규칙의 판. result는 최초 수신본이고
-- 같은 해시를 다시 받아도 바꾸지 않는다. 서명 검증 사실은 여기 두지 않는다(적재 시도마다 다르다).
CREATE TABLE IF NOT EXISTS pqcota_source_results (
    org             TEXT NOT NULL,
    hash_rule       TEXT NOT NULL,
    result_hash     TEXT NOT NULL,
    node_id         TEXT NOT NULL,
    collector_id    TEXT,           -- CBOM 적재처럼 적히지 않은 결과는 NULL
    collected_at    TIMESTAMPTZ,    -- 원래 관측 시각(봉투). 적히지 않았으면 NULL
    result          JSONB NOT NULL,
    first_stored_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org, hash_rule, result_hash)
);
-- 관측 기록의 출처 열. observation_key = 원천 결과 묶음(sources_key)과 처리 조건(processing_key)의 요약.
-- reprocess_of = 같은 원천 결과 묶음을 다른 처리 조건으로 다시 처리한 관측이면, 그 묶음의 가장 이른 관측.
ALTER TABLE pqcota_observations ADD COLUMN IF NOT EXISTS observation_key TEXT;
ALTER TABLE pqcota_observations ADD COLUMN IF NOT EXISTS processing_key  TEXT;
ALTER TABLE pqcota_observations ADD COLUMN IF NOT EXISTS sources_key     TEXT;
ALTER TABLE pqcota_observations ADD COLUMN IF NOT EXISTS reprocess_of    BIGINT;
-- 같은 묶음·같은 처리 조건의 관측은 하나다(재적재의 멱등성). 노드 잠금이 같은 노드의 적재를 한 줄로 세우지만,
-- 잠금이 빠진 경로가 생겨도 중복 관측이 생기지 않게 한다. 옛 행(NULL)은 이 제약 밖이다.
CREATE UNIQUE INDEX IF NOT EXISTS idx_pqcota_obs_key ON pqcota_observations(org, node_id, observation_key) WHERE observation_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_pqcota_obs_sources ON pqcota_observations(org, node_id, sources_key) WHERE sources_key IS NOT NULL;
-- 관측 하나 ↔ 원천 결과 여러 건.
CREATE TABLE IF NOT EXISTS pqcota_observation_sources (
    org             TEXT NOT NULL,
    observation_seq BIGINT NOT NULL,
    hash_rule       TEXT NOT NULL,
    result_hash     TEXT NOT NULL,
    PRIMARY KEY (org, observation_seq, hash_rule, result_hash)
);
CREATE INDEX IF NOT EXISTS idx_pqcota_obssrc_result ON pqcota_observation_sources(org, hash_rule, result_hash);
-- 적재 시도: 새 관측을 만들었는지(created), 기존 관측을 돌려줬는지(reused). 관측과 따로 남는다.
CREATE TABLE IF NOT EXISTS pqcota_load_attempts (
    id              BIGSERIAL PRIMARY KEY,
    org             TEXT NOT NULL,
    node_id         TEXT NOT NULL,
    observation_seq BIGINT NOT NULL,
    attempted_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    outcome         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pqcota_attempt_node ON pqcota_load_attempts(org, node_id, id);
CREATE INDEX IF NOT EXISTS idx_pqcota_attempt_obs  ON pqcota_load_attempts(org, observation_seq);
-- 시도가 받은 결과마다, 받은 꼴마다 한 행: 받은 서명, 검증 여부·방식, 맞은 공개 키의 지문. 키 값은 저장하지 않는다.
-- 같은 내용을 다른 서명으로 받았으면(키 교체 중 옛 키와 새 키 등) receipt_no가 다른 두 행이다. 관측·정규화는 원천
-- 결과 하나로 본다. copies = 그 시도의 묶음에 그 꼴로 몇 번 있었나.
CREATE TABLE IF NOT EXISTS pqcota_load_attempt_sources (
    org             TEXT NOT NULL,
    attempt_id      BIGINT NOT NULL,
    hash_rule       TEXT NOT NULL,
    result_hash     TEXT NOT NULL,
    receipt_no      INT NOT NULL DEFAULT 0,
    copies          INT NOT NULL DEFAULT 1,
    signature       TEXT,
    verification    TEXT NOT NULL,
    verify_mode     TEXT NOT NULL,
    key_fingerprint TEXT,
    PRIMARY KEY (org, attempt_id, hash_rule, result_hash, receipt_no)
);
CREATE INDEX IF NOT EXISTS idx_pqcota_attsrc_result ON pqcota_load_attempt_sources(org, hash_rule, result_hash);
-- 보존 정리가 함께 지운 출처 행의 수.
ALTER TABLE pqcota_retention_events ADD COLUMN IF NOT EXISTS source_results INT NOT NULL DEFAULT 0;
ALTER TABLE pqcota_retention_events ADD COLUMN IF NOT EXISTS source_links   INT NOT NULL DEFAULT 0;
ALTER TABLE pqcota_retention_events ADD COLUMN IF NOT EXISTS load_attempts  INT NOT NULL DEFAULT 0;
-- 복원한 관측(v0.28.0, pqcota#11). 보존본에서 되살린 관측 하나에 한 행이다. 보통 적재가 만든 관측에는 행이 없다.
-- original_seq = 원래 이력의 관측 번호(노드마다 복원 순서를 이것으로 본다). first/last_attempt_id = 그 복원이 쓴
-- 적재 시도의 범위(같은 관측을 다시 복원할 때의 비교와, 복원 뒤 보통 적재가 있었는지를 이것으로 본다).
-- **감사 기록이다.** 보존 정리가 그 관측을 지워도 이 행은 남는다(관측 번호는 다시 쓰지 않으므로 행의 유무로 지워졌는지
-- 안다). 그래서 관측을 가리키는 외래키를 두지 않는다. 순서·되돌림 근거는 이 행으로 본다(observation_key를 함께 적는다).
-- 기존 표에 열을 더하지 않고 새 표로 둔다. 알려진 스키마 교착 꼴(같은 표에 인덱스 뒤 열 추가)을 늘리지 않으려는 것이다.
CREATE TABLE IF NOT EXISTS pqcota_observation_restores (
    org              TEXT NOT NULL,
    observation_seq  BIGINT NOT NULL,
    node_id          TEXT NOT NULL,
    observation_key  TEXT NOT NULL,
    original_seq     BIGINT NOT NULL,
    first_attempt_id BIGINT NOT NULL,
    last_attempt_id  BIGINT NOT NULL,
    restored_at      TIMESTAMPTZ NOT NULL,
    before_retention BOOLEAN NOT NULL DEFAULT false,
    PRIMARY KEY (org, observation_seq)
);
CREATE INDEX IF NOT EXISTS idx_pqcota_restore_node ON pqcota_observation_restores(org, node_id, original_seq);
-- 노드의 복원 닫힘(v0.28.0). 복원 기록이 있는 노드에서 보존 정리가 보통 적재의 흔적(복원 기록 없는 관측, 복원 범위
-- 밖의 적재 시도)을 지울 때 한 행을 남긴다. 그 흔적이 지워져도 「복원 뒤 보통 적재가 있었다」가 남아 복원을 막는다.
CREATE TABLE IF NOT EXISTS pqcota_restore_closures (
    org       TEXT NOT NULL,
    node_id   TEXT NOT NULL,
    closed_at TIMESTAMPTZ NOT NULL,
    reason    TEXT NOT NULL,
    PRIMARY KEY (org, node_id)
);
`

// PgStore — Postgres append-only 히스토리(§2.4⑥ 영속화, §1.2 원본 불변).
// INSERT만 한다 — 스냅샷은 절대 갱신/삭제하지 않는다. 파생 Finding은 protojson으로 보존.
//
// **핸들이 조직에 묶인다.** 모든 질의가 그 조건을 달고 나가고, 빼는 방법이 없다 — 질의마다
// 기억할 일이 없으니 잊을 일도 없다.
type PgStore struct {
	pool *pgxpool.Pool
	org  org.ID

	// 시험 전용(export_test.go): 관측 기록 경로에서 노드 잠금을 건너뛰고, 기존 관측을 찾아본 뒤 쓰기 시작하기 직전에 부른다. 잠금 없이도
	// 유일 인덱스가 같은 관측 키의 두 번째 행을 막고 두 호출이 같은 관측을 돌려주는지 재기 위해서다.
	testSkipLock      bool
	testBeforeObserve func()
}

// NewPgStore — 조직을 대지 않고 연다. org.Default에 묶인다.
//
// 시그니처를 바꾸지 않는다(docs/compatibility.md §3). 여러 조직을 담는 배포는
// PQCOTA_REQUIRE_ORG=1로 이 경로를 막고 NewPgStoreIn을 쓴다.
func NewPgStore(ctx context.Context, dsn string) (*PgStore, error) {
	return NewPgStoreIn(ctx, dsn, "")
}

// NewPgStoreIn — 조직에 묶인 저장소를 연다. organization이 빈 문자열이면 org.Resolve의 규칙을
// 따른다(기본 조직, 단 필수 모드에서는 에러).
func NewPgStoreIn(ctx context.Context, dsn, organization string) (*PgStore, error) {
	o, err := org.Resolve(organization)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := ensureSchema(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &PgStore{pool: pool, org: o}, nil
}

// OpenPgStoreIn — 조회용으로 연다. DDL을 돌리지 않고 표·열이 있고 읽을 수 있는지만 본다(PQCOTA_AUTO_DDL과 무관).
// 승인처럼 읽기만 하는 자리가 빈 DB에 테이블을 만들면 안 되고, 읽기 권한만 있는 계정으로도 열려야 한다.
// 표·열이 없으면 ErrSchemaMissing, 권한이 없으면 pgschema.ErrPermission. 쓰기 메서드를 부르면 권한에 따라 실패한다 — 조회에만 쓴다.
func OpenPgStoreIn(ctx context.Context, dsn, organization string) (*PgStore, error) {
	o, err := org.Resolve(organization)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := checkSchema(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return &PgStore{pool: pool, org: o}, nil
}

// Org — 이 핸들이 묶인 조직.
func (p *PgStore) Org() org.ID { return p.org }

func (p *PgStore) Close() { p.pool.Close() }

func (p *PgStore) Append(s *Snapshot) error {
	ctx := context.Background()
	// 노드마다 잠근다. 정리(Prune)가 「현재가 아니다」라고 보고 지우는 스냅샷을 이 적재가 동시에 다시
	// 쓰면, 관측 기록이 사라진 스냅샷을 가리키게 된다. 둘 다 같은 잠금 안에서 읽고 쓴다.
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // 커밋한 뒤의 롤백은 아무 일도 하지 않는다
	if err := p.lockNode(ctx, tx, s.NodeID); err != nil {
		return err
	}
	if err := p.snapshotTx(ctx, tx, s); err != nil {
		return err
	}
	if _, err := p.observeTx(ctx, tx, s.NodeID, s.ID, s.RulesetVersion, nil); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// snapshotTx — 노드 잠금을 잡은 트랜잭션 안에서 스냅샷을 쓴다. 실질 내용이 이력의 어느 스냅샷과 같으면
// 새로 만들지 않고 그것을 가리킨다(s.ID·Seq·CreatedAt을 그 값으로, Created=false). 중간에 변했다 되돌아온
// 경우(A → B → A)도 그 최신 동일본을 가리킨다. 지금 상태는 관측 기록이 정한다([PgStore.Latest]).
// [PgStore.Append]와 [PgStore.AppendObservation]이 같은 규칙을 쓴다.
func (p *PgStore) snapshotTx(ctx context.Context, tx pgx.Tx, s *Snapshot) error {
	fj, err := marshalFindings(s.Findings)
	if err != nil {
		return err
	}
	var cj []byte
	if s.Completeness != nil {
		if cj, err = protojson.Marshal(s.Completeness); err != nil {
			return err
		}
	}
	ej, err := marshalEdges(s.Edges)
	if err != nil {
		return err
	}
	hash := ContentHash(s)
	hashV1 := ContentHashV1(s)
	hashV2 := ContentHashV2(s)

	// v2로 접는다(v0.29.0). v2가 빈 옛 행은 같은 행이 아니다 — 새 행을 만든다.
	var prevID string
	var prevSeq int64
	var prevAt time.Time
	err = tx.QueryRow(ctx,
		`SELECT id, seq, created_at FROM pqcota_snapshots
		 WHERE org=$1 AND node_id=$2 AND ruleset_ver=$3 AND content_hash_v2=$4 ORDER BY seq DESC LIMIT 1`,
		p.org, s.NodeID, s.RulesetVersion, hashV2).Scan(&prevID, &prevSeq, &prevAt)
	switch {
	case err == nil:
		s.ID, s.Seq, s.CreatedAt, s.Created = prevID, prevSeq, prevAt, false
		return nil
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}

	return p.insertSnapshotTx(ctx, tx, s, fj, cj, ej, hash, hashV1, hashV2, nil)
}

// insertSnapshotTx — 스냅샷 행 하나를 쓴다. at이 nil이면 created_at은 DB가 부여한다(clock_timestamp). 복원은 원래
// 시각을 넘긴다. seq·created_at은 RETURNING으로 되받아 호출자의 스냅샷에 채운다. hashV2가 ""이면 열을 NULL로 둔다 —
// 복원이 v0.29.0 전에 쓴 행을 원래대로(v2 없음) 다시 쓸 때다.
// v2는 늘 내용으로 계산한다(복원도 그렇다 — 복원 기록은 v1만 담고, v2는 내용에서 다시 나온다).
func (p *PgStore) insertSnapshotTx(ctx context.Context, tx pgx.Tx, s *Snapshot, fj, cj, ej []byte, hash, hashV1, hashV2 string, at *time.Time) error {
	if err := tx.QueryRow(ctx,
		`INSERT INTO pqcota_snapshots(org,id,node_id,ruleset_ver,findings,completeness,edges,content_hash,excluded_by_scope,content_hash_v1,content_hash_v2,created_at)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,nullif($11,''),coalesce($12::timestamptz, clock_timestamp())) RETURNING seq, created_at`,
		p.org, s.ID, s.NodeID, s.RulesetVersion, fj, cj, ej, hash, s.ExcludedByScope, hashV1, hashV2, at).Scan(&s.Seq, &s.CreatedAt); err != nil {
		return err
	}
	s.Created = true
	return nil
}

// pgq — 풀과 트랜잭션이 함께 갖는 조회. 같은 질의를 잠금 안팎에서 쓴다.
type pgq interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// lockNode — (조직, 노드)마다의 트랜잭션 잠금. 커밋·롤백 때 풀린다. 키는 두 해시다. 서로 다른 노드의
// 해시가 겹치면 그 둘이 한 줄로 설 뿐이고(느려질 뿐), 틀린 결과가 나오지는 않는다.
func (p *PgStore) lockNode(ctx context.Context, tx pgx.Tx, nodeID string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))`, string(p.org), nodeID)
	return err
}

// observeTx — 관측 기록 한 행을 쓰고 seq를 돌려준다. prov가 있으면 출처 열(관측 키 등)도 쓴다. 시각은 잠금을 잡은 뒤의 실제 시각(clock_timestamp)이다. 트랜잭션 시작
// 시각(now())을 쓰면, 잠금을 늦게 잡은 적재의 시각이 먼저 끝난 적재보다 앞서 [PgStore.currentSeq]의
// 시각 비교가 뒤집힌다. 스냅샷의 created_at도 같은 까닭으로 clock_timestamp다.
func (p *PgStore) observeTx(ctx context.Context, q pgq, nodeID, snapID, ruleset string, prov *obsProvenance) (int64, error) {
	var seq int64
	if prov == nil {
		err := q.QueryRow(ctx,
			`INSERT INTO pqcota_observations(org,node_id,snapshot_id,ruleset_ver,observed_at) VALUES($1,$2,$3,$4,clock_timestamp()) RETURNING seq`,
			p.org, nodeID, snapID, ruleset).Scan(&seq)
		return seq, err
	}
	// 관측 키가 이미 있으면(유일 인덱스) 행을 만들지 않는다 — 노드 잠금이 같은 노드의 적재를 한 줄로 세우므로
	// 보통은 여기 오지 않는다. 잠금이 빠진 경로가 생겨도 중복 관측이 생기지 않게 하는 마지막 장치다.
	err := q.QueryRow(ctx,
		`INSERT INTO pqcota_observations(org,node_id,snapshot_id,ruleset_ver,observed_at,observation_key,processing_key,sources_key,reprocess_of)
		 VALUES($1,$2,$3,$4,clock_timestamp(),$5,$6,$7,$8)
		 ON CONFLICT (org,node_id,observation_key) WHERE observation_key IS NOT NULL DO NOTHING RETURNING seq`,
		p.org, nodeID, snapID, ruleset, prov.observationKey, prov.processingKey, prov.sourcesKey, prov.reprocessOf).Scan(&seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, errObservationExists
	}
	return seq, err
}

// currentPick — 노드의 현재 스냅샷의 seq를 `pick`으로 내는 WITH 절($1 = org, $2 = node). [Store.Latest]의 약속:
//
//   - 관측 기록이 없다 → seq가 가장 큰 스냅샷
//   - 가장 최근 관측 기록보다 나중에 만든 스냅샷이 있다(관측 기록 없이 쓴 옛 적재) → seq가 가장 큰 스냅샷
//   - 가장 최근 관측 기록이 가리키는 스냅샷이 없다 → seq가 가장 큰 스냅샷
//   - 그 밖 → 가장 최근 관측 기록이 가리키는 스냅샷
//
// **고르기와 읽기를 한 SQL 문으로 한다.** 문 하나는 한 시점의 데이터를 본다. seq를 고른 뒤 다른 문으로 행을
// 읽으면, 그 사이에 새 상태가 적재되고 정리가 옛 현재 스냅샷을 지울 때 이력이 남은 노드에서도 빈 결과가 나온다.
const currentPick = `WITH newest AS (
	SELECT seq, created_at FROM pqcota_snapshots WHERE org=$1 AND node_id=$2 ORDER BY seq DESC LIMIT 1
), obs AS (
	SELECT snapshot_id, observed_at FROM pqcota_observations WHERE org=$1 AND node_id=$2 ORDER BY seq DESC LIMIT 1
), observed AS (
	SELECT s.seq FROM pqcota_snapshots s JOIN obs ON s.id = obs.snapshot_id
	WHERE s.org=$1 AND s.node_id=$2 ORDER BY s.seq DESC LIMIT 1
), pick AS (
	SELECT CASE
		WHEN (SELECT observed_at FROM obs) IS NULL THEN (SELECT seq FROM newest)
		WHEN (SELECT created_at FROM newest) > (SELECT observed_at FROM obs) THEN (SELECT seq FROM newest)
		WHEN (SELECT seq FROM observed) IS NULL THEN (SELECT seq FROM newest)
		ELSE (SELECT seq FROM observed)
	END AS seq
)`

// currentSeq — 노드의 현재 스냅샷의 seq([currentPick]). 스냅샷이 없으면 ok=false. 정리가 노드 잠금 안에서 쓴다.
func (p *PgStore) currentSeq(ctx context.Context, q pgq, nodeID string) (int64, bool, error) {
	var seq *int64
	if err := q.QueryRow(ctx, currentPick+` SELECT seq FROM pick`, p.org, nodeID).Scan(&seq); err != nil {
		return 0, false, err
	}
	if seq == nil {
		return 0, false, nil
	}
	return *seq, true, nil
}

// ObservationStats — 노드의 스냅샷별 관측 요약(횟수·첫·마지막).
func (p *PgStore) ObservationStats(nodeID string) (map[string]ObsStat, error) {
	rows, err := p.pool.Query(context.Background(),
		`SELECT snapshot_id, count(*), min(observed_at), max(observed_at)
		 FROM pqcota_observations WHERE org=$1 AND node_id=$2 GROUP BY snapshot_id`, p.org, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ObsStat{}
	for rows.Next() {
		var id string
		var st ObsStat
		if err := rows.Scan(&id, &st.Count, &st.First, &st.Last); err != nil {
			return nil, err
		}
		out[id] = st
	}
	return out, rows.Err()
}

// snapCols — 스캔 순서는 scanSnapshot과 반드시 일치해야 한다.
const snapCols = `seq,id,node_id,ruleset_ver,findings,completeness,edges,created_at,excluded_by_scope`

// Latest — 노드의 현재 스냅샷([Store.Latest]의 약속, [currentPick]). 고르기와 읽기가 한 문이다.
func (p *PgStore) Latest(nodeID string) (*Snapshot, error) {
	row := p.pool.QueryRow(context.Background(),
		currentPick+` SELECT `+snapCols+` FROM pqcota_snapshots WHERE org=$1 AND seq=(SELECT seq FROM pick)`, p.org, nodeID)
	return scanSnapshot(row)
}

// ByID — 스냅샷 id 단건. id에 유일 제약이 없으므로 같은 id가 여러 번 적재됐다면 최신 것을 준다.
func (p *PgStore) ByID(id string) (*Snapshot, error) {
	row := p.pool.QueryRow(context.Background(),
		`SELECT `+snapCols+` FROM pqcota_snapshots
		 WHERE org=$1 AND id=$2 ORDER BY seq DESC LIMIT 1`, p.org, id)
	return scanSnapshot(row)
}

func (p *PgStore) ByContentHashV1(node, ruleset, digest string) (*Snapshot, error) {
	if digest == "" {
		return nil, nil
	}
	row := p.pool.QueryRow(context.Background(),
		`SELECT `+snapCols+` FROM pqcota_snapshots
		 WHERE org=$1 AND node_id=$2 AND ruleset_ver=$3 AND content_hash_v1=$4 ORDER BY seq DESC LIMIT 1`,
		p.org, node, ruleset, digest)
	return scanSnapshot(row)
}

// StoredFingerprints — 스냅샷 id에 저장된 v1·v2 지문([MemStore.StoredFingerprints]). NULL은 ""다.
func (p *PgStore) StoredFingerprints(id string) (v1, v2 string, ok bool, err error) {
	err = p.pool.QueryRow(context.Background(),
		`SELECT coalesce(content_hash_v1,''), coalesce(content_hash_v2,'') FROM pqcota_snapshots
		 WHERE org=$1 AND id=$2 ORDER BY seq DESC LIMIT 1`, p.org, id).Scan(&v1, &v2)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return v1, v2, true, nil
}

// SnapshotsByContentHashV1 — v1 지문이 같은 스냅샷 전부, 최근 것부터([SnapshotLookupV2]).
func (p *PgStore) SnapshotsByContentHashV1(node, ruleset, digest string) ([]*Snapshot, error) {
	if digest == "" {
		return nil, nil
	}
	rows, err := p.pool.Query(context.Background(),
		`SELECT `+snapCols+` FROM pqcota_snapshots
		 WHERE org=$1 AND node_id=$2 AND ruleset_ver=$3 AND content_hash_v1=$4 ORDER BY seq DESC`,
		p.org, node, ruleset, digest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Snapshot
	for rows.Next() {
		s, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ByContentHashV2 — (org, node, ruleset, v2 지문). v0.29.0 이후에 쓴 행만 찾힌다(옛 행은 v2가 NULL).
func (p *PgStore) ByContentHashV2(node, ruleset, digest string) (*Snapshot, error) {
	if digest == "" {
		return nil, nil
	}
	row := p.pool.QueryRow(context.Background(),
		`SELECT `+snapCols+` FROM pqcota_snapshots
		 WHERE org=$1 AND node_id=$2 AND ruleset_ver=$3 AND content_hash_v2=$4 ORDER BY seq DESC LIMIT 1`,
		p.org, node, ruleset, digest)
	return scanSnapshot(row)
}

func (p *PgStore) Nodes() ([]string, error) {
	rows, err := p.pool.Query(context.Background(),
		`SELECT DISTINCT node_id FROM pqcota_snapshots WHERE org=$1 ORDER BY node_id`, p.org)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (p *PgStore) Snapshots(nodeID string) ([]*Snapshot, error) {
	return p.snapshots(context.Background(), p.pool, nodeID)
}

func (p *PgStore) snapshots(ctx context.Context, q pgq, nodeID string) ([]*Snapshot, error) {
	rows, err := q.Query(ctx,
		`SELECT `+snapCols+` FROM pqcota_snapshots
		 WHERE org=$1 AND node_id=$2 ORDER BY seq ASC`, p.org, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Snapshot
	for rows.Next() {
		s, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

type scannable interface {
	Scan(dest ...any) error
}

func scanSnapshot(r scannable) (*Snapshot, error) {
	var s Snapshot
	var fj, cj, ej []byte
	if err := r.Scan(&s.Seq, &s.ID, &s.NodeID, &s.RulesetVersion, &fj, &cj, &ej, &s.CreatedAt, &s.ExcludedByScope); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil // Latest 대상 없음
		}
		return nil, err
	}
	fs, err := unmarshalFindings(fj)
	if err != nil {
		return nil, err
	}
	s.Findings = fs
	if len(cj) > 0 {
		c := &commonv1.Completeness{}
		if err := protojson.Unmarshal(cj, c); err != nil {
			return nil, err
		}
		s.Completeness = c
	}
	es, err := unmarshalEdges(ej)
	if err != nil {
		return nil, err
	}
	s.Edges = es
	return &s, nil
}

func marshalFindings(fs []*discoveryv1.Finding) ([]byte, error) {
	arr := make([]json.RawMessage, 0, len(fs))
	for _, f := range fs {
		b, err := protojson.Marshal(f)
		if err != nil {
			return nil, err
		}
		arr = append(arr, b)
	}
	return json.Marshal(arr)
}

func unmarshalFindings(b []byte) ([]*discoveryv1.Finding, error) {
	if len(b) == 0 {
		return nil, nil
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(b, &arr); err != nil {
		return nil, err
	}
	out := make([]*discoveryv1.Finding, 0, len(arr))
	for _, raw := range arr {
		f := &discoveryv1.Finding{}
		if err := protojson.Unmarshal(raw, f); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func marshalEdges(es []*discoveryv1.ObservedEdge) ([]byte, error) {
	if len(es) == 0 {
		return nil, nil
	}
	arr := make([]json.RawMessage, 0, len(es))
	for _, e := range es {
		b, err := protojson.Marshal(e)
		if err != nil {
			return nil, err
		}
		arr = append(arr, b)
	}
	return json.Marshal(arr)
}

func unmarshalEdges(b []byte) ([]*discoveryv1.ObservedEdge, error) {
	if len(b) == 0 {
		return nil, nil
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(b, &arr); err != nil {
		return nil, err
	}
	out := make([]*discoveryv1.ObservedEdge, 0, len(arr))
	for _, raw := range arr {
		e := &discoveryv1.ObservedEdge{}
		if err := protojson.Unmarshal(raw, e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}
