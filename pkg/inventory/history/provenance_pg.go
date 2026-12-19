// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

// AppendObservation — ObservationRecorder(provenance.go의 규칙). 노드 잠금을 잡은 한 트랜잭션에서: 받은 결과를
// 저장된 원천 결과 행에 맞추고([resolveAliases], 충돌이면 아무것도 쓰지 않고 [*SourceConflictError]) 관측 키를 만든다.
// 같은 관측 키의 관측이 있으면 적재 시도(reused)만 더하고 그것을 돌려준다. 없으면 원천 결과(처음 보는 것만) →
// 스냅샷(내용 지문으로 접기) → 관측 기록(출처 열) → 연결 → 적재 시도(created)를 쓴다. 어느 단계가 실패하면 아무것도
// 남지 않는다.
func (p *PgStore) AppendObservation(s *Snapshot, in ObservationInput) (ObservationRef, error) {
	if err := checkInput(s, in); err != nil {
		return ObservationRef{}, err
	}
	ctx := context.Background()

	ref, err := p.appendObservationTx(ctx, s, in)
	if !errors.Is(err, errObservationExists) {
		return ref, err
	}
	// 같은 관측 키의 관측이 그사이 생겼다(유일 인덱스 충돌). 노드 잠금이 있는 정상 경로에서는 생기지 않지만, 잠금이 빠진
	// 경로에서도 두 호출이 같은 관측을 돌려주게 한다: 충돌한 트랜잭션은 이미 롤백됐다(스냅샷·원천 결과도 함께). 새
	// 트랜잭션에서 그 관측을 찾아 reused 시도를 남긴다.
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ObservationRef{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // 커밋한 뒤의 롤백은 아무 일도 하지 않는다
	if !p.testSkipLock {
		if err := p.lockNode(ctx, tx, s.NodeID); err != nil {
			return ObservationRef{}, err
		}
	}
	in, _, okey, err := p.resolveTx(ctx, tx, s.NodeID, in)
	if err != nil {
		return ObservationRef{}, err
	}
	ref, ok, err := p.reuseTx(ctx, tx, s, in, okey)
	if err != nil {
		return ObservationRef{}, err
	}
	if !ok {
		return ObservationRef{}, errors.New("an observation with the same key conflicted but cannot be found")
	}
	return ref, tx.Commit(ctx)
}

// resolveTx — 잠금을 잡은 트랜잭션에서 받은 결과를 저장된 행에 맞추고([resolveAliases]) 묶음 요약과 이번 적재가 쓸
// 관측 키([planObservationKey])를 낸다.
func (p *PgStore) resolveTx(ctx context.Context, tx pgx.Tx, nodeID string, in ObservationInput) (ObservationInput, string, string, error) {
	resolved, err := resolveAliases(in.Sources, func(rule, hash string) (*SourceResult, error) {
		return p.sourceResult(ctx, tx, rule, hash)
	})
	if err != nil {
		return in, "", "", err
	}
	in.Sources = resolved
	skey := SourcesKey(in.Sources)
	var head *observationHead
	var h observationHead
	err = tx.QueryRow(ctx,
		`SELECT seq, coalesce(observation_key,''), coalesce(sources_key,''), coalesce(processing_key,'')
		 FROM pqcota_observations WHERE org=$1 AND node_id=$2 ORDER BY seq DESC LIMIT 1`,
		p.org, nodeID).Scan(&h.seq, &h.observationKey, &h.sourcesKey, &h.processingKey)
	switch {
	case err == nil:
		head = &h
	case !errors.Is(err, pgx.ErrNoRows):
		return in, "", "", err
	}
	key, err := planObservationKey(head, skey, in.ProcessingKey, func(k string) (bool, error) {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM pqcota_observations WHERE org=$1 AND node_id=$2 AND observation_key=$3`,
			p.org, nodeID, k).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return err == nil, err
	})
	return in, skey, key, err
}

// appendObservationTx — 한 트랜잭션의 시도. 같은 관측 키가 유일 인덱스에 걸리면 롤백하고 errObservationExists다.
func (p *PgStore) appendObservationTx(ctx context.Context, s *Snapshot, in ObservationInput) (ObservationRef, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ObservationRef{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // 커밋한 뒤의 롤백은 아무 일도 하지 않는다
	if !p.testSkipLock {
		if err := p.lockNode(ctx, tx, s.NodeID); err != nil {
			return ObservationRef{}, err
		}
	}
	in, skey, okey, err := p.resolveTx(ctx, tx, s.NodeID, in)
	if err != nil {
		return ObservationRef{}, err // 충돌이면 롤백한다 — 그 노드의 원천 결과·스냅샷·관측 어느 것도 쓰지 않는다
	}
	if ref, ok, err := p.reuseTx(ctx, tx, s, in, okey); err != nil || ok {
		if err != nil {
			return ObservationRef{}, err
		}
		return ref, tx.Commit(ctx)
	}
	if p.testBeforeObserve != nil {
		p.testBeforeObserve() // 시험: 두 호출이 모두 「기존 관측 없음」을 본 뒤에 쓰기 시작하게 한다
	}

	for _, src := range in.Sources {
		rj, err := protojson.Marshal(src.Result)
		if err != nil {
			return ObservationRef{}, err
		}
		var at *time.Time
		if !src.CollectedAt.IsZero() {
			t := src.CollectedAt
			at = &t
		}
		// 처음 받은 것만 쓴다 — 같은 해시를 다시 받아도 최초 수신본을 바꾸지 않는다.
		if _, err := tx.Exec(ctx,
			`INSERT INTO pqcota_source_results(org,hash_rule,result_hash,node_id,collector_id,collected_at,result,first_stored_at)
			 VALUES($1,$2,$3,$4,NULLIF($5,''),$6,$7,clock_timestamp()) ON CONFLICT (org,hash_rule,result_hash) DO NOTHING`,
			p.org, src.HashRule, src.Hash, src.NodeID, src.CollectorID, at, rj); err != nil {
			return ObservationRef{}, err
		}
	}
	if err := p.snapshotTx(ctx, tx, s); err != nil {
		return ObservationRef{}, err
	}
	var reprocessOf *int64
	var first int64
	err = tx.QueryRow(ctx,
		`SELECT seq FROM pqcota_observations WHERE org=$1 AND node_id=$2 AND sources_key=$3 AND processing_key<>$4 ORDER BY seq LIMIT 1`,
		p.org, s.NodeID, skey, in.ProcessingKey).Scan(&first)
	switch {
	case err == nil:
		reprocessOf = &first
	case !errors.Is(err, pgx.ErrNoRows):
		return ObservationRef{}, err
	}
	seq, err := p.observeTx(ctx, tx, s.NodeID, s.ID, s.RulesetVersion,
		&obsProvenance{observationKey: okey, processingKey: in.ProcessingKey, sourcesKey: skey, reprocessOf: reprocessOf})
	if err != nil {
		return ObservationRef{}, err
	}
	for _, src := range in.Sources {
		if _, err := tx.Exec(ctx,
			`INSERT INTO pqcota_observation_sources(org,observation_seq,hash_rule,result_hash) VALUES($1,$2,$3,$4)`,
			p.org, seq, src.HashRule, src.Hash); err != nil {
			return ObservationRef{}, err
		}
	}
	if err := p.attemptTx(ctx, tx, s.NodeID, seq, OutcomeCreated, in.Sources); err != nil {
		return ObservationRef{}, err
	}
	return ObservationRef{Seq: seq, ObservationKey: okey}, tx.Commit(ctx)
}

// reuseTx — 같은 관측 키의 관측이 있으면 적재 시도(reused)를 더하고, s를 그 관측의 스냅샷으로 채운다.
func (p *PgStore) reuseTx(ctx context.Context, tx pgx.Tx, s *Snapshot, in ObservationInput, okey string) (ObservationRef, bool, error) {
	var seq int64
	var snapID string
	err := tx.QueryRow(ctx,
		`SELECT seq, snapshot_id FROM pqcota_observations WHERE org=$1 AND node_id=$2 AND observation_key=$3`,
		p.org, s.NodeID, okey).Scan(&seq, &snapID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ObservationRef{}, false, nil
	}
	if err != nil {
		return ObservationRef{}, false, err
	}
	if err := p.attemptTx(ctx, tx, s.NodeID, seq, OutcomeReused, in.Sources); err != nil {
		return ObservationRef{}, false, err
	}
	snap, err := scanSnapshot(tx.QueryRow(ctx,
		`SELECT `+snapCols+` FROM pqcota_snapshots WHERE org=$1 AND node_id=$2 AND id=$3 ORDER BY seq DESC LIMIT 1`,
		p.org, s.NodeID, snapID))
	if err != nil {
		return ObservationRef{}, false, err
	}
	if snap != nil {
		*s = *snap
	}
	s.Created = false
	return ObservationRef{Seq: seq, Reused: true, ObservationKey: okey}, true, nil
}

func (p *PgStore) attemptTx(ctx context.Context, tx pgx.Tx, node string, seq int64, outcome string, sources []ReceivedSource) error {
	_, err := p.attemptAtTx(ctx, tx, node, seq, outcome, sources, nil)
	return err
}

// attemptAtTx — 적재 시도 하나와 그 받은 꼴들을 쓰고 시도 id를 돌려준다. at이 nil이면 시각은 clock_timestamp()이고,
// 복원은 원래 시각을 넘긴다.
func (p *PgStore) attemptAtTx(ctx context.Context, tx pgx.Tx, node string, seq int64, outcome string, sources []ReceivedSource, at *time.Time) (int64, error) {
	var id int64
	if err := tx.QueryRow(ctx,
		`INSERT INTO pqcota_load_attempts(org,node_id,observation_seq,attempted_at,outcome)
		 VALUES($1,$2,$3,coalesce($5::timestamptz, clock_timestamp()),$4) RETURNING id`,
		p.org, node, seq, outcome, at).Scan(&id); err != nil {
		return 0, err
	}
	// 원천 결과마다, 받은 꼴(서명·검증 사실)마다 한 행이다. receipt_no는 [NormalizeSources]가 정렬한 순서다.
	for _, src := range sources {
		for n, rc := range src.Receipts {
			copies := rc.Copies
			if copies < 1 {
				copies = 1
			}
			if _, err := tx.Exec(ctx,
				`INSERT INTO pqcota_load_attempt_sources(org,attempt_id,hash_rule,result_hash,receipt_no,copies,signature,verification,verify_mode,key_fingerprint)
				 VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,''),$8,$9,NULLIF($10,''))`,
				p.org, id, src.HashRule, src.Hash, n, copies, rc.Signature, rc.Verification, rc.VerifyMode, rc.KeyFingerprint); err != nil {
				return 0, err
			}
		}
	}
	return id, nil
}

// Observations — ObservationLedger. 출처 없이 쓴 옛 행도 함께 낸다(출처 열이 빈 채로).
func (p *PgStore) Observations(nodeID string) ([]Observation, error) {
	return p.observationsWhere(`o.node_id=$2`, nodeID)
}

func (p *PgStore) Observation(seq int64) (*Observation, error) {
	out, err := p.observationsWhere(`o.seq=$2`, seq)
	if err != nil || len(out) == 0 {
		return nil, err
	}
	return &out[0], nil
}

func (p *PgStore) observationsWhere(cond string, arg any) ([]Observation, error) {
	rows, err := p.pool.Query(context.Background(), `
		SELECT o.seq, o.node_id, o.snapshot_id, o.ruleset_ver, o.observed_at,
		       coalesce(o.observation_key,''), coalesce(o.processing_key,''), coalesce(o.reprocess_of,0),
		       (SELECT count(*) FROM pqcota_observation_sources l WHERE l.org=o.org AND l.observation_seq=o.seq),
		       (SELECT min(r.collected_at) FROM pqcota_observation_sources l JOIN pqcota_source_results r
		          ON r.org=l.org AND r.hash_rule=l.hash_rule AND r.result_hash=l.result_hash WHERE l.org=o.org AND l.observation_seq=o.seq),
		       (SELECT max(r.collected_at) FROM pqcota_observation_sources l JOIN pqcota_source_results r
		          ON r.org=l.org AND r.hash_rule=l.hash_rule AND r.result_hash=l.result_hash WHERE l.org=o.org AND l.observation_seq=o.seq),
		       (SELECT count(*) FROM pqcota_load_attempts a WHERE a.org=o.org AND a.observation_seq=o.seq),
		       rs.restored_at, coalesce(rs.original_seq,0)
		FROM pqcota_observations o LEFT JOIN pqcota_observation_restores rs ON rs.org=o.org AND rs.observation_seq=o.seq
		WHERE o.org=$1 AND `+cond+` ORDER BY o.seq`, p.org, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Observation
	for rows.Next() {
		var o Observation
		var lo, hi, restored *time.Time
		if err := rows.Scan(&o.Seq, &o.NodeID, &o.SnapshotID, &o.RulesetVersion, &o.LoadedAt,
			&o.ObservationKey, &o.ProcessingKey, &o.ReprocessOf, &o.Sources, &lo, &hi, &o.Attempts, &restored, &o.OriginalSeq); err != nil {
			return nil, err
		}
		if restored != nil {
			o.RestoredAt = restored.UTC()
		}
		if lo != nil {
			o.CollectedMin = lo.UTC()
		}
		if hi != nil {
			o.CollectedMax = hi.UTC()
		}
		o.LoadedAt = o.LoadedAt.UTC()
		out = append(out, o)
	}
	return out, rows.Err()
}

func (p *PgStore) ObservationSources(seq int64) ([]SourceResult, error) {
	rows, err := p.pool.Query(context.Background(), `
		SELECT r.hash_rule, r.result_hash, r.node_id, coalesce(r.collector_id,''), r.collected_at, r.first_stored_at
		FROM pqcota_observation_sources l JOIN pqcota_source_results r
		  ON r.org=l.org AND r.hash_rule=l.hash_rule AND r.result_hash=l.result_hash
		WHERE l.org=$1 AND l.observation_seq=$2 ORDER BY r.hash_rule, r.result_hash`, p.org, seq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SourceResult
	for rows.Next() {
		var s SourceResult
		var at *time.Time
		if err := rows.Scan(&s.HashRule, &s.Hash, &s.NodeID, &s.CollectorID, &at, &s.StoredAt); err != nil {
			return nil, err
		}
		if at != nil {
			s.CollectedAt = at.UTC()
		}
		s.StoredAt = s.StoredAt.UTC()
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *PgStore) ObservationAttempts(seq int64) ([]LoadAttempt, error) {
	return p.attemptsIn(context.Background(), p.pool, seq, 0, allAttempts)
}

// attemptsIn — 관측 seq의 적재 시도 가운데 id가 [lo, hi]인 것.
func (p *PgStore) attemptsIn(ctx context.Context, q pgq, seq, lo, hi int64) ([]LoadAttempt, error) {
	rows, err := q.Query(ctx, `
		SELECT a.id, a.node_id, a.observation_seq, a.attempted_at, a.outcome,
		       s.hash_rule, s.result_hash, s.copies, coalesce(s.signature,''), s.verification, s.verify_mode, coalesce(s.key_fingerprint,'')
		FROM pqcota_load_attempts a JOIN pqcota_load_attempt_sources s ON s.org=a.org AND s.attempt_id=a.id
		WHERE a.org=$1 AND a.observation_seq=$2 AND a.id BETWEEN $3 AND $4 ORDER BY a.id, s.hash_rule, s.result_hash, s.receipt_no`, p.org, seq, lo, hi)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoadAttempt
	for rows.Next() {
		var a LoadAttempt
		var src ReceivedSource
		var rc Receipt
		if err := rows.Scan(&a.ID, &a.NodeID, &a.ObservationSeq, &a.At, &a.Outcome,
			&src.HashRule, &src.Hash, &rc.Copies, &rc.Signature, &rc.Verification, &rc.VerifyMode, &rc.KeyFingerprint); err != nil {
			return nil, err
		}
		if n := len(out); n > 0 && out[n-1].ID == a.ID {
			last := &out[n-1]
			if m := len(last.Sources); m > 0 && last.Sources[m-1].HashRule == src.HashRule && last.Sources[m-1].Hash == src.Hash {
				last.Sources[m-1].Receipts = append(last.Sources[m-1].Receipts, rc)
				continue
			}
			src.Receipts = []Receipt{rc}
			last.Sources = append(last.Sources, src)
			continue
		}
		a.At = a.At.UTC()
		src.Receipts = []Receipt{rc}
		a.Sources = []ReceivedSource{src}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PgStore) SourceResult(hashRule, hash string) (*SourceResult, error) {
	return p.sourceResult(context.Background(), p.pool, hashRule, hash)
}

// rowQuerier — 풀과 트랜잭션이 함께 만족한다.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func (p *PgStore) sourceResult(ctx context.Context, q rowQuerier, hashRule, hash string) (*SourceResult, error) {
	var s SourceResult
	var at *time.Time
	var rj []byte
	err := q.QueryRow(ctx, `
		SELECT hash_rule, result_hash, node_id, coalesce(collector_id,''), collected_at, first_stored_at, result
		FROM pqcota_source_results WHERE org=$1 AND hash_rule=$2 AND result_hash=$3`, p.org, hashRule, hash).
		Scan(&s.HashRule, &s.Hash, &s.NodeID, &s.CollectorID, &at, &s.StoredAt, &rj)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if at != nil {
		s.CollectedAt = at.UTC()
	}
	s.StoredAt = s.StoredAt.UTC()
	s.Result = &discoveryv1.CollectionResult{}
	if err := protojson.Unmarshal(rj, s.Result); err != nil {
		return nil, err
	}
	return &s, nil
}

// pruneLedgerTx — 보존 정리가 지우는 관측(seqs)의 출처를 함께 정리한다([MemStore.pruneLedgerLocked]와 같은 규칙).
// apply가 거짓이면 세기만 한다. 원천 결과는 지울 관측·시도를 빼고 어디에서도 참조하지 않는 것만 센다·지운다.
func (p *PgStore) pruneLedgerTx(ctx context.Context, tx pgx.Tx, seqs []int64, apply bool) (sources, links, attempts int, err error) {
	if len(seqs) == 0 {
		return 0, 0, 0, nil
	}
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pqcota_observation_sources WHERE org=$1 AND observation_seq = ANY($2)`,
		p.org, seqs).Scan(&links); err != nil {
		return
	}
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM pqcota_load_attempts WHERE org=$1 AND observation_seq = ANY($2)`,
		p.org, seqs).Scan(&attempts); err != nil {
		return
	}
	const orphan = `FROM pqcota_source_results r WHERE r.org=$1
		AND NOT EXISTS (SELECT 1 FROM pqcota_observation_sources l WHERE l.org=r.org AND l.hash_rule=r.hash_rule
		                AND l.result_hash=r.result_hash AND NOT (l.observation_seq = ANY($2)))
		AND NOT EXISTS (SELECT 1 FROM pqcota_load_attempt_sources s JOIN pqcota_load_attempts a ON a.org=s.org AND a.id=s.attempt_id
		                WHERE s.org=r.org AND s.hash_rule=r.hash_rule AND s.result_hash=r.result_hash AND NOT (a.observation_seq = ANY($2)))`
	if err = tx.QueryRow(ctx, `SELECT count(*) `+orphan, p.org, seqs).Scan(&sources); err != nil {
		return
	}
	if !apply {
		return
	}
	for _, q := range []string{
		`DELETE ` + orphan,
		`DELETE FROM pqcota_load_attempt_sources s USING pqcota_load_attempts a
		 WHERE s.org=a.org AND s.attempt_id=a.id AND a.org=$1 AND a.observation_seq = ANY($2)`,
		`DELETE FROM pqcota_load_attempts WHERE org=$1 AND observation_seq = ANY($2)`,
		`DELETE FROM pqcota_observation_sources WHERE org=$1 AND observation_seq = ANY($2)`,
		`UPDATE pqcota_observations SET reprocess_of=NULL WHERE org=$1 AND reprocess_of = ANY($2)`,
		`DELETE FROM pqcota_observation_restores WHERE org=$1 AND observation_seq = ANY($2)`,
	} {
		if _, err = tx.Exec(ctx, q, p.org, seqs); err != nil {
			return
		}
	}
	return
}
