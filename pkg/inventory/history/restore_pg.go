// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package history

import (
	"context"
	"errors"
	"math"
	"reflect"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"
)

// RestoreObservation — ObservationRestorer. 규칙은 [MemStore.RestoreObservation]과 같다(restore.go). 한 트랜잭션이고
// 노드 잠금을 잡는다. 거절하면 아무것도 쓰지 않는다.
func (p *PgStore) RestoreObservation(in RestoreInput) (RestoreRef, error) {
	in = normalizeRestore(in)
	if err := checkRestoreInput(in); err != nil {
		return RestoreRef{}, err
	}
	ctx := context.Background()
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return RestoreRef{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // 커밋한 뒤의 롤백은 아무 일도 하지 않는다
	if err := p.lockNode(ctx, tx, in.NodeID); err != nil {
		return RestoreRef{}, err
	}
	ref, err := p.restoreTx(ctx, tx, in)
	if err != nil {
		return RestoreRef{}, err
	}
	if ref.AlreadyPresent {
		return ref, nil // 쓴 것이 없다
	}
	return ref, tx.Commit(ctx)
}

func (p *PgStore) restoreTx(ctx context.Context, tx pgx.Tx, in RestoreInput) (RestoreRef, error) {
	node := in.NodeID

	// 6 멱등: 노드 조건·순서보다 먼저.
	var (
		seq                       int64
		snapID, ruleset, pkey     string
		skey                      string
		observedAt                time.Time
		origSeq, firstAtt, lastAt *int64
	)
	err := tx.QueryRow(ctx, `
		SELECT o.seq, o.snapshot_id, o.ruleset_ver, o.observed_at, coalesce(o.processing_key,''), coalesce(o.sources_key,''),
		       r.original_seq, r.first_attempt_id, r.last_attempt_id
		FROM pqcota_observations o LEFT JOIN pqcota_observation_restores r ON r.org=o.org AND r.observation_seq=o.seq
		WHERE o.org=$1 AND o.node_id=$2 AND o.observation_key=$3`, p.org, node, in.ObservationKey).
		Scan(&seq, &snapID, &ruleset, &observedAt, &pkey, &skey, &origSeq, &firstAtt, &lastAt)
	switch {
	case err == nil:
		if origSeq == nil {
			return RestoreRef{}, refuse("node %s already has observation %d with this key from a normal load", node, seq)
		}
		have := restoredView{OriginalSeq: *origSeq, ProcessingKey: pkey, SourcesKey: skey, Ruleset: ruleset, SnapID: snapID,
			LoadedAt: micro(observedAt).UnixMicro()}
		links, err := p.linksTx(ctx, tx, seq)
		if err != nil {
			return RestoreRef{}, err
		}
		have.Links = links
		atts, err := p.attemptsIn(ctx, tx, seq, *firstAtt, *lastAt)
		if err != nil {
			return RestoreRef{}, err
		}
		for _, a := range atts {
			have.Attempts = append(have.Attempts, viewAttempt(a.At, a.Outcome, a.Sources))
		}
		if !reflect.DeepEqual(have, viewOfInput(in)) {
			return RestoreRef{}, refuse("node %s already has restored observation %d with this key and different content", node, seq)
		}
		if _, err := p.existingTx(ctx, tx, in); err != nil {
			return RestoreRef{}, err
		}
		return RestoreRef{Seq: seq, AlreadyPresent: true}, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return RestoreRef{}, err
	}

	// 7 노드 조건. 순서·근거·시도 범위는 복원 기록으로 본다(관측이 정리로 지워져도 남는다, 계획 9.3).
	var closedAt *time.Time
	var reason string
	err = tx.QueryRow(ctx, `SELECT closed_at, reason FROM pqcota_restore_closures WHERE org=$1 AND node_id=$2`, p.org, node).Scan(&closedAt, &reason)
	switch {
	case err == nil:
		return RestoreRef{}, refuse("restoring is closed on node %s since %s: %s", node, closedAt.UTC().Format(time.RFC3339), reason)
	case !errors.Is(err, pgx.ErrNoRows):
		return RestoreRef{}, err
	}
	var prunedOrig int64
	err = tx.QueryRow(ctx, `SELECT original_seq FROM pqcota_observation_restores WHERE org=$1 AND node_id=$2 AND observation_key=$3 LIMIT 1`,
		p.org, node, in.ObservationKey).Scan(&prunedOrig)
	switch {
	case err == nil:
		return RestoreRef{}, refuse("observation %d of node %s was restored and later removed by pruning", prunedOrig, node)
	case !errors.Is(err, pgx.ErrNoRows):
		return RestoreRef{}, err
	}
	var normal int64
	var maxRestoredAttempt, lastOriginal int64
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM pqcota_observations o WHERE o.org=$1 AND o.node_id=$2
		AND NOT EXISTS (SELECT 1 FROM pqcota_observation_restores r WHERE r.org=o.org AND r.observation_seq=o.seq)`, p.org, node).Scan(&normal); err != nil {
		return RestoreRef{}, err
	}
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(last_attempt_id),0), coalesce(max(original_seq),0)
		FROM pqcota_observation_restores WHERE org=$1 AND node_id=$2`, p.org, node).Scan(&maxRestoredAttempt, &lastOriginal); err != nil {
		return RestoreRef{}, err
	}
	if normal > 0 {
		return RestoreRef{}, refuse("node %s has observations from normal loads; only a node with restored observations alone can take more", node)
	}
	var later int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(id),0) FROM pqcota_load_attempts WHERE org=$1 AND node_id=$2`, p.org, node).Scan(&later); err != nil {
		return RestoreRef{}, err
	}
	if later > maxRestoredAttempt {
		return RestoreRef{}, refuse("a normal load was recorded on node %s after the restore (attempt %d); no more observations can be restored there", node, later)
	}
	var stray string
	err = tx.QueryRow(ctx, `
		SELECT s.id FROM pqcota_snapshots s WHERE s.org=$1 AND s.node_id=$2 AND NOT EXISTS (
		  SELECT 1 FROM pqcota_observations o JOIN pqcota_observation_restores r ON r.org=o.org AND r.observation_seq=o.seq
		  WHERE o.org=s.org AND o.node_id=s.node_id AND o.snapshot_id=s.id) ORDER BY s.seq LIMIT 1`, p.org, node).Scan(&stray)
	switch {
	case err == nil:
		return RestoreRef{}, refuse("node %s has snapshot %s that no restored observation points to", node, stray)
	case !errors.Is(err, pgx.ErrNoRows):
		return RestoreRef{}, err
	}

	// 8 순서(원래 관측 번호만 본다), 9 되돌림 근거.
	if lastOriginal != 0 && in.OriginalSeq <= lastOriginal {
		return RestoreRef{}, refuse("observation %d comes after observation %d on node %s; restore each node in its original order", in.OriginalSeq, lastOriginal, node)
	}
	if in.FromKey != "" {
		var lastKey string
		err := tx.QueryRow(ctx, `SELECT observation_key FROM pqcota_observation_restores
			WHERE org=$1 AND node_id=$2 ORDER BY original_seq DESC LIMIT 1`, p.org, node).Scan(&lastKey)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return RestoreRef{}, err
		}
		if lastKey != in.FromKey {
			return RestoreRef{}, refuse("the return basis is not the observation restored just before on node %s", node)
		}
	}

	// 10 정리 기록.
	var before bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pqcota_retention_events WHERE org=$1 AND node_id=$2 AND pruned_upto >= $3)`,
		p.org, node, in.LoadedAt).Scan(&before); err != nil {
		return RestoreRef{}, err
	}
	if before && !in.AllowBeforeRetention {
		return RestoreRef{}, refuse("observation %d of node %s is older than a retention cut; allow it explicitly to restore it", in.OriginalSeq, node)
	}

	// 11 재처리 관계.
	var reprocessOf *int64
	if in.ReprocessOfKey != "" {
		var first int64
		var firstKey string
		err := tx.QueryRow(ctx, `
			SELECT seq, coalesce(observation_key,'') FROM pqcota_observations
			WHERE org=$1 AND node_id=$2 AND sources_key=$3 AND processing_key<>$4 ORDER BY seq LIMIT 1`,
			p.org, node, in.SourcesKey, in.ProcessingKey).Scan(&first, &firstKey)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return RestoreRef{}, err
		}
		if err != nil || firstKey != in.ReprocessOfKey {
			return RestoreRef{}, refuse("the reprocessing relation does not match the earliest observation of the same sources under other conditions")
		}
		reprocessOf = &first
	}

	// 12 이미 있는 원천 결과와 스냅샷.
	snapExists, err := p.existingTx(ctx, tx, in)
	if err != nil {
		return RestoreRef{}, err
	}

	// 쓰기 — 시각은 모두 받은 원래 값이다.
	for _, src := range in.Sources {
		rj, err := protojson.Marshal(src.Result)
		if err != nil {
			return RestoreRef{}, err
		}
		var at *time.Time
		if !src.CollectedAt.IsZero() {
			t := src.CollectedAt
			at = &t
		}
		if _, err := tx.Exec(ctx,
			`INSERT INTO pqcota_source_results(org,hash_rule,result_hash,node_id,collector_id,collected_at,result,first_stored_at)
			 VALUES($1,$2,$3,$4,NULLIF($5,''),$6,$7,$8) ON CONFLICT (org,hash_rule,result_hash) DO NOTHING`,
			p.org, src.HashRule, src.Hash, src.NodeID, src.CollectorID, at, rj, src.StoredAt); err != nil {
			return RestoreRef{}, err
		}
	}
	if !snapExists {
		s := *in.Snapshot
		fj, err := marshalFindings(s.Findings)
		if err != nil {
			return RestoreRef{}, err
		}
		var cj []byte
		if s.Completeness != nil {
			if cj, err = protojson.Marshal(s.Completeness); err != nil {
				return RestoreRef{}, err
			}
		}
		ej, err := marshalEdges(s.Edges)
		if err != nil {
			return RestoreRef{}, err
		}
		at := s.CreatedAt
		if err := p.insertSnapshotTx(ctx, tx, &s, fj, cj, ej, ContentHash(&s), in.ContentHashV1, in.ContentHashV2, &at); err != nil {
			return RestoreRef{}, err
		}
	}
	if err := tx.QueryRow(ctx,
		`INSERT INTO pqcota_observations(org,node_id,snapshot_id,ruleset_ver,observed_at,observation_key,processing_key,sources_key,reprocess_of)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING seq`,
		p.org, node, in.Snapshot.ID, in.RulesetVersion, in.LoadedAt, in.ObservationKey, in.ProcessingKey, in.SourcesKey, reprocessOf).Scan(&seq); err != nil {
		return RestoreRef{}, err
	}
	for _, src := range in.Sources {
		if _, err := tx.Exec(ctx,
			`INSERT INTO pqcota_observation_sources(org,observation_seq,hash_rule,result_hash) VALUES($1,$2,$3,$4)`,
			p.org, seq, src.HashRule, src.Hash); err != nil {
			return RestoreRef{}, err
		}
	}
	var first, last int64
	for i, a := range in.Attempts {
		at := a.At
		id, err := p.attemptAtTx(ctx, tx, node, seq, a.Outcome, a.Sources, &at)
		if err != nil {
			return RestoreRef{}, err
		}
		if i == 0 {
			first = id
		}
		last = id
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO pqcota_observation_restores(org,observation_seq,node_id,observation_key,original_seq,first_attempt_id,last_attempt_id,restored_at,before_retention)
		 VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp(),$8)`,
		p.org, seq, node, in.ObservationKey, in.OriginalSeq, first, last, before); err != nil {
		return RestoreRef{}, err
	}
	return RestoreRef{Seq: seq}, nil
}

// existingTx — 이미 있는 원천 결과·스냅샷이 복원하려는 것과 같은지 본다(계획 3.3의 12). 스냅샷이 이미 있으면 참.
func (p *PgStore) existingTx(ctx context.Context, tx pgx.Tx, in RestoreInput) (bool, error) {
	for _, s := range in.Sources {
		have, err := p.sourceResult(ctx, tx, s.HashRule, s.Hash)
		if err != nil {
			return false, err
		}
		if have != nil && !sameStoredSource(have, s) {
			return false, refuse("source result %s:%s is already stored with other content or times", s.HashRule, s.Hash)
		}
	}
	var node, ruleset, hashV1, hashV2 string
	var created time.Time
	err := tx.QueryRow(ctx, `SELECT node_id, ruleset_ver, coalesce(content_hash_v1,''), coalesce(content_hash_v2,''), created_at FROM pqcota_snapshots
		WHERE org=$1 AND id=$2 ORDER BY seq LIMIT 1`, p.org, in.Snapshot.ID).Scan(&node, &ruleset, &hashV1, &hashV2, &created)
	switch {
	case err == nil:
		if node != in.NodeID || hashV1 != in.ContentHashV1 || hashV2 != in.ContentHashV2 || ruleset != in.RulesetVersion || !micro(created).Equal(in.Snapshot.CreatedAt) {
			return false, refuse("snapshot %s is already stored with other content, node or creation time", in.Snapshot.ID)
		}
		return true, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return false, err
	}
	// 원래 저장소가 접었을 스냅샷이 이미 있으면 거절한다. 접는 기준은 그 행을 쓴 판의 것이다([RestoreInput.ContentHashV2]).
	col, digest := "content_hash_v1", in.ContentHashV1
	if in.ContentHashV2 != "" {
		col, digest = "content_hash_v2", in.ContentHashV2
	}
	var prev string
	err = tx.QueryRow(ctx, `SELECT id FROM pqcota_snapshots WHERE org=$1 AND node_id=$2 AND ruleset_ver=$3 AND `+col+`=$4
		ORDER BY seq DESC LIMIT 1`, p.org, in.NodeID, in.RulesetVersion, digest).Scan(&prev)
	switch {
	case err == nil:
		return false, refuse("node %s already has snapshot %s with the same content; the record says %s", in.NodeID, prev, in.Snapshot.ID)
	case !errors.Is(err, pgx.ErrNoRows):
		return false, err
	}
	return false, nil
}

func (p *PgStore) linksTx(ctx context.Context, tx pgx.Tx, seq int64) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT hash_rule, result_hash FROM pqcota_observation_sources
		WHERE org=$1 AND observation_seq=$2 ORDER BY hash_rule, result_hash`, p.org, seq)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var r, h string
		if err := rows.Scan(&r, &h); err != nil {
			return nil, err
		}
		out = append(out, r+"\x00"+h)
	}
	return out, rows.Err()
}

// allAttempts — attemptsIn의 범위 전체.
const allAttempts = math.MaxInt64

// RestoreState — ObservationRestorer.
func (p *PgStore) RestoreState(nodeID string) (RestoreState, error) {
	ctx := context.Background()
	rows, err := p.pool.Query(ctx, `
		SELECT r.observation_seq, r.observation_key, r.original_seq, r.first_attempt_id, r.last_attempt_id, r.restored_at, r.before_retention,
		       NOT EXISTS (SELECT 1 FROM pqcota_observations o WHERE o.org=r.org AND o.seq=r.observation_seq)
		FROM pqcota_observation_restores r WHERE r.org=$1 AND r.node_id=$2 ORDER BY r.original_seq`, p.org, nodeID)
	if err != nil {
		return RestoreState{}, err
	}
	defer rows.Close()
	var st RestoreState
	for rows.Next() {
		var r RestoreRecord
		if err := rows.Scan(&r.ObservationSeq, &r.ObservationKey, &r.OriginalSeq, &r.FirstAttemptID, &r.LastAttemptID,
			&r.RestoredAt, &r.BeforeRetention, &r.Pruned); err != nil {
			return RestoreState{}, err
		}
		r.RestoredAt = r.RestoredAt.UTC()
		st.Records = append(st.Records, r)
	}
	if err := rows.Err(); err != nil {
		return RestoreState{}, err
	}
	err = p.pool.QueryRow(ctx, `SELECT closed_at, reason FROM pqcota_restore_closures WHERE org=$1 AND node_id=$2`, p.org, nodeID).
		Scan(&st.ClosedAt, &st.ClosedReason)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return RestoreState{}, err
	}
	st.ClosedAt = st.ClosedAt.UTC()
	if st.ClosedReason == "" {
		st.ClosedAt = time.Time{}
	}
	return st, nil
}

// closeRestoresTx — 정리가 지울 관측(seqs) 가운데 보통 적재의 흔적이 있고 그 노드에 복원 기록이 있으면 노드를 닫는다
// ([MemStore.closeRestoresLocked]와 같은 규칙). 흔적 = 복원 기록이 없는 관측, 또는 복원한 시도 범위 밖의 적재 시도.
func (p *PgStore) closeRestoresTx(ctx context.Context, tx pgx.Tx, node string, seqs []int64) error {
	if len(seqs) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO pqcota_restore_closures(org,node_id,closed_at,reason)
		SELECT $1, $2, clock_timestamp(), $4
		WHERE EXISTS (SELECT 1 FROM pqcota_observation_restores WHERE org=$1 AND node_id=$2)
		  AND (EXISTS (SELECT 1 FROM pqcota_observations o WHERE o.org=$1 AND o.seq = ANY($3)
		               AND NOT EXISTS (SELECT 1 FROM pqcota_observation_restores r WHERE r.org=o.org AND r.observation_seq=o.seq))
		    OR EXISTS (SELECT 1 FROM pqcota_load_attempts a WHERE a.org=$1 AND a.observation_seq = ANY($3)
		               AND NOT EXISTS (SELECT 1 FROM pqcota_observation_restores r WHERE r.org=a.org AND r.observation_seq=a.observation_seq
		                               AND a.id BETWEEN r.first_attempt_id AND r.last_attempt_id)))
		ON CONFLICT (org,node_id) DO NOTHING`, p.org, node, seqs, closeReasonPruned)
	return err
}
