package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"bunker.local/node/internal/records"
	"bunker.local/node/internal/release"
	"bunker.local/node/internal/storage/statedb"
)

const maxReleaseEvents = 16

func checkReleaseHistory(ctx context.Context, db *sql.DB) error {
	ddl, err := migrationTable("00023_release_history.sql", "release_event")
	if err != nil {
		return err
	}
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM main.sqlite_schema
		WHERE name='release_event' AND type='table' AND rootpage>0 AND sql=?)`, ddl).Scan(&ok); err != nil {
		return fmt.Errorf("check release history schema: %w", err)
	}
	if !ok {
		return ErrState
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) <= ? FROM release_event", maxReleaseEvents).Scan(&ok); err != nil {
		return fmt.Errorf("check release history size: %w", err)
	}
	if !ok {
		return ErrState
	}
	return nil
}

// Persistent SQLite triggers are forbidden by both checkpoint and stopped
// provider checks. Record only actual head changes in the same transaction.
// The caller still verifies the exact resulting pin, including on a retry.
func recordReleaseChange(ctx context.Context, q *statedb.Queries, p release.Pin, kind string, changed int64, cause error) error {
	if cause != nil || changed == 0 {
		return cause
	}
	if changed != 1 {
		return ErrState
	}
	// Pre-v23 migration sources hold only a head. Boot verifies the exact
	// table on every v23+ profile before any local release decision.
	enabled, err := q.ReleaseEventsEnabled(ctx)
	if err != nil {
		return fmt.Errorf("check release history availability: %w", err)
	}
	if enabled == 0 {
		return nil
	}
	n, err := q.AppendReleaseEvent(ctx, statedb.AppendReleaseEventParams{
		Network: p.Network, Agent: p.Agent[:], Generation: int64(p.Generation), Digest: p.Digest[:], Kind: kind,
	})
	if err != nil {
		return fmt.Errorf("record release change: %w", err)
	}
	if n != 1 {
		return ErrState
	}
	if err := q.TrimReleaseEvents(ctx); err != nil {
		return fmt.Errorf("trim release history: %w", err)
	}
	return nil
}

// ReleaseHistory reads all metadata in one SQLite snapshot. Limit both the
// number of rows and the size of each field even if a damaged database lost
// its constraints. The count survives eviction of older changes.
func (s *Store) ReleaseHistory(ctx context.Context) (ReleaseHistory, error) {
	if s == nil || s.db == nil {
		return ReleaseHistory{}, ErrState
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, `WITH recent AS (
		SELECT * FROM release_event ORDER BY sequence DESC LIMIT ?
	)
	SELECT tally.agents, COALESCE(e.sequence,0),
	       substr(CAST(e.network AS BLOB),1,64), substr(e.agent,1,33),
	       COALESCE(e.generation,0), substr(e.digest,1,33), substr(CAST(e.kind AS BLOB),1,10),
	       COALESCE(h.generation=e.generation AND h.digest=e.digest AND h.revoked IN (0,1)
	         AND (h.activation IS NULL OR (length(h.activation)=32 AND h.activation<>zeroblob(32) AND h.activation<>h.digest)) AND
	         CASE WHEN h.revoked=1 THEN e.kind='revoked'
	              WHEN h.activation IS NOT NULL THEN e.kind='activated'
	              ELSE e.kind IN ('approved','imported') END,0)
	FROM (SELECT count(*) AS agents FROM release_head) AS tally
	LEFT JOIN recent e ON TRUE
	LEFT JOIN release_head h ON h.network=e.network AND h.agent=e.agent
	ORDER BY e.sequence DESC`, maxReleaseEvents+1)
	if err != nil {
		return ReleaseHistory{}, fmt.Errorf("read local release history: %w", err)
	}
	defer rows.Close()
	var out ReleaseHistory
	type scope struct {
		network string
		agent   [32]byte
	}
	newer := make(map[scope]ReleaseEvent)
	var last int64
	for rows.Next() {
		var seq, generation int64
		var agent, digest, network, kind []byte
		var current bool
		if err := rows.Scan(&out.Agents, &seq, &network, &agent, &generation, &digest, &kind, &current); err != nil {
			return ReleaseHistory{}, fmt.Errorf("read local release metadata: %w", err)
		}
		if seq == 0 && out.Agents == 0 && network == nil {
			continue
		}
		if seq <= 0 || last != 0 && seq != last-1 || generation <= 0 || len(agent) != 32 || len(digest) != 32 ||
			len(network) > 63 || !records.ValidNetwork(string(network)) || len(out.Entries) >= maxReleaseEvents {
			return ReleaseHistory{}, ErrState
		}
		event := ReleaseEvent{string(network), [32]byte(agent), uint64(generation), [32]byte(digest), string(kind)}
		if event.Agent == [32]byte{} || event.Digest == [32]byte{} {
			return ReleaseHistory{}, ErrState
		}
		switch event.Kind {
		case "approved", "activated", "revoked", "imported":
		default:
			return ReleaseHistory{}, ErrState
		}
		id := scope{event.Network, event.Agent}
		if next, ok := newer[id]; ok {
			if !next.follows(event) {
				return ReleaseHistory{}, ErrState
			}
		} else if !current {
			return ReleaseHistory{}, ErrState
		}
		last, newer[id] = seq, event
		out.Entries = append(out.Entries, event)
	}
	if err := rows.Err(); err != nil {
		return ReleaseHistory{}, fmt.Errorf("iterate local release history: %w", err)
	}
	if len(newer) > int(out.Agents) ||
		len(out.Entries) < maxReleaseEvents && (len(newer) != int(out.Agents) || last > 1) {
		return ReleaseHistory{}, ErrState
	}
	if err := ctx.Err(); err != nil {
		return ReleaseHistory{}, err
	}
	return out, nil
}

func (next ReleaseEvent) follows(prior ReleaseEvent) bool {
	if next.Generation == prior.Generation+1 {
		return next.Kind == "approved" && next.Digest != prior.Digest
	}
	if next.Generation != prior.Generation || next.Digest != prior.Digest {
		return false
	}
	return ((prior.Kind == "approved" || prior.Kind == "imported") && (next.Kind == "activated" || next.Kind == "revoked")) ||
		prior.Kind == "activated" && next.Kind == "revoked"
}
