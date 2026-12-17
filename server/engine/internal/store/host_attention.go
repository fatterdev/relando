package store

// Per-host attention state for durable operator notifications (O7).
//
// rm.host_attention remembers the previous projected Fleet state and the set of
// notification attention kinds for one host. The per-host paths (GET
// /hosts/{id}/due and PUT /hosts/{id}/state) compare their current projection
// with this row and notify only about kinds that just became attentive (D8).
//
// The table is optional at runtime, like the collection transition state: a
// database without migration 023 degrades notification generation to disabled
// (ErrHostAttentionUnavailable), and /due plus state reporting keep working.
// It is not execution state and never gates a plan or a job.
//
// Write budget: the steady per-host path performs one SELECT (GetHostAttention)
// and no write. PutHostAttention is called only when the projected state or the
// attention set changed, and its compare-and-set makes a concurrent or stale
// observation a no-op instead of a lost update.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrHostAttentionUnavailable reports that rm.host_attention is missing
// (SQLSTATE 42P01, for example after a rollback before migration 023). It is a
// degradation, not a request failure: notification generation stops and the
// per-host path continues.
var ErrHostAttentionUnavailable = errors.New("host attention state unavailable")

// HostAttention is one host's persisted attention projection. Exists is false
// for a host the Engine has never observed through a per-host path; the first
// observation then has an empty previous set and may notify a current
// condition.
type HostAttention struct {
	HostID    string
	State     string
	Attention []string
	Exists    bool
}

// normalizeAttention sorts and de-duplicates the set so JSONB equality is a set
// comparison. Unknown kinds are preserved on purpose: a downgrade must not drop
// a row that a newer Engine wrote, or the next upgrade would re-notify a
// condition that never cleared.
func normalizeAttention(kinds []string) []string {
	if len(kinds) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(kinds))
	out := make([]string, 0, len(kinds))
	for _, kind := range kinds {
		if kind == "" {
			continue
		}
		if _, ok := seen[kind]; ok {
			continue
		}
		seen[kind] = struct{}{}
		out = append(out, kind)
	}
	sort.Strings(out)
	return out
}

func validateHostAttention(hostID string) error {
	if hostID == "" {
		return fmt.Errorf("host attention: hostId required (fail-closed)")
	}
	return nil
}

var hostAttentionTableMissingLog sync.Once

// GetHostAttention reads one host's previous attention projection. A missing
// row is not an error: it is the first observation (Exists=false).
func (db *DB) GetHostAttention(ctx context.Context, hostID string) (HostAttention, error) {
	if err := validateHostAttention(hostID); err != nil {
		return HostAttention{}, err
	}
	var (
		state string
		raw   []byte
	)
	err := db.Pool.QueryRow(ctx, `
		SELECT state, attention FROM rm.host_attention WHERE host_id = $1`, hostID).
		Scan(&state, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return HostAttention{HostID: hostID, Attention: []string{}}, nil
	}
	if err != nil {
		if isUndefinedTable(err) {
			hostAttentionTableMissingLog.Do(func() {
				log.Printf("rm.host_attention is missing (SQLSTATE 42P01); operator notification generation is disabled until migration 023 is applied")
			})
			return HostAttention{}, ErrHostAttentionUnavailable
		}
		return HostAttention{}, err
	}
	var attention []string
	if err := json.Unmarshal(raw, &attention); err != nil {
		return HostAttention{}, fmt.Errorf("host attention: decode attention for %s: %w", hostID, err)
	}
	return HostAttention{
		HostID: hostID, State: state, Attention: normalizeAttention(attention), Exists: true,
	}, nil
}

// PutHostAttention persists a new attention projection when it differs from the
// caller's previous read. It reports whether this call wrote.
//
// The compare-and-set on (state, attention) plus the monotonic `updated_at`
// guard make concurrent writers benign: two /due evaluations that read the same
// previous row cannot both consume a transition, and a stale evaluation cannot
// overwrite a newer one. The caller has already inserted the notifications for
// the newly attentive kinds, so a lost CAS only means the notification dedupe
// index absorbs the repeat on the next tick.
func (db *DB) PutHostAttention(ctx context.Context, prev, next HostAttention, at time.Time) (bool, error) {
	if err := validateHostAttention(next.HostID); err != nil {
		return false, err
	}
	if next.State == "" {
		return false, fmt.Errorf("host attention: state required (fail-closed)")
	}
	if at.IsZero() {
		return false, fmt.Errorf("host attention: observation time required (fail-closed)")
	}
	at = at.UTC()
	next.Attention = normalizeAttention(next.Attention)
	prev.Attention = normalizeAttention(prev.Attention)
	encoded, err := json.Marshal(next.Attention)
	if err != nil {
		return false, fmt.Errorf("host attention: encode attention: %w", err)
	}
	prevEncoded, err := json.Marshal(prev.Attention)
	if err != nil {
		return false, fmt.Errorf("host attention: encode previous attention: %w", err)
	}

	var tag string
	if !prev.Exists {
		err = db.Pool.QueryRow(ctx, `
			INSERT INTO rm.host_attention (host_id, state, attention, updated_at)
			VALUES ($1, $2, $3::jsonb, $4)
			ON CONFLICT (host_id) DO NOTHING
			RETURNING host_id`,
			next.HostID, next.State, encoded, at).Scan(&tag)
		if errors.Is(err, pgx.ErrNoRows) {
			// Another writer inserted first; its row is the new previous state.
			return false, nil
		}
	} else {
		err = db.Pool.QueryRow(ctx, `
			UPDATE rm.host_attention
			SET state = $2, attention = $3::jsonb, updated_at = $4
			WHERE host_id = $1 AND state = $5 AND attention = $6::jsonb
			  AND updated_at <= $4
			  AND (state IS DISTINCT FROM $2 OR attention IS DISTINCT FROM $3::jsonb)
			RETURNING host_id`,
			next.HostID, next.State, encoded, at, prev.State, prevEncoded).Scan(&tag)
		if errors.Is(err, pgx.ErrNoRows) {
			// A concurrent writer moved the row, or this observation is older
			// than the persisted one: leave the newer projection alone.
			return false, nil
		}
	}
	if err != nil {
		if isUndefinedTable(err) {
			hostAttentionTableMissingLog.Do(func() {
				log.Printf("rm.host_attention is missing (SQLSTATE 42P01); operator notification generation is disabled until migration 023 is applied")
			})
			return false, ErrHostAttentionUnavailable
		}
		return false, err
	}
	return true, nil
}
