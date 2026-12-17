// Package store is the Agent SQLite store (P15): journal, plan cache, queue, lease.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps the local SQLite database beside the Agent process.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) the Agent database at path and migrates schema.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	const ddl = `
CREATE TABLE IF NOT EXISTS journal (
  dim TEXT PRIMARY KEY NOT NULL,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS journal_entries (
  entry_id TEXT NOT NULL,
  rev INTEGER NOT NULL DEFAULT 0,
  content_hash TEXT NOT NULL DEFAULT '',
  applied_at TEXT NOT NULL,
  PRIMARY KEY (entry_id, rev)
);
CREATE TABLE IF NOT EXISTS plan_cache (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  plan_json TEXT NOT NULL,
  plan_digest TEXT NOT NULL DEFAULT '',
  needs_confirm INTEGER NOT NULL DEFAULT 0,
  confirmed INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS install_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  entry_id TEXT NOT NULL,
  family TEXT NOT NULL DEFAULT '',
  start_mode TEXT NOT NULL DEFAULT 'unattended',
  executor TEXT NOT NULL DEFAULT 'exec.statement_batch',
  executor_rev INTEGER NOT NULL DEFAULT 1,
  advances_json TEXT NOT NULL DEFAULT '{}',
  params_json TEXT NOT NULL DEFAULT '{}',
  state TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lease (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  held INTEGER NOT NULL DEFAULT 0,
  holder TEXT NOT NULL DEFAULT '',
  acquired_at TEXT,
  expires_at TEXT
);
CREATE TABLE IF NOT EXISTS observed_cache (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  state_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reboot_checkpoint (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  pending INTEGER NOT NULL DEFAULT 0,
  entry_id TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS probe_observations (
  parameter_id TEXT NOT NULL,
  endpoint_id TEXT NOT NULL DEFAULT '',
  schema_version INTEGER NOT NULL,
  value_json TEXT NOT NULL,
  observed_at TEXT NOT NULL,
  provider_ref TEXT NOT NULL DEFAULT '',
  provider_content_hash TEXT NOT NULL DEFAULT '',
  signing_key_id TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (parameter_id, endpoint_id)
);
CREATE TABLE IF NOT EXISTS vocabulary_revision (
  digest TEXT PRIMARY KEY,
  document_json TEXT NOT NULL,
  signature_json TEXT NOT NULL,
  signing_key_id TEXT NOT NULL DEFAULT '',
  verified_at TEXT NOT NULL,
  source TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS vocabulary_revision_verified_at_idx
  ON vocabulary_revision (verified_at DESC);
INSERT OR IGNORE INTO lease (id, held, holder) VALUES (1, 0, '');
INSERT OR IGNORE INTO reboot_checkpoint (id, pending, entry_id, updated_at) VALUES (1, 0, '', '');
`
	if _, err := s.db.Exec(ddl); err != nil {
		return err
	}
	// Additive columns for older agent.db files.
	for _, q := range []string{
		`ALTER TABLE install_queue ADD COLUMN executor_rev INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE install_queue ADD COLUMN params_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE plan_cache ADD COLUMN plan_digest TEXT NOT NULL DEFAULT ''`,
	} {
		_, _ = s.db.Exec(q) // ignore "duplicate column" on fresh DBs
	}
	return nil
}

// JournalMap returns applied journal dimensions as a map suitable for matcher DimMap.
func (s *Store) JournalMap(ctx context.Context) (map[string]any, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT dim, value_json FROM journal`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]any{}
	for rows.Next() {
		var dim, raw string
		if err := rows.Scan(&dim, &raw); err != nil {
			return nil, err
		}
		var v any
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return nil, fmt.Errorf("journal %s: %w", dim, err)
		}
		out[dim] = v
	}
	return out, rows.Err()
}

// SetJournalDim sets one journal dimension (e.g. sql.shared advanced after a step).
func (s *Store) SetJournalDim(ctx context.Context, dim string, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO journal (dim, value_json, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(dim) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at`,
		dim, string(b), now)
	return err
}

// MergeJournal writes all dims from m into the journal table.
func (s *Store) MergeJournal(ctx context.Context, m map[string]any) error {
	for k, v := range m {
		if err := s.SetJournalDim(ctx, k, v); err != nil {
			return err
		}
	}
	return nil
}

// AppliedEntry records a completed CatalogEntry revision in the local SQLite journal.
type AppliedEntry struct {
	EntryID     string `json:"entryId"`
	Rev         int    `json:"rev"`
	ContentHash string `json:"contentHash,omitempty"`
	AppliedAt   string `json:"appliedAt,omitempty"`
	Source      string `json:"source,omitempty"`
}

// RecordAppliedEntry persists entry_id@rev into journal_entries and updates journal["entryApplied"]
// as a deterministic string slice so entryApplied predicates match multi-entry history.
func (s *Store) RecordAppliedEntry(ctx context.Context, entryID string, rev int, contentHash string) error {
	if entryID == "" {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO journal_entries (entry_id, rev, content_hash, applied_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(entry_id, rev) DO UPDATE SET
			content_hash = CASE WHEN excluded.content_hash <> '' THEN excluded.content_hash ELSE journal_entries.content_hash END,
			applied_at = excluded.applied_at`,
		entryID, rev, contentHash, now); err != nil {
		return err
	}
	entries, err := s.ListAppliedEntries(ctx)
	if err != nil {
		return err
	}
	set := map[string]struct{}{}
	for _, e := range entries {
		set[e.EntryID] = struct{}{}
		set[fmt.Sprintf("%s@%d", e.EntryID, e.Rev)] = struct{}{}
	}
	list := make([]string, 0, len(set))
	for k := range set {
		list = append(list, k)
	}
	sort.Strings(list)
	return s.SetJournalDim(ctx, "entryApplied", list)
}

// ListAppliedEntries returns all entries recorded in journal_entries.
func (s *Store) ListAppliedEntries(ctx context.Context) ([]AppliedEntry, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT entry_id, rev, content_hash, applied_at FROM journal_entries ORDER BY applied_at ASC, entry_id ASC, rev ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AppliedEntry
	for rows.Next() {
		var e AppliedEntry
		if err := rows.Scan(&e.EntryID, &e.Rev, &e.ContentHash, &e.AppliedAt); err != nil {
			return nil, err
		}
		e.Source = "agent"
		out = append(out, e)
	}
	return out, rows.Err()
}

// PlanCache is the last local/Engine-reconciled plan snapshot.
type PlanCache struct {
	PlanJSON     json.RawMessage
	PlanDigest   string
	NeedsConfirm bool
	Confirmed    bool
	UpdatedAt    time.Time
}

// SavePlan caches the current plan and confirm flags.
func (s *Store) SavePlan(ctx context.Context, planJSON []byte, needsConfirm, confirmed bool) error {
	return s.SavePlanWithDigest(ctx, planJSON, "", needsConfirm, confirmed)
}

// SavePlanWithDigest caches the current plan bound to its canonical planDigest.
func (s *Store) SavePlanWithDigest(ctx context.Context, planJSON []byte, planDigest string, needsConfirm, confirmed bool) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	nc, c := 0, 0
	if needsConfirm {
		nc = 1
	}
	if confirmed {
		c = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO plan_cache (id, plan_json, plan_digest, needs_confirm, confirmed, updated_at) VALUES (1, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET plan_json=excluded.plan_json, plan_digest=excluded.plan_digest,
		   needs_confirm=excluded.needs_confirm, confirmed=excluded.confirmed, updated_at=excluded.updated_at`,
		string(planJSON), planDigest, nc, c, now)
	return err
}

// GetPlan returns the cached plan, or nil if none.
func (s *Store) GetPlan(ctx context.Context) (*PlanCache, error) {
	var raw, digest string
	var nc, c int
	var updated string
	err := s.db.QueryRowContext(ctx,
		`SELECT plan_json, plan_digest, needs_confirm, confirmed, updated_at FROM plan_cache WHERE id=1`).
		Scan(&raw, &digest, &nc, &c, &updated)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, _ := time.Parse(time.RFC3339Nano, updated)
	return &PlanCache{
		PlanJSON:     json.RawMessage(raw),
		PlanDigest:   digest,
		NeedsConfirm: nc == 1,
		Confirmed:    c == 1,
		UpdatedAt:    t,
	}, nil
}

// SetPlanConfirmed flips the local plan confirm bit (P14).
func (s *Store) SetPlanConfirmed(ctx context.Context, confirmed bool) error {
	c := 0
	if confirmed {
		c = 1
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`UPDATE plan_cache SET confirmed=?, updated_at=? WHERE id=1`, c, now)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("no plan_cache row to confirm")
	}
	return nil
}

// QueueItem is one install-slot candidate (P6–P8).
type QueueItem struct {
	ID           int64
	EntryID      string
	Family       string
	StartMode    string
	Executor     string
	ExecutorRev  int
	AdvancesJSON json.RawMessage
	ParamsJSON   json.RawMessage
	State        string
}

// Enqueue adds an entry to the install queue in pending-confirm or queued.
func (s *Store) Enqueue(ctx context.Context, item QueueItem) (int64, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	adv := string(item.AdvancesJSON)
	if adv == "" {
		adv = "{}"
	}
	params := string(item.ParamsJSON)
	if params == "" {
		params = "{}"
	}
	rev := item.ExecutorRev
	if rev == 0 {
		rev = 1
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO install_queue (entry_id, family, start_mode, executor, executor_rev, advances_json, params_json, state, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.EntryID, item.Family, item.StartMode, item.Executor, rev, adv, params, item.State, now, now)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListQueue returns queue rows optionally filtered by state.
func (s *Store) ListQueue(ctx context.Context, state string) ([]QueueItem, error) {
	var rows *sql.Rows
	var err error
	if state == "" {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, entry_id, family, start_mode, executor, executor_rev, advances_json, params_json, state FROM install_queue ORDER BY id`)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, entry_id, family, start_mode, executor, executor_rev, advances_json, params_json, state FROM install_queue WHERE state=? ORDER BY id`, state)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueueItem
	for rows.Next() {
		var q QueueItem
		var adv, params string
		if err := rows.Scan(&q.ID, &q.EntryID, &q.Family, &q.StartMode, &q.Executor, &q.ExecutorRev, &adv, &params, &q.State); err != nil {
			return nil, err
		}
		q.AdvancesJSON = json.RawMessage(adv)
		q.ParamsJSON = json.RawMessage(params)
		out = append(out, q)
	}
	return out, rows.Err()
}

// SetQueueState updates one queue row.
func (s *Store) SetQueueState(ctx context.Context, id int64, state string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`UPDATE install_queue SET state=?, updated_at=? WHERE id=?`, state, now, id)
	return err
}

// ClearQueue removes all queue rows (lab reset / new plan).
func (s *Store) ClearQueue(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM install_queue`)
	return err
}

// TryAcquireLease acquires the single install slot (P6). Returns false if held.
func (s *Store) TryAcquireLease(ctx context.Context, holder string, ttl time.Duration) (bool, error) {
	now := time.Now().UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var held int
	var expires sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT held, expires_at FROM lease WHERE id=1`).Scan(&held, &expires); err != nil {
		return false, err
	}
	if held == 1 && expires.Valid {
		if t, err := time.Parse(time.RFC3339Nano, expires.String); err == nil && t.After(now) {
			return false, nil
		}
	}
	exp := now.Add(ttl).Format(time.RFC3339Nano)
	_, err = tx.ExecContext(ctx,
		`UPDATE lease SET held=1, holder=?, acquired_at=?, expires_at=? WHERE id=1`,
		holder, now.Format(time.RFC3339Nano), exp)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ReleaseLease frees the install slot.
func (s *Store) ReleaseLease(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE lease SET held=0, holder='', acquired_at=NULL, expires_at=NULL WHERE id=1`)
	return err
}

// LeaseHeld reports whether the install slot is currently held (and not expired).
func (s *Store) LeaseHeld(ctx context.Context) (bool, error) {
	var held int
	var expires sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT held, expires_at FROM lease WHERE id=1`).Scan(&held, &expires)
	if err != nil {
		return false, err
	}
	if held != 1 {
		return false, nil
	}
	if !expires.Valid {
		return true, nil
	}
	t, err := time.Parse(time.RFC3339Nano, expires.String)
	if err != nil {
		return true, nil
	}
	return t.After(time.Now().UTC()), nil
}

// SaveObserved caches the last ObservedState JSON blob.
func (s *Store) SaveObserved(ctx context.Context, stateJSON []byte) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO observed_cache (id, state_json, updated_at) VALUES (1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET state_json=excluded.state_json, updated_at=excluded.updated_at`,
		string(stateJSON), now)
	return err
}

// SetRebootCheckpoint records that entryID needs a process/reboot resume (P2.1.6).
func (s *Store) SetRebootCheckpoint(ctx context.Context, entryID string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO reboot_checkpoint (id, pending, entry_id, updated_at) VALUES (1, 1, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET pending=1, entry_id=excluded.entry_id, updated_at=excluded.updated_at`,
		entryID, now)
	return err
}

// ClearRebootCheckpoint clears the reboot resume flag after the checkpoint step finishes.
func (s *Store) ClearRebootCheckpoint(ctx context.Context) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx,
		`UPDATE reboot_checkpoint SET pending=0, entry_id='', updated_at=? WHERE id=1`, now)
	return err
}

// GetRebootCheckpoint returns (pending, entryID).
func (s *Store) GetRebootCheckpoint(ctx context.Context) (bool, string, error) {
	var pending int
	var entryID string
	err := s.db.QueryRowContext(ctx,
		`SELECT pending, entry_id FROM reboot_checkpoint WHERE id=1`).Scan(&pending, &entryID)
	if err == sql.ErrNoRows {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	return pending == 1, entryID, nil
}

// VocabularyRevision is one verified signed vocabulary document (C5b/M7).
// document_json/signature_json are the canonical bytes and the detached
// signature; verified_at is the local verification time.
type VocabularyRevision struct {
	Digest        string
	DocumentJSON  string
	SignatureJSON string
	SigningKeyID  string
	VerifiedAt    string
	Source        string
}

// UpsertVocabularyRevision stores a verified revision and keeps the last three
// verified documents (the embedded floor is never stored or evicted).
func (s *Store) UpsertVocabularyRevision(ctx context.Context, rev VocabularyRevision) error {
	if rev.Digest == "" || rev.DocumentJSON == "" || rev.SignatureJSON == "" {
		return fmt.Errorf("vocabulary revision: digest/document/signature required (fail-closed)")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if rev.VerifiedAt == "" {
		rev.VerifiedAt = now
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO vocabulary_revision (digest, document_json, signature_json, signing_key_id, verified_at, source)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(digest) DO UPDATE SET
			document_json = excluded.document_json,
			signature_json = excluded.signature_json,
			signing_key_id = excluded.signing_key_id,
			verified_at = excluded.verified_at,
			source = excluded.source`,
		rev.Digest, rev.DocumentJSON, rev.SignatureJSON, rev.SigningKeyID, rev.VerifiedAt, rev.Source); err != nil {
		return err
	}
	return s.PruneVocabularyRevisions(ctx, 3)
}

// ListVocabularyRevisions returns the newest verified revisions first.
func (s *Store) ListVocabularyRevisions(ctx context.Context, limit int) ([]VocabularyRevision, error) {
	if limit <= 0 || limit > 10 {
		limit = 3
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT digest, document_json, signature_json, signing_key_id, verified_at, source
		FROM vocabulary_revision
		ORDER BY verified_at DESC, digest DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VocabularyRevision
	for rows.Next() {
		var rev VocabularyRevision
		if err := rows.Scan(&rev.Digest, &rev.DocumentJSON, &rev.SignatureJSON, &rev.SigningKeyID, &rev.VerifiedAt, &rev.Source); err != nil {
			return nil, err
		}
		out = append(out, rev)
	}
	return out, rows.Err()
}

// DeleteVocabularyRevision removes a row that failed verification on read.
func (s *Store) DeleteVocabularyRevision(ctx context.Context, digest string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM vocabulary_revision WHERE digest = ?`, digest)
	return err
}

// PruneVocabularyRevisions keeps the newest keep rows.
func (s *Store) PruneVocabularyRevisions(ctx context.Context, keep int) error {
	if keep < 1 {
		keep = 1
	}
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM vocabulary_revision
		WHERE digest NOT IN (
			SELECT digest FROM vocabulary_revision ORDER BY verified_at DESC, digest DESC LIMIT ?
		)`, keep)
	return err
}
