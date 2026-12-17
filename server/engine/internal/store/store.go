package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrConflict signals an immutable asset/entry conflict or publish collision (HTTP 409).
var ErrConflict = errors.New("conflict")

// ErrNotFound signals a missing control-plane entity (HTTP 404).
var ErrNotFound = errors.New("not found")

// ErrCatalogDocumentInvalid signals a well-formed request document that is not
// a valid catalog/release document under the serving catalog revision (for
// example a predicate on a dimension the vocabulary does not know). The HTTP
// layer maps it to 422: the request was understood and rejected, not malformed.
var ErrCatalogDocumentInvalid = errors.New("catalog document invalid")

type DB struct {
	Pool *pgxpool.Pool
}

func Connect(ctx context.Context) (*DB, error) {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		url = "postgres://relando:relando@localhost:5432/relando?sslmode=disable"
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &DB{Pool: pool}, nil
}

func (db *DB) Close() { db.Pool.Close() }

type ExecutorRef struct {
	ID  string `json:"id"`
	Rev int    `json:"rev"`
}

type CatalogRow struct {
	EntryID       string          `json:"entryId"`
	Rev           int             `json:"rev"`
	Family        string          `json:"family"`
	WhenDoc       json.RawMessage `json:"whenDoc"`
	RequiresDoc   json.RawMessage `json:"requiresDoc,omitempty"`
	AdvancesDoc   json.RawMessage `json:"advancesDoc,omitempty"`
	OfferMode     string          `json:"offerMode"`
	StartMode     string          `json:"startMode"`
	Priority      int             `json:"priority"`
	ArtifactURI   *string         `json:"artifactUri,omitempty"`
	ContentHash   *string         `json:"contentHash,omitempty"`
	ExecutorRef   ExecutorRef     `json:"executorRef"`
	ParamsDoc     json.RawMessage `json:"paramsDoc,omitempty"`
	Ownership     *string         `json:"ownership,omitempty"`
	Replaces      []string        `json:"replaces,omitempty"`
	SchemaVersion int             `json:"schemaVersion,omitempty"`
	PublishedAt   *time.Time      `json:"publishedAt,omitempty"`
	PublishedBy   *string         `json:"publishedBy,omitempty"`
	// O6 compensation declaration (additive; absent for pre-O6 entries).
	Compensable     bool            `json:"compensable,omitempty"`
	CompensationRef json.RawMessage `json:"compensationRef,omitempty"`
	CompensationOps json.RawMessage `json:"compensationOps,omitempty"`
	IsDisabled      bool            `json:"-"`
}

func (db *DB) ListCatalog(ctx context.Context, family string) ([]CatalogRow, error) {
	return db.ListCatalogFiltered(ctx, family, false)
}

func (db *DB) ListCatalogFiltered(ctx context.Context, family string, includeDisabled bool) ([]CatalogRow, error) {
	q := `SELECT entry_id, rev, family, when_doc, requires_doc, advances_doc, offer_mode, start_mode,
	             priority, artifact_uri, content_hash, COALESCE(executor,''), COALESCE(executor_rev,1),
	             COALESCE(params_doc,'{}'), ownership, schema_version, published_at, published_by, is_disabled,
	             compensable, compensation_ref, compensation_ops
	      FROM rm.catalog_entry WHERE 1=1`
	args := []any{}
	if !includeDisabled {
		q += ` AND is_disabled = false`
	}
	if family != "" {
		args = append(args, family)
		q += fmt.Sprintf(` AND family = $%d`, len(args))
	}
	q += ` ORDER BY entry_id, rev`
	rows, err := db.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CatalogRow{}
	for rows.Next() {
		var r CatalogRow
		var pubAt time.Time
		if err := rows.Scan(&r.EntryID, &r.Rev, &r.Family, &r.WhenDoc, &r.RequiresDoc, &r.AdvancesDoc,
			&r.OfferMode, &r.StartMode, &r.Priority, &r.ArtifactURI, &r.ContentHash,
			&r.ExecutorRef.ID, &r.ExecutorRef.Rev, &r.ParamsDoc,
			&r.Ownership, &r.SchemaVersion, &pubAt, &r.PublishedBy, &r.IsDisabled,
			&r.Compensable, &r.CompensationRef, &r.CompensationOps); err != nil {
			return nil, err
		}
		utc := pubAt.UTC()
		r.PublishedAt = &utc
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}

	// Bulk-load replaces_edge for all catalog rows in one query.
	erows, err := db.Pool.Query(ctx, `SELECT from_entry_id, from_rev, to_entry_id FROM rm.replaces_edge ORDER BY from_entry_id, from_rev, to_entry_id`)
	if err == nil {
		type key struct {
			id  string
			rev int
		}
		repMap := map[key][]string{}
		for erows.Next() {
			var fromID, toID string
			var fromRev int
			if scanErr := erows.Scan(&fromID, &fromRev, &toID); scanErr == nil {
				k := key{id: fromID, rev: fromRev}
				repMap[k] = append(repMap[k], toID)
			}
		}
		erows.Close()
		for i := range out {
			if reps, ok := repMap[key{id: out[i].EntryID, rev: out[i].Rev}]; ok {
				out[i].Replaces = reps
			}
		}
	}
	return out, nil
}

// LatestActiveCatalog collapses multiple enabled revisions of the same entryId
// to the highest active revision for deterministic plan materialization.
func LatestActiveCatalog(rows []CatalogRow) []CatalogRow {
	latestIdx := map[string]int{}
	for i, r := range rows {
		if r.IsDisabled {
			continue
		}
		if prev, ok := latestIdx[r.EntryID]; !ok || r.Rev >= rows[prev].Rev {
			latestIdx[r.EntryID] = i
		}
	}
	keys := make([]string, 0, len(latestIdx))
	for k := range latestIdx {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]CatalogRow, 0, len(keys))
	for _, k := range keys {
		out = append(out, rows[latestIdx[k]])
	}
	return out
}

func (db *DB) PublishCatalog(ctx context.Context, r CatalogRow) error {
	return db.PublishCatalogVocab(ctx, r, matcher.DefaultVocabulary())
}

// PublishCatalogVocab is PublishCatalogWithCatalog against the embedded floor
// catalog. It is the pre-M2 behavior for callers (and tests) that do not carry a
// serving revision.
func (db *DB) PublishCatalogVocab(ctx context.Context, r CatalogRow, vocab *matcher.Vocabulary) error {
	catalog, err := paramcatalog.Load()
	if err != nil {
		return fmt.Errorf("publish catalog: %w", err)
	}
	return db.PublishCatalogWithCatalog(ctx, r, vocab, catalog)
}

// PublishCatalogWithCatalog is PublishCatalog against an explicit predicate
// vocabulary and serving catalog (C5/M2/M4). The catalog validates the
// advancesDoc dims: the advances keys must resolve against the revision the
// Engine serves, not the embedded floor.
func (db *DB) PublishCatalogWithCatalog(ctx context.Context, r CatalogRow, vocab *matcher.Vocabulary, catalog *paramcatalog.Catalog) error {
	if vocab == nil {
		return fmt.Errorf("publish catalog: nil vocabulary (fail-closed)")
	}
	if catalog == nil {
		return fmt.Errorf("publish catalog: nil catalog (fail-closed)")
	}
	if strings.TrimSpace(r.EntryID) == "" || strings.TrimSpace(r.Family) == "" {
		return fmt.Errorf("entryId and family are required")
	}
	if r.Rev < 0 {
		return fmt.Errorf("rev must be >= 0")
	}
	if r.ExecutorRef.ID == "" {
		return fmt.Errorf("executorRef.id is required")
	}
	if r.ExecutorRef.Rev < 0 {
		return fmt.Errorf("executorRef.rev must be >= 0")
	}
	if err := db.ValidateExecutorRef(ctx, r.ExecutorRef); err != nil {
		return err
	}
	if r.SchemaVersion <= 0 {
		r.SchemaVersion = matcher.PredicateSchemaVersion
	}
	if err := matcher.ValidatePredicateVersion(r.SchemaVersion); err != nil {
		return err
	}
	if err := matcher.ValidateOfferMode(r.OfferMode); err != nil {
		return err
	}
	if err := matcher.ValidateStartMode(r.StartMode); err != nil {
		return err
	}
	if err := matcher.ValidatePredicateVocab(vocab, r.WhenDoc); err != nil {
		return fmt.Errorf("%w: whenDoc: %v", ErrCatalogDocumentInvalid, err)
	}
	if len(r.RequiresDoc) > 0 && string(r.RequiresDoc) != "null" {
		if err := matcher.ValidatePredicateVocab(vocab, r.RequiresDoc); err != nil {
			return fmt.Errorf("%w: requiresDoc: %v", ErrCatalogDocumentInvalid, err)
		}
	}
	if len(r.AdvancesDoc) > 0 && string(r.AdvancesDoc) != "null" {
		var advances map[string]any
		if err := json.Unmarshal(r.AdvancesDoc, &advances); err != nil {
			return fmt.Errorf("advancesDoc: %w", err)
		}
		for dim := range advances {
			if err := catalog.ValidateAdvanceDim(dim); err != nil {
				return fmt.Errorf("advancesDoc: %w", err)
			}
		}
	}
	// Check across all enabled entries so entryApplied dependencies across families resolve cleanly.
	allEnabled, err := db.ListCatalog(ctx, "")
	if err != nil {
		return err
	}
	existing, err := EntriesAsMatcher(LatestActiveCatalog(allEnabled))
	if err != nil {
		return err
	}
	cand, err := EntriesAsMatcher([]CatalogRow{r})
	if err != nil {
		return err
	}
	if cols := matcher.DetectPublishCollisions(cand[0], existing); len(cols) > 0 {
		return fmt.Errorf("%w: publish collision: %s vs %s: %s", ErrConflict, cols[0].EntryID, cols[0].OtherID, cols[0].Reason)
	}

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	_, err = tx.Exec(ctx, `
		INSERT INTO rm.catalog_entry (
			entry_id, rev, family, when_doc, requires_doc, advances_doc, offer_mode, start_mode,
			priority, artifact_uri, content_hash, executor, executor_rev, params_doc, ownership,
			schema_version, published_by, compensable, compensation_ref, compensation_ops
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		r.EntryID, r.Rev, r.Family, nullJSON(r.WhenDoc), nullJSON(r.RequiresDoc), nullJSON(r.AdvancesDoc),
		r.OfferMode, r.StartMode, r.Priority, r.ArtifactURI, r.ContentHash,
		r.ExecutorRef.ID, r.ExecutorRef.Rev, nullJSON(r.ParamsDoc), r.Ownership,
		r.SchemaVersion, r.PublishedBy, r.Compensable, nullableJSON(r.CompensationRef), nullableJSON(r.CompensationOps),
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("%w: catalog entry %s@%d already exists (P4 immutable)", ErrConflict, r.EntryID, r.Rev)
		}
		return err
	}

	// Persist portable graph edges: replaces_edge and requires_edge.
	seenRep := map[string]struct{}{}
	for _, repID := range r.Replaces {
		repID = strings.TrimSpace(repID)
		if repID == "" || repID == r.EntryID {
			continue
		}
		if _, dup := seenRep[repID]; dup {
			continue
		}
		seenRep[repID] = struct{}{}
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.replaces_edge (from_entry_id, from_rev, to_entry_id, to_rev)
			VALUES ($1,$2,$3,0) ON CONFLICT DO NOTHING`,
			r.EntryID, r.Rev, repID); err != nil {
			return err
		}
	}
	for _, depID := range matcher.EntryDependencies(cand[0].Requires) {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.requires_edge (from_entry_id, from_rev, to_entry_id, to_rev)
			VALUES ($1,$2,$3,0) ON CONFLICT DO NOTHING`,
			r.EntryID, r.Rev, depID); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

// DisableCatalogEntry marks a specific (entry_id, rev) disabled for emergency rollback (ADR-0006).
func (db *DB) DisableCatalogEntry(ctx context.Context, entryID string, rev int) error {
	ct, err := db.Pool.Exec(ctx, `
		UPDATE rm.catalog_entry SET is_disabled = true
		WHERE entry_id = $1 AND rev = $2`, entryID, rev)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("%w: catalog entry %s@%d", ErrNotFound, entryID, rev)
	}
	return nil
}

func nullJSON(b json.RawMessage) json.RawMessage {
	if len(b) == 0 || string(b) == "null" {
		return json.RawMessage(`{}`)
	}
	return b
}

// hasJSON reports whether a raw JSON value is present and not JSON null.
func hasJSON(b json.RawMessage) bool {
	return len(b) > 0 && string(b) != "null"
}

// nullableJSON maps an absent JSON value to SQL NULL (unlike nullJSON, which
// substitutes {} for object columns).
func nullableJSON(b json.RawMessage) any {
	if !hasJSON(b) {
		return nil
	}
	return b
}

// nullableText maps an empty string to SQL NULL.
func nullableText(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}

// AppliedEntryState mirrors ObservedState.appliedEntries for rm.host_journal ingestion.
type AppliedEntryState struct {
	EntryID     string `json:"entryId"`
	Rev         int    `json:"rev"`
	ContentHash string `json:"contentHash,omitempty"`
	AppliedAt   string `json:"appliedAt,omitempty"`
	Source      string `json:"source,omitempty"`
}

func (db *DB) UpsertHostState(ctx context.Context, hostID string, state json.RawMessage) error {
	var parsed struct {
		LegacySQLNum   *int                `json:"legacySqlNum"`
		LegacyNetNum   *int                `json:"legacyNetNum"`
		JournalSource  string              `json:"journalSource"`
		AppliedEntries []AppliedEntryState `json:"appliedEntries"`
	}
	_ = json.Unmarshal(state, &parsed)

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.host (host_id, last_seen_at, state_doc, legacy_sql_num, legacy_net_num)
		VALUES ($1, now(), $2, $3, $4)
		ON CONFLICT (host_id) DO UPDATE SET
			last_seen_at = now(),
			state_doc = EXCLUDED.state_doc,
			legacy_sql_num = COALESCE(EXCLUDED.legacy_sql_num, rm.host.legacy_sql_num),
			legacy_net_num = COALESCE(EXCLUDED.legacy_net_num, rm.host.legacy_net_num)`,
		hostID, nullJSON(state), parsed.LegacySQLNum, parsed.LegacyNetNum); err != nil {
		return err
	}

	defaultSrc := parsed.JournalSource
	if defaultSrc != "legacy-bridge" {
		defaultSrc = "agent"
	}
	for _, ae := range parsed.AppliedEntries {
		if strings.TrimSpace(ae.EntryID) == "" {
			continue
		}
		src := ae.Source
		if src != "legacy-bridge" && src != "agent" {
			src = defaultSrc
		}
		appliedAt := time.Now().UTC()
		if ae.AppliedAt != "" {
			if t, parseErr := time.Parse(time.RFC3339, ae.AppliedAt); parseErr == nil {
				appliedAt = t.UTC()
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.host_journal (host_id, entry_id, rev, content_hash, status, applied_at, source)
			VALUES ($1,$2,$3,$4,'applied',$5,$6)
			ON CONFLICT (host_id, entry_id, rev) DO UPDATE SET
				content_hash = COALESCE(EXCLUDED.content_hash, rm.host_journal.content_hash),
				status = 'applied',
				source = EXCLUDED.source`,
			hostID, ae.EntryID, ae.Rev, nullIfEmpty(ae.ContentHash), appliedAt, src); err != nil {
			return err
		}
	}

	return tx.Commit(ctx)
}

func (db *DB) GetHostState(ctx context.Context, hostID string) (json.RawMessage, error) {
	var doc json.RawMessage
	err := db.Pool.QueryRow(ctx, `SELECT state_doc FROM rm.host WHERE host_id=$1`, hostID).Scan(&doc)
	if err == pgx.ErrNoRows {
		return nil, fmt.Errorf("host not found")
	}
	return doc, err
}

// GetHostLastSeen returns the host's last ObservedState report time. A missing
// host is ErrHostNotFound so the caller can 404 instead of inventing liveness.
func (db *DB) GetHostLastSeen(ctx context.Context, hostID string) (*time.Time, error) {
	var lastSeen *time.Time
	err := db.Pool.QueryRow(ctx, `SELECT last_seen_at FROM rm.host WHERE host_id=$1`, hostID).Scan(&lastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrHostNotFound
	}
	if err != nil {
		return nil, err
	}
	return lastSeen, nil
}

// HostSnapshotRow holds a host's state document and last report time.
type HostSnapshotRow struct {
	HostID     string
	State      json.RawMessage
	LastSeenAt *time.Time
}

func (db *DB) ListHosts(ctx context.Context) ([]HostSnapshotRow, error) {
	rows, err := db.Pool.Query(ctx, `SELECT host_id, state_doc, last_seen_at FROM rm.host ORDER BY host_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostSnapshotRow
	for rows.Next() {
		var h HostSnapshotRow
		if err := rows.Scan(&h.HostID, &h.State, &h.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ListAppliedEntriesByHost returns all applied entry IDs per host from rm.host_journal and succeeded install_jobs.
func (db *DB) ListAppliedEntriesByHost(ctx context.Context) (map[string]map[string]struct{}, error) {
	out := map[string]map[string]struct{}{}
	add := func(h, eid string) {
		if h == "" || eid == "" {
			return
		}
		if out[h] == nil {
			out[h] = map[string]struct{}{}
		}
		out[h][eid] = struct{}{}
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT host_id, entry_id FROM rm.host_journal WHERE status = 'applied'
		UNION
		SELECT host_id, entry_id FROM rm.install_job WHERE state = 'succeeded' AND entry_id <> ''`)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var h, eid string
		if err := rows.Scan(&h, &eid); err != nil {
			return nil, err
		}
		add(h, eid)
	}
	return out, rows.Err()
}

// ListAppliedEntriesForHost returns the applied entry IDs for one host from
// rm.host_journal and succeeded install_jobs. It is the per-host counterpart of
// ListAppliedEntriesByHost for the /due read path.
func (db *DB) ListAppliedEntriesForHost(ctx context.Context, hostID string) (map[string]struct{}, error) {
	out := map[string]struct{}{}
	rows, err := db.Pool.Query(ctx, `
		SELECT entry_id FROM rm.host_journal WHERE host_id = $1 AND status = 'applied'
		UNION
		SELECT entry_id FROM rm.install_job WHERE host_id = $1 AND state = 'succeeded' AND entry_id <> ''`, hostID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var eid string
		if err := rows.Scan(&eid); err != nil {
			return nil, err
		}
		if eid != "" {
			out[eid] = struct{}{}
		}
	}
	return out, rows.Err()
}

// ReleaseRequirement represents either an entry reference or a standalone state predicate (P5).
type ReleaseRequirement struct {
	CatalogEntryID *string         `json:"catalogEntryId,omitempty"`
	PredicateDoc   json.RawMessage `json:"predicateDoc,omitempty"`
	Label          string          `json:"label,omitempty"`
}

func (db *DB) CreateRelease(ctx context.Context, label, createdBy string, policyDoc json.RawMessage, entryIDs []string) (uuid.UUID, error) {
	reqs := make([]ReleaseRequirement, 0, len(entryIDs))
	for _, eid := range entryIDs {
		idCopy := eid
		reqs = append(reqs, ReleaseRequirement{CatalogEntryID: &idCopy})
	}
	return db.CreateReleaseFull(ctx, label, createdBy, policyDoc, reqs)
}

func (db *DB) CreateReleaseFull(ctx context.Context, label, createdBy string, policyDoc json.RawMessage, reqs []ReleaseRequirement) (uuid.UUID, error) {
	return db.CreateReleaseFullVocab(ctx, label, createdBy, policyDoc, reqs, matcher.DefaultVocabulary())
}

// CreateReleaseFullVocab is CreateReleaseFull against an explicit predicate
// vocabulary. The handler passes the active catalog revision's vocabulary
// (C5/M2); the floor wrapper keeps existing call sites and tests unchanged.
func (db *DB) CreateReleaseFullVocab(ctx context.Context, label, createdBy string, policyDoc json.RawMessage, reqs []ReleaseRequirement, vocab *matcher.Vocabulary) (uuid.UUID, error) {
	if vocab == nil {
		return uuid.Nil, fmt.Errorf("create release: nil vocabulary (fail-closed)")
	}
	if strings.TrimSpace(label) == "" {
		return uuid.Nil, fmt.Errorf("label is required")
	}
	if _, err := policy.ValidateReleasePolicy(policyDoc); err != nil {
		return uuid.Nil, err
	}
	id := uuid.New()
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.release (release_id, label, policy_doc, requirement_schema_version, created_by)
		VALUES ($1,$2,$3,$4,$5)`, id, label, nullJSON(policyDoc), matcher.PredicateSchemaVersion, createdBy); err != nil {
		return uuid.Nil, err
	}
	seenEntries := map[string]struct{}{}
	for _, req := range reqs {
		if req.CatalogEntryID != nil && strings.TrimSpace(*req.CatalogEntryID) != "" {
			eid := strings.TrimSpace(*req.CatalogEntryID)
			if _, dup := seenEntries[eid]; dup {
				continue
			}
			seenEntries[eid] = struct{}{}
			var exists int
			if err := tx.QueryRow(ctx, `SELECT 1 FROM rm.catalog_entry WHERE entry_id=$1 AND is_disabled=false LIMIT 1`, eid).Scan(&exists); err != nil {
				if err == pgx.ErrNoRows {
					return uuid.Nil, fmt.Errorf("unknown or disabled catalogEntryId %q", eid)
				}
				return uuid.Nil, err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO rm.release_requires (release_id, kind, entry_id, entry_rev)
				VALUES ($1,'entry',$2,0)`, id, eid); err != nil {
				return uuid.Nil, err
			}
			continue
		}
		if len(req.PredicateDoc) > 0 && string(req.PredicateDoc) != "null" && string(req.PredicateDoc) != "{}" {
			if err := matcher.ValidatePredicateVocab(vocab, req.PredicateDoc); err != nil {
				return uuid.Nil, fmt.Errorf("%w: requirement predicateDoc: %v", ErrCatalogDocumentInvalid, err)
			}
			reqID := uuid.New()
			if _, err := tx.Exec(ctx, `
				INSERT INTO rm.requirement (requirement_id, predicate_doc, schema_version)
				VALUES ($1,$2,$3)`, reqID, req.PredicateDoc, matcher.PredicateSchemaVersion); err != nil {
				return uuid.Nil, err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO rm.release_requires (release_id, kind, requirement_id)
				VALUES ($1,'requirement',$2)`, id, reqID); err != nil {
				return uuid.Nil, err
			}
		}
	}
	return id, tx.Commit(ctx)
}

func (db *DB) UpdateReleasePolicy(ctx context.Context, id uuid.UUID, policyDoc json.RawMessage) (ReleaseDetail, error) {
	if _, err := policy.ValidateReleasePolicy(policyDoc); err != nil {
		return ReleaseDetail{}, err
	}
	ct, err := db.Pool.Exec(ctx, `
		UPDATE rm.release SET policy_doc = $1
		WHERE release_id = $2 AND closed_at IS NULL`, nullJSON(policyDoc), id)
	if err != nil {
		return ReleaseDetail{}, err
	}
	if ct.RowsAffected() == 0 {
		return ReleaseDetail{}, fmt.Errorf("%w: open release %s", ErrNotFound, id)
	}
	return db.GetReleaseDetail(ctx, id)
}

// OpenRelease is one open release with policy, campaign entry IDs, and standalone predicates.
type OpenRelease struct {
	ReleaseID  string
	Policy     json.RawMessage
	EntryIDs   []string
	Predicates []matcher.PredicateDoc
}

// ListOpenReleases returns open releases ordered by opened_at (oldest first for wave consistency)
// with release_id as the deterministic tie-break the per-host release queue relies on,
// using bulk queries rather than per-release round-trips.
func (db *DB) ListOpenReleases(ctx context.Context) ([]OpenRelease, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT release_id, policy_doc, requirement_schema_version
		FROM rm.release
		WHERE closed_at IS NULL
		ORDER BY opened_at ASC, release_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpenRelease
	idxByID := map[string]int{}
	for rows.Next() {
		var id uuid.UUID
		var pol json.RawMessage
		var reqVersion int
		if err := rows.Scan(&id, &pol, &reqVersion); err != nil {
			return nil, err
		}
		if err := matcher.ValidatePredicateVersion(reqVersion); err != nil {
			return nil, fmt.Errorf("release %s: %w", id.String(), err)
		}
		s := id.String()
		idxByID[s] = len(out)
		out = append(out, OpenRelease{ReleaseID: s, Policy: pol})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}

	rrows, err := db.Pool.Query(ctx, `
		SELECT rr.release_id, rr.kind, rr.entry_id, q.predicate_doc, q.schema_version
		FROM rm.release_requires rr
		JOIN rm.release r ON r.release_id = rr.release_id AND r.closed_at IS NULL
		LEFT JOIN rm.requirement q ON q.requirement_id = rr.requirement_id
		ORDER BY rr.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rrows.Close()
	for rrows.Next() {
		var rid uuid.UUID
		var kind string
		var eid *string
		var predRaw []byte
		var predVersion *int
		if err := rrows.Scan(&rid, &kind, &eid, &predRaw, &predVersion); err != nil {
			return nil, err
		}
		idx, ok := idxByID[rid.String()]
		if !ok {
			continue
		}
		if kind == "entry" && eid != nil && *eid != "" {
			out[idx].EntryIDs = append(out[idx].EntryIDs, *eid)
		} else if kind == "requirement" && len(predRaw) > 0 {
			if predVersion != nil {
				if err := matcher.ValidatePredicateVersion(*predVersion); err != nil {
					return nil, fmt.Errorf("release %s requirement: %w", rid.String(), err)
				}
			}
			var doc matcher.PredicateDoc
			// Fail closed (P9): an unparseable requirement predicate must never
			// be dropped, or the Release could appear silently satisfiable.
			if err := json.Unmarshal(predRaw, &doc); err != nil {
				return nil, fmt.Errorf("release %s requirement predicate: %w", rid.String(), err)
			}
			out[idx].Predicates = append(out[idx].Predicates, doc)
		}
	}
	return out, rrows.Err()
}

func (db *DB) CloseRelease(ctx context.Context, id uuid.UUID) error {
	ct, err := db.Pool.Exec(ctx, `UPDATE rm.release SET closed_at = now() WHERE release_id=$1 AND closed_at IS NULL`, id)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("release not open")
	}
	return nil
}

func (db *DB) InsertArtifactMeta(ctx context.Context, hash, uri, kind string, size int64) error {
	_, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.artifact_blob_meta (content_hash, size_bytes, storage_uri, kind)
		VALUES ($1,$2,$3,$4)
		ON CONFLICT (content_hash) DO UPDATE SET storage_uri = EXCLUDED.storage_uri, size_bytes = EXCLUDED.size_bytes`,
		strings.ToLower(strings.TrimSpace(hash)), size, uri, kind)
	return err
}

func (db *DB) HasArtifactMeta(ctx context.Context, hash string) (bool, error) {
	var one int
	err := db.Pool.QueryRow(ctx, `SELECT 1 FROM rm.artifact_blob_meta WHERE content_hash=$1`, strings.ToLower(strings.TrimSpace(hash))).Scan(&one)
	if err == pgx.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Audit writes one rm.audit_event row (P11). The transaction-aware writer is
// AuditTx; this wrapper is the pool-bound form.
func (db *DB) Audit(ctx context.Context, actor, action, subject string, payload any) error {
	return AuditTx(ctx, db.Pool, actor, action, subject, payload)
}

func (db *DB) TransitionJob(ctx context.Context, hostID string, jobID, transitionID uuid.UUID, toState string, exitCode *int, rebootPending bool) error {
	return db.TransitionJobWithDetail(ctx, hostID, jobID, transitionID, toState, exitCode, rebootPending, nil)
}

func (db *DB) TransitionJobWithDetail(ctx context.Context, hostID string, jobID, transitionID uuid.UUID, toState string, exitCode *int, rebootPending bool, errMsg *string) error {
	return db.transitionJob(ctx, hostID, jobID, transitionID, toState, exitCode, rebootPending, errMsg, nil)
}

// ConfirmHostPlan records strict P14 plan-level confirmation for planDigest and transitions
// all pending-confirm InstallJobs on hostID into queued.
func (db *DB) ConfirmHostPlan(ctx context.Context, hostID, planDigest, supplyDigest, actor string) (int64, error) {
	return db.confirmHostPlan(ctx, uuid.Nil, hostID, planDigest, supplyDigest, actor)
}

// ConfirmHostPlanWithIntent is ConfirmHostPlan plus the O1 intent ack in the
// same transaction: the confirm effect and the acknowledged intent either both
// commit or neither does. The result doc records the plan digest and the queued
// job ids for the operator timeline; completion later uses the plan digest.
func (db *DB) ConfirmHostPlanWithIntent(ctx context.Context, hostID, planDigest, supplyDigest, actor string, actionID uuid.UUID) (int64, error) {
	if actionID == uuid.Nil {
		return 0, fmt.Errorf("actionId required for an intent-bound plan confirm (fail-closed)")
	}
	return db.confirmHostPlan(ctx, actionID, hostID, planDigest, supplyDigest, actor)
}

func (db *DB) confirmHostPlan(ctx context.Context, actionID uuid.UUID, hostID, planDigest, supplyDigest, actor string) (int64, error) {
	if strings.TrimSpace(actor) == "" {
		actor = "operator"
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if planDigest == "" {
		_ = tx.QueryRow(ctx, `
			SELECT COALESCE(plan_digest,'') FROM rm.install_job
			WHERE host_id=$1 AND state='pending-confirm' AND plan_digest IS NOT NULL
			ORDER BY updated_at DESC LIMIT 1`, hostID).Scan(&planDigest)
	}
	if planDigest != "" {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.host_plan_confirm (host_id, plan_digest, supply_lock_digest, confirmed_at, confirmed_by)
			VALUES ($1,$2,$3,now(),$4)
			ON CONFLICT (host_id) DO UPDATE SET
				plan_digest = EXCLUDED.plan_digest,
				supply_lock_digest = COALESCE(EXCLUDED.supply_lock_digest, rm.host_plan_confirm.supply_lock_digest),
				confirmed_at = now(),
				confirmed_by = EXCLUDED.confirmed_by`, hostID, planDigest, nullString(supplyDigest), actor); err != nil {
			return 0, err
		}
	}

	rows, err := tx.Query(ctx, `
		UPDATE rm.install_job
		SET state='queued', confirmed_at=now(), confirmed_by=$1, updated_at=now()
		WHERE host_id=$2 AND state='pending-confirm'
		RETURNING job_id`, actor, hostID)
	if err != nil {
		return 0, err
	}
	jobIDs := []string{}
	for rows.Next() {
		var jobID uuid.UUID
		if err := rows.Scan(&jobID); err != nil {
			rows.Close()
			return 0, err
		}
		jobIDs = append(jobIDs, jobID.String())
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	if actionID != uuid.Nil {
		resultDoc, _, err := intent.BuildDoc(map[string]any{
			"planDigest": planDigest,
			"jobsQueued": len(jobIDs),
			"jobIds":     jobIDs,
		})
		if err != nil {
			return 0, err
		}
		ct, err := tx.Exec(ctx, `
			UPDATE rm.operator_action
			SET status='acknowledged', ack_at=now(), outcome=$1, result_doc=$2
			WHERE action_id=$3 AND status='open'`,
			string(intent.OutcomeQueued), nullableJSON(resultDoc), actionID)
		if err != nil {
			return 0, err
		}
		if ct.RowsAffected() != 1 {
			return 0, fmt.Errorf("%w: operator action %s is not open (fail-closed)", ErrConflict, actionID)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return int64(len(jobIDs)), nil
}

// ConfirmJob confirms a pending-confirm job and unlocks the entire host plan digest (P14 strict).
func (db *DB) ConfirmJob(ctx context.Context, hostID string, jobID uuid.UUID, actor string) (string, error) {
	var digest *string
	var state string
	err := db.Pool.QueryRow(ctx, `
		SELECT state, plan_digest FROM rm.install_job
		WHERE job_id=$1 AND host_id=$2`, jobID, hostID).Scan(&state, &digest)
	if err == pgx.ErrNoRows {
		return "", fmt.Errorf("job not found")
	}
	if err != nil {
		return "", err
	}
	if state != "pending-confirm" {
		return "", fmt.Errorf("job not pending-confirm")
	}
	d := ""
	if digest != nil {
		d = *digest
	}
	if _, err := db.ConfirmHostPlan(ctx, hostID, d, "", actor); err != nil {
		return "", err
	}
	return d, nil
}

const terminalJobStates = `('succeeded','failed','cancelled')`

// activeInstallJob is one non-terminal rm.install_job row as read by
// SyncPlanInstallJobs.
type activeInstallJob struct {
	jobID         uuid.UUID
	hostID        string
	entryID       string
	rev           int
	state         string
	digest        string
	releaseID     string
	rebootPending bool
	updatedAt     time.Time
	progress      jobProgress
}

// jobProgress is the O5 step-level progress projection. Nil fields mean "not
// reported"; the API omits them rather than inventing zeros.
type jobProgress struct {
	StepIndex *int
	StepTotal *int
	Label     *string
	Pct       *int
	LastAt    *time.Time
}

func (p jobProgress) apply(m map[string]any) {
	if p.StepIndex != nil {
		m["progressStepIndex"] = *p.StepIndex
	}
	if p.StepTotal != nil {
		m["progressStepTotal"] = *p.StepTotal
	}
	if p.Label != nil && *p.Label != "" {
		m["progressLabel"] = *p.Label
	}
	if p.Pct != nil {
		m["progressPct"] = *p.Pct
	}
	if p.LastAt != nil {
		m["lastProgressAt"] = p.LastAt.UTC()
	}
}

// activeJobMaps renders active jobs in the ListInstallJobs shape, so a steady
// SyncPlanInstallJobs call does not re-query the rows it already read.
func activeJobMaps(jobs []activeInstallJob) []map[string]any {
	out := make([]map[string]any, 0, len(jobs))
	for _, job := range jobs {
		m := map[string]any{
			"jobId": job.jobID.String(), "hostId": job.hostID, "entryId": job.entryID, "rev": job.rev,
			"state": job.state, "rebootPending": job.rebootPending, "updatedAt": job.updatedAt.UTC(),
		}
		if job.digest != "" {
			m["planDigest"] = job.digest
		}
		if job.releaseID != "" {
			m["releaseId"] = job.releaseID
		}
		job.progress.apply(m)
		out = append(out, m)
	}
	return out
}

// SyncPlanInstallJobs synchronizes active rm.install_job rows for hostID with the current plan:
//  1. Auto-cancels stale queued/pending-confirm jobs whose (entry_id, rev) is no longer in steps.
//  2. Under strict P14, when needsConfirm && !isConfirmed, all unstarted steps are pending-confirm;
//     once confirmed (or unattended-only plan), pending-confirm jobs advance to queued.
//  3. Does not recreate a job if the most recent terminal job for (host_id, entry_id, rev) failed
//     until the operator retries it or a new rev/plan supersedes it.
//
// releaseID is the release the plan was built for. It is stored on every active
// job (and backfilled on a legacy row on its next sync) so a later `installing`
// or `failed` transition can record pacing/retry state without guessing the
// release. An empty releaseID never clears an existing association.
//
// The call reads the active jobs once. When every planned step already has an
// active job in the desired state, digest and release it performs no write and
// returns the rows it read, so a steady /due poll costs one query instead of a
// query plus a re-read.
func (db *DB) SyncPlanInstallJobs(ctx context.Context, hostID, releaseID string, steps []matcher.Entry, planDigest string, needsConfirm, isConfirmed bool) ([]map[string]any, error) {
	type stepKey struct {
		id  string
		rev int
	}
	wantSteps := map[stepKey]matcher.Entry{}
	for _, s := range steps {
		wantSteps[stepKey{id: s.ID, rev: s.Rev}] = s
	}

	activeRows, err := db.Pool.Query(ctx, `
		SELECT job_id, host_id, entry_id, rev, state, COALESCE(plan_digest,''), COALESCE(release_id,''), reboot_pending, updated_at,
		       progress_step_index, progress_step_total, progress_label, progress_pct, last_progress_at
		FROM rm.install_job
		WHERE host_id=$1 AND state NOT IN `+terminalJobStates+`
		ORDER BY updated_at, job_id`, hostID)
	if err != nil {
		return nil, err
	}
	var existing []activeInstallJob
	for activeRows.Next() {
		var ej activeInstallJob
		if err := activeRows.Scan(&ej.jobID, &ej.hostID, &ej.entryID, &ej.rev, &ej.state, &ej.digest, &ej.releaseID, &ej.rebootPending, &ej.updatedAt,
			&ej.progress.StepIndex, &ej.progress.StepTotal, &ej.progress.Label, &ej.progress.Pct, &ej.progress.LastAt); err != nil {
			activeRows.Close()
			return nil, err
		}
		existing = append(existing, ej)
	}
	activeRows.Close()
	if err := activeRows.Err(); err != nil {
		return nil, err
	}

	changed := false
	haveActive := map[stepKey]activeInstallJob{}
	for _, ej := range existing {
		k := stepKey{id: ej.entryID, rev: ej.rev}
		if _, wanted := wantSteps[k]; !wanted && ej.state != "installing" {
			_, _ = db.Pool.Exec(ctx, `
				UPDATE rm.install_job
				SET state='cancelled', error_message='superseded by updated host state or plan', updated_at=now()
				WHERE job_id=$1`, ej.jobID)
			changed = true
			continue
		}
		haveActive[k] = ej
	}

	desiredState := "queued"
	if needsConfirm && !isConfirmed {
		desiredState = "pending-confirm"
	}

	for _, step := range steps {
		k := stepKey{id: step.ID, rev: step.Rev}
		if ej, ok := haveActive[k]; ok {
			stateChanged := ej.state != "installing" && (ej.state != desiredState || ej.digest != planDigest)
			releaseChanged := releaseID != "" && ej.releaseID != releaseID
			switch {
			case stateChanged:
				_, _ = db.Pool.Exec(ctx, `
					UPDATE rm.install_job
					SET state=$1, plan_digest=$2, release_id=COALESCE($3, release_id), updated_at=now()
					WHERE job_id=$4`, desiredState, nullIfEmpty(planDigest), nullIfEmpty(releaseID), ej.jobID)
				changed = true
			case releaseChanged:
				// A legacy job (or one materialized for another release) keeps
				// its execution state; only the association is corrected.
				_, _ = db.Pool.Exec(ctx, `
					UPDATE rm.install_job
					SET release_id=$1, updated_at=now()
					WHERE job_id=$2`, releaseID, ej.jobID)
				changed = true
			}
			continue
		}
		// If the latest terminal job for this exact (host_id, entry_id, rev) failed, wait for operator Retry
		// instead of respawning endless queued duplicates on every /due poll.
		var latestState string
		err := db.Pool.QueryRow(ctx, `
			SELECT state FROM rm.install_job
			WHERE host_id=$1 AND entry_id=$2 AND rev=$3
			ORDER BY updated_at DESC LIMIT 1`, hostID, step.ID, step.Rev).Scan(&latestState)
		if err == nil && latestState == "failed" {
			continue
		}

		jobID := uuid.New()
		if _, err := db.Pool.Exec(ctx, `
			INSERT INTO rm.install_job (job_id, host_id, entry_id, rev, state, plan_digest, release_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			jobID, hostID, step.ID, step.Rev, desiredState, nullIfEmpty(planDigest), nullIfEmpty(releaseID)); err != nil {
			return nil, err
		}
		changed = true
	}
	if !changed {
		return activeJobMaps(existing), nil
	}
	return db.ListInstallJobs(ctx, hostID)
}

// ListInstallJobs returns non-terminal install jobs for a host.
func (db *DB) ListInstallJobs(ctx context.Context, hostID string) ([]map[string]any, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT job_id, host_id, entry_id, rev, state, plan_digest, COALESCE(release_id,''), reboot_pending, updated_at,
		       progress_step_index, progress_step_total, progress_label, progress_pct, last_progress_at
		FROM rm.install_job
		WHERE host_id=$1 AND state NOT IN `+terminalJobStates+`
		ORDER BY updated_at, job_id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var jobID uuid.UUID
		var h, entryID, state, releaseID string
		var rev int
		var digest *string
		var rebootPending bool
		var updatedAt time.Time
		var progress jobProgress
		if err := rows.Scan(&jobID, &h, &entryID, &rev, &state, &digest, &releaseID, &rebootPending, &updatedAt,
			&progress.StepIndex, &progress.StepTotal, &progress.Label, &progress.Pct, &progress.LastAt); err != nil {
			return nil, err
		}
		m := map[string]any{
			"jobId": jobID.String(), "hostId": h, "entryId": entryID, "rev": rev,
			"state": state, "rebootPending": rebootPending, "updatedAt": updatedAt.UTC(),
		}
		if digest != nil {
			m["planDigest"] = *digest
		}
		if releaseID != "" {
			m["releaseId"] = releaseID
		}
		progress.apply(m)
		out = append(out, m)
	}
	return out, rows.Err()
}

// TerminalJobSummary captures the latest terminal install job per host for bulk FleetView rendering.
type TerminalJobSummary struct {
	EntryID      string
	Rev          int
	State        string
	ExitCode     *int
	ErrorMessage string
	UpdatedAt    time.Time
	// O6 compensation evidence (nil/empty when the entry declared none).
	CompensationStatus      string
	CompensationEvidenceURI string
}

// BulkFleetJobs fetches all active install jobs, latest terminal install jobs, and confirmed plan digests
// across the entire fleet in 3 constant queries instead of 5*N queries per snapshot.
func (db *DB) BulkFleetJobs(ctx context.Context) (
	activeByHost map[string][]map[string]any,
	latestTerminalByHost map[string]TerminalJobSummary,
	confirmedDigestByHost map[string]string,
	err error,
) {
	activeByHost = map[string][]map[string]any{}
	latestTerminalByHost = map[string]TerminalJobSummary{}
	confirmedDigestByHost = map[string]string{}

	arows, err := db.Pool.Query(ctx, `
		SELECT job_id, host_id, entry_id, rev, state, plan_digest, reboot_pending, updated_at,
		       progress_step_index, progress_step_total, progress_label, progress_pct, last_progress_at
		FROM rm.install_job
		WHERE state NOT IN `+terminalJobStates+`
		ORDER BY updated_at, job_id`)
	if err != nil {
		return nil, nil, nil, err
	}
	for arows.Next() {
		var jobID uuid.UUID
		var h, entryID, state string
		var rev int
		var digest *string
		var rebootPending bool
		var updatedAt time.Time
		var progress jobProgress
		if scanErr := arows.Scan(&jobID, &h, &entryID, &rev, &state, &digest, &rebootPending, &updatedAt,
			&progress.StepIndex, &progress.StepTotal, &progress.Label, &progress.Pct, &progress.LastAt); scanErr != nil {
			arows.Close()
			return nil, nil, nil, scanErr
		}
		m := map[string]any{
			"jobId": jobID.String(), "hostId": h, "entryId": entryID, "rev": rev,
			"state": state, "rebootPending": rebootPending, "updatedAt": updatedAt.UTC(),
		}
		if digest != nil {
			m["planDigest"] = *digest
		}
		progress.apply(m)
		activeByHost[h] = append(activeByHost[h], m)
	}
	arows.Close()
	if err := arows.Err(); err != nil {
		return nil, nil, nil, err
	}

	trows, err := db.Pool.Query(ctx, `
		SELECT DISTINCT ON (host_id)
			host_id, entry_id, rev, state, last_exit_code, COALESCE(error_message,''), updated_at,
			COALESCE(compensation_status,''), COALESCE(compensation_evidence_uri,'')
		FROM rm.install_job
		WHERE state IN `+terminalJobStates+`
		ORDER BY host_id, updated_at DESC, job_id`)
	if err != nil {
		return nil, nil, nil, err
	}
	for trows.Next() {
		var h string
		var ts TerminalJobSummary
		if scanErr := trows.Scan(&h, &ts.EntryID, &ts.Rev, &ts.State, &ts.ExitCode, &ts.ErrorMessage, &ts.UpdatedAt,
			&ts.CompensationStatus, &ts.CompensationEvidenceURI); scanErr != nil {
			trows.Close()
			return nil, nil, nil, scanErr
		}
		latestTerminalByHost[h] = ts
	}
	trows.Close()
	if err := trows.Err(); err != nil {
		return nil, nil, nil, err
	}

	crows, err := db.Pool.Query(ctx, `SELECT host_id, plan_digest FROM rm.host_plan_confirm`)
	if err == nil {
		for crows.Next() {
			var h, d string
			if crows.Scan(&h, &d) == nil {
				confirmedDigestByHost[h] = d
			}
		}
		crows.Close()
	}

	return activeByHost, latestTerminalByHost, confirmedDigestByHost, nil
}

// ListReleases returns open and closed releases with policyDoc and entryIds included.
func (db *DB) ListReleases(ctx context.Context) ([]map[string]any, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT release_id, label, policy_doc, opened_at, closed_at
		FROM rm.release
		ORDER BY opened_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	idxByID := map[string]int{}
	for rows.Next() {
		var id uuid.UUID
		var label string
		var pol json.RawMessage
		var opened time.Time
		var closed *time.Time
		if err := rows.Scan(&id, &label, &pol, &opened, &closed); err != nil {
			return nil, err
		}
		s := id.String()
		idxByID[s] = len(out)
		m := map[string]any{
			"releaseId": s,
			"label":     label,
			"policyDoc": nullJSON(pol),
			"openedAt":  opened.UTC(),
			"entryIds":  []string{},
		}
		if closed != nil {
			m["closedAt"] = closed.UTC()
		} else {
			m["closedAt"] = nil
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	erows, err := db.Pool.Query(ctx, `
		SELECT release_id, entry_id FROM rm.release_requires
		WHERE kind = 'entry' AND entry_id IS NOT NULL
		ORDER BY id ASC`)
	if err == nil {
		for erows.Next() {
			var rid uuid.UUID
			var eid string
			if erows.Scan(&rid, &eid) == nil {
				if idx, ok := idxByID[rid.String()]; ok {
					cur, _ := out[idx]["entryIds"].([]string)
					out[idx]["entryIds"] = append(cur, eid)
				}
			}
		}
		erows.Close()
	}
	return out, nil
}

// ReleaseDetail is a release with its campaign entry IDs and predicate requirements (GET /releases/{id}).
type ReleaseDetail struct {
	ReleaseID    uuid.UUID
	Label        string
	Policy       json.RawMessage
	CreatedBy    string
	OpenedAt     time.Time
	ClosedAt     *time.Time
	EntryIDs     []string
	Requirements []ReleaseRequirement
}

// GetReleaseState answers whether a release exists and whether it is closed.
// The O3 flow endpoint maps an unknown or closed release to 400 (the same
// fail-closed answer as the per-host `?release=` drill-down) without reading
// the release's requirements.
func (db *DB) GetReleaseState(ctx context.Context, id uuid.UUID) (found, closed bool, err error) {
	var closedAt *time.Time
	err = db.Pool.QueryRow(ctx, `SELECT closed_at FROM rm.release WHERE release_id=$1`, id).Scan(&closedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return true, closedAt != nil, nil
}

// GetReleaseDetail returns one release with its release_requires entry IDs and predicate requirements.
func (db *DB) GetReleaseDetail(ctx context.Context, id uuid.UUID) (ReleaseDetail, error) {
	var d ReleaseDetail
	err := db.Pool.QueryRow(ctx, `
		SELECT release_id, label, policy_doc, created_by, opened_at, closed_at
		FROM rm.release WHERE release_id=$1`, id).
		Scan(&d.ReleaseID, &d.Label, &d.Policy, &d.CreatedBy, &d.OpenedAt, &d.ClosedAt)
	if err == pgx.ErrNoRows {
		return d, fmt.Errorf("release not found")
	}
	if err != nil {
		return d, err
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT rr.kind, rr.entry_id, q.predicate_doc
		FROM rm.release_requires rr
		LEFT JOIN rm.requirement q ON q.requirement_id = rr.requirement_id
		WHERE rr.release_id=$1
		ORDER BY rr.id ASC`, id)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	d.EntryIDs = []string{}
	d.Requirements = []ReleaseRequirement{}
	for rows.Next() {
		var kind string
		var eid *string
		var predRaw []byte
		if err := rows.Scan(&kind, &eid, &predRaw); err != nil {
			return d, err
		}
		if kind == "entry" && eid != nil && *eid != "" {
			d.EntryIDs = append(d.EntryIDs, *eid)
			idCopy := *eid
			d.Requirements = append(d.Requirements, ReleaseRequirement{CatalogEntryID: &idCopy})
		} else if kind == "requirement" && len(predRaw) > 0 {
			d.Requirements = append(d.Requirements, ReleaseRequirement{PredicateDoc: json.RawMessage(predRaw)})
		}
	}
	sort.Strings(d.EntryIDs)
	return d, rows.Err()
}

// OpsCreate is the preferred executorRef payload and/or archive escape hatch (ADR-0004/0007).
type OpsCreate struct {
	HostID      string
	ExecutorRef *ExecutorRef
	ArchiveURI  string
	ArchiveHash string
	Entrypoint  string
	RequestedBy string
	ParamsDoc   json.RawMessage
}

func (db *DB) CreateOps(ctx context.Context, in OpsCreate) (uuid.UUID, error) {
	return db.createOps(ctx, in, uuid.Nil)
}

// CreateOpsWithIntent is CreateOps plus the O1 ops.dispatch ack in the same
// transaction: the OpsJob and the acknowledged intent either both commit or
// neither does. The result doc records the ops id for later completion.
func (db *DB) CreateOpsWithIntent(ctx context.Context, in OpsCreate, actionID uuid.UUID) (uuid.UUID, error) {
	if actionID == uuid.Nil {
		return uuid.Nil, fmt.Errorf("actionId required for an intent-bound ops create (fail-closed)")
	}
	return db.createOps(ctx, in, actionID)
}

func (db *DB) createOps(ctx context.Context, in OpsCreate, actionID uuid.UUID) (uuid.UUID, error) {
	if in.HostID == "" || in.RequestedBy == "" {
		return uuid.Nil, fmt.Errorf("hostId and requestedBy required")
	}
	var execID *string
	var execRev *int
	if in.ExecutorRef != nil && in.ExecutorRef.ID != "" {
		id := in.ExecutorRef.ID
		rev := in.ExecutorRef.Rev
		if rev < 0 {
			return uuid.Nil, fmt.Errorf("executorRef.rev must be >= 0")
		}
		if err := db.ValidateExecutorRef(ctx, *in.ExecutorRef); err != nil {
			return uuid.Nil, err
		}
		execID, execRev = &id, &rev
	}
	uri, hash, entry := nullIfEmpty(in.ArchiveURI), nullIfEmpty(in.ArchiveHash), nullIfEmpty(in.Entrypoint)
	if execID == nil && (uri == nil || hash == nil || entry == nil) {
		return uuid.Nil, fmt.Errorf("provide executorRef or archiveUri+archiveHash+entrypoint")
	}
	id := uuid.New()
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.ops_job (
			ops_id, host_id, archive_uri, archive_hash, entrypoint,
			executor, executor_rev, params_doc, state, requested_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'queued',$9)`,
		id, in.HostID, uri, hash, entry, execID, execRev, nullJSON(in.ParamsDoc), in.RequestedBy); err != nil {
		return uuid.Nil, err
	}
	if actionID != uuid.Nil {
		resultDoc, _, err := intent.BuildDoc(map[string]any{"opsId": id.String()})
		if err != nil {
			return uuid.Nil, err
		}
		ct, err := tx.Exec(ctx, `
			UPDATE rm.operator_action
			SET status='acknowledged', ack_at=now(), outcome=$1, result_doc=$2
			WHERE action_id=$3 AND status='open'`,
			string(intent.OutcomeQueued), nullableJSON(resultDoc), actionID)
		if err != nil {
			return uuid.Nil, err
		}
		if ct.RowsAffected() != 1 {
			return uuid.Nil, fmt.Errorf("%w: operator action %s is not open (fail-closed)", ErrConflict, actionID)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (db *DB) GetOps(ctx context.Context, id uuid.UUID) (map[string]any, error) {
	var hostID, state, by string
	var uri, hash, entry, evidence, execID *string
	var execRev *int
	var params []byte
	var created time.Time
	err := db.Pool.QueryRow(ctx, `
		SELECT host_id, archive_uri, archive_hash, entrypoint, executor, executor_rev,
		       COALESCE(params_doc,'{}'), state, evidence_uri, requested_by, created_at
		FROM rm.ops_job WHERE ops_id=$1`, id).
		Scan(&hostID, &uri, &hash, &entry, &execID, &execRev, &params, &state, &evidence, &by, &created)
	if err != nil {
		return nil, err
	}
	out := map[string]any{
		"opsId": id, "hostId": hostID, "state": state, "requestedBy": by,
		"paramsDoc": json.RawMessage(params), "createdAt": created.UTC(),
	}
	if uri != nil {
		out["archiveUri"] = *uri
	}
	if hash != nil {
		out["archiveHash"] = *hash
	}
	if entry != nil {
		out["entrypoint"] = *entry
	}
	if evidence != nil {
		out["evidenceUri"] = *evidence
	}
	if execID != nil && execRev != nil {
		out["executorRef"] = map[string]any{"id": *execID, "rev": *execRev}
	}
	return out, nil
}

// ListOpsJobs returns non-terminal ops jobs for a host (for /due).
func (db *DB) ListOpsJobs(ctx context.Context, hostID string) ([]map[string]any, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT ops_id, host_id, archive_uri, archive_hash, entrypoint, executor, executor_rev,
		       COALESCE(params_doc,'{}'), state
		FROM rm.ops_job
		WHERE host_id=$1 AND state NOT IN `+terminalJobStates+`
		ORDER BY created_at, ops_id`, hostID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var opsID uuid.UUID
		var h, state string
		var uri, hash, entry, execID *string
		var execRev *int
		var params []byte
		if err := rows.Scan(&opsID, &h, &uri, &hash, &entry, &execID, &execRev, &params, &state); err != nil {
			return nil, err
		}
		m := map[string]any{
			"opsId": opsID.String(), "hostId": h, "state": state, "paramsDoc": json.RawMessage(params),
		}
		if uri != nil {
			m["archiveUri"] = *uri
		}
		if hash != nil {
			m["archiveHash"] = *hash
		}
		if entry != nil {
			m["entrypoint"] = *entry
		}
		if execID != nil && execRev != nil {
			m["executorRef"] = map[string]any{"id": *execID, "rev": *execRev}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListOps returns recent ops jobs, newest first, in the GetOps shape.
func (db *DB) ListOps(ctx context.Context, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT ops_id, host_id, archive_uri, archive_hash, entrypoint, executor, executor_rev,
		       COALESCE(params_doc,'{}'), state, evidence_uri, requested_by, created_at
		FROM rm.ops_job
		ORDER BY created_at DESC, ops_id
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var opsID uuid.UUID
		var hostID, state, by string
		var uri, hash, entry, evidence, execID *string
		var execRev *int
		var params []byte
		var created time.Time
		if err := rows.Scan(&opsID, &hostID, &uri, &hash, &entry, &execID, &execRev,
			&params, &state, &evidence, &by, &created); err != nil {
			return nil, err
		}
		m := map[string]any{
			"opsId": opsID.String(), "hostId": hostID, "state": state,
			"requestedBy": by, "paramsDoc": json.RawMessage(params),
			"createdAt": created.UTC(),
		}
		if uri != nil {
			m["archiveUri"] = *uri
		}
		if hash != nil {
			m["archiveHash"] = *hash
		}
		if entry != nil {
			m["entrypoint"] = *entry
		}
		if evidence != nil {
			m["evidenceUri"] = *evidence
		}
		if execID != nil && execRev != nil {
			m["executorRef"] = map[string]any{"id": *execID, "rev": *execRev}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListInstallJobsHistory returns all install jobs for a host (terminal
// included), newest first — the Diagnosis drill-down.
func (db *DB) ListInstallJobsHistory(ctx context.Context, hostID string, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT job_id, host_id, entry_id, rev, state, plan_digest, transition_id,
		       last_exit_code, error_message, reboot_pending, confirmed_at, confirmed_by, updated_at,
		       progress_step_index, progress_step_total, progress_label, progress_pct, last_progress_at,
		       compensation_status, compensation_evidence_uri, compensation_at
		FROM rm.install_job
		WHERE host_id=$1
		ORDER BY updated_at DESC, job_id
		LIMIT $2`, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var jobID uuid.UUID
		var h, entryID, state string
		var rev int
		var digest, errMsg, confBy *string
		var transitionID *uuid.UUID
		var exitCode *int
		var rebootPending bool
		var confAt *time.Time
		var updated time.Time
		var progress jobProgress
		var compStatus, compEvidence *string
		var compAt *time.Time
		if err := rows.Scan(&jobID, &h, &entryID, &rev, &state, &digest, &transitionID,
			&exitCode, &errMsg, &rebootPending, &confAt, &confBy, &updated,
			&progress.StepIndex, &progress.StepTotal, &progress.Label, &progress.Pct, &progress.LastAt,
			&compStatus, &compEvidence, &compAt); err != nil {
			return nil, err
		}
		m := map[string]any{
			"jobId": jobID.String(), "hostId": h, "entryId": entryID, "rev": rev,
			"state": state, "rebootPending": rebootPending, "updatedAt": updated.UTC(),
		}
		if digest != nil {
			m["planDigest"] = *digest
		}
		if transitionID != nil {
			m["transitionId"] = transitionID.String()
		}
		if exitCode != nil {
			m["exitCode"] = *exitCode
		}
		if errMsg != nil && *errMsg != "" {
			m["errorMessage"] = *errMsg
		}
		if confAt != nil {
			m["confirmedAt"] = confAt.UTC()
		}
		if confBy != nil && *confBy != "" {
			m["confirmedBy"] = *confBy
		}
		progress.apply(m)
		if compStatus != nil && *compStatus != "" {
			m["compensationStatus"] = *compStatus
		}
		if compEvidence != nil && *compEvidence != "" {
			m["compensationEvidenceUri"] = *compEvidence
		}
		if compAt != nil {
			m["compensationAt"] = compAt.UTC()
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListOpsJobsHistory returns all ops jobs for a host (terminal included),
// newest first, in the GetOps shape.
func (db *DB) ListOpsJobsHistory(ctx context.Context, hostID string, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT ops_id, host_id, archive_uri, archive_hash, entrypoint, executor, executor_rev,
		       COALESCE(params_doc,'{}'), state, evidence_uri, requested_by, created_at
		FROM rm.ops_job
		WHERE host_id=$1
		ORDER BY created_at DESC, ops_id
		LIMIT $2`, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var opsID uuid.UUID
		var h, state, by string
		var uri, hash, entry, evidence, execID *string
		var execRev *int
		var params []byte
		var created time.Time
		if err := rows.Scan(&opsID, &h, &uri, &hash, &entry, &execID, &execRev,
			&params, &state, &evidence, &by, &created); err != nil {
			return nil, err
		}
		m := map[string]any{
			"opsId": opsID.String(), "hostId": h, "state": state,
			"requestedBy": by, "paramsDoc": json.RawMessage(params),
			"createdAt": created.UTC(),
		}
		if uri != nil {
			m["archiveUri"] = *uri
		}
		if hash != nil {
			m["archiveHash"] = *hash
		}
		if entry != nil {
			m["entrypoint"] = *entry
		}
		if evidence != nil {
			m["evidenceUri"] = *evidence
		}
		if execID != nil && execRev != nil {
			m["executorRef"] = map[string]any{"id": *execID, "rev": *execRev}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListHostEvents returns audit events touching a host — the host itself, its
// install jobs, or its ops jobs — newest first.
func (db *DB) ListHostEvents(ctx context.Context, hostID string, limit int) ([]map[string]any, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT event_id, at, actor, action, subject, payload
		FROM rm.audit_event
		WHERE subject = $1 OR actor = $1
		   OR subject IN (SELECT job_id::text FROM rm.install_job WHERE host_id=$1)
		   OR subject IN (SELECT ops_id::text FROM rm.ops_job WHERE host_id=$1)
		ORDER BY at DESC, event_id
		LIMIT $2`, hostID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var eventID uuid.UUID
		var at time.Time
		var actor, action string
		var subject *string
		var payload []byte
		if err := rows.Scan(&eventID, &at, &actor, &action, &subject, &payload); err != nil {
			return nil, err
		}
		m := map[string]any{
			"eventId": eventID.String(), "at": at.UTC(),
			"actor": actor, "action": action,
			"payloadDoc": json.RawMessage(payload),
		}
		if subject != nil {
			m["subject"] = *subject
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// TransitionOps updates ops job state (and optional evidence). Terminal states match install jobs.
func (db *DB) TransitionOps(ctx context.Context, opsID uuid.UUID, toState string, evidenceURI string) error {
	return db.TransitionOpsWithPhase(ctx, opsID, toState, evidenceURI, "")
}

// TransitionOpsWithPhase is TransitionOps plus the optional O6 self-update
// phase (staged|applying|healthy|rolled-back|failed). An empty phase keeps the
// stored value.
func (db *DB) TransitionOpsWithPhase(ctx context.Context, opsID uuid.UUID, toState string, evidenceURI, phase string) error {
	switch toState {
	case "queued", "installing", "succeeded", "failed", "cancelled":
	default:
		return fmt.Errorf("invalid ops state %q", toState)
	}
	switch phase {
	case "", "staged", "applying", "healthy", "rolled-back", "failed":
	default:
		return fmt.Errorf("invalid self-update phase %q (fail-closed)", phase)
	}
	var evidence any
	if evidenceURI != "" {
		evidence = evidenceURI
	}
	ct, err := db.Pool.Exec(ctx, `
		UPDATE rm.ops_job SET state=$1, evidence_uri=COALESCE($2, evidence_uri),
			self_update_phase=COALESCE($3, self_update_phase)
		WHERE ops_id=$4`, toState, evidence, nullIfEmpty(phase), opsID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("ops job not found")
	}
	return nil
}

// GetLatestSelfUpdate returns the newest OpsJob for hostID whose executor is
// exec.self_update, in the self-update status shape.
func (db *DB) GetLatestSelfUpdate(ctx context.Context, hostID string) (map[string]any, bool, error) {
	var (
		opsID    uuid.UUID
		state    string
		phase    *string
		evidence *string
		params   []byte
		created  time.Time
	)
	err := db.Pool.QueryRow(ctx, `
		SELECT ops_id, state, self_update_phase, evidence_uri, COALESCE(params_doc,'{}'), created_at
		FROM rm.ops_job
		WHERE host_id=$1 AND executor='exec.self_update'
		ORDER BY created_at DESC, ops_id DESC
		LIMIT 1`, hostID).Scan(&opsID, &state, &phase, &evidence, &params, &created)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	out := map[string]any{
		"opsId": opsID.String(), "hostId": hostID, "state": state,
		"phase":     derivedSelfUpdatePhase(state, phase),
		"paramsDoc": json.RawMessage(params), "createdAt": created.UTC(),
	}
	if evidence != nil {
		out["evidenceUri"] = *evidence
	}
	return out, true, nil
}

// derivedSelfUpdatePhase maps the one execution vocabulary (OpsJob state) to
// the operator-facing self-update phase. A detailed Agent phase wins; the state
// is the fail-closed fallback.
func derivedSelfUpdatePhase(state string, phase *string) string {
	if phase != nil && *phase != "" {
		return *phase
	}
	switch state {
	case "queued":
		return "staged"
	case "installing":
		return "applying"
	case "succeeded":
		return "healthy"
	case "failed", "cancelled":
		return "failed"
	default:
		return "unknown"
	}
}

// ExecutorAssetRow is a published executor (or pack) asset registry row.
type ExecutorAssetRow struct {
	ID           string          `json:"id"`
	Rev          int             `json:"rev"`
	ContentHash  string          `json:"contentHash"`
	Format       string          `json:"format"`
	ParamsSchema json.RawMessage `json:"paramsSchema,omitempty"`
}

// PublishExecutor registers immutable (id, rev) → content hash (P4 / ADR-0007).
// Re-publishing the exact same contentHash is idempotent; changing contentHash returns ErrConflict.
// Archive packs must use PublishExecutorWithManifest so the manifest index row
// lands in the same transaction (ADR-0010 §8).
func (db *DB) PublishExecutor(ctx context.Context, r ExecutorAssetRow) error {
	return db.publishExecutor(ctx, r, nil, nil, nil)
}

// PublishExecutorWithManifest publishes an ext.* archive pack asset and its
// validated manifest/provides index row in one transaction. Re-publishing the
// same contentHash is idempotent and self-heals a missing manifest row.
func (db *DB) PublishExecutorWithManifest(ctx context.Context, r ExecutorAssetRow, m ExtensionManifestRow) error {
	return db.publishExecutor(ctx, r, &m, nil, nil)
}

// PublishExecutorWithManifestAndProposals publishes an ext.* archive pack, its
// manifest index row, and the admission proposals the pack declares, in one
// transaction (C5/M4 work 1/2). A proposal failure rolls the pack back: a pack
// whose edges could not be recorded is not indexed.
//
// The proposal write is idempotent: an identical parameter re-proposal is a
// no-op and a provider edge insert uses ON CONFLICT DO NOTHING, so re-publishing
// the same contentHash never duplicates a row, resurrects a revoked edge, or
// appends audit noise.
func (db *DB) PublishExecutorWithManifestAndProposals(ctx context.Context, r ExecutorAssetRow, m ExtensionManifestRow, proposals []ProposalInput, edges []ProviderProposal) error {
	return db.publishExecutor(ctx, r, &m, proposals, edges)
}

func (db *DB) publishExecutor(ctx context.Context, r ExecutorAssetRow, m *ExtensionManifestRow, proposals []ProposalInput, edges []ProviderProposal) error {
	if r.ID == "" || r.ContentHash == "" {
		return fmt.Errorf("id and contentHash required")
	}
	if r.Format == "" {
		r.Format = "manifest"
	}
	if r.Rev < 0 {
		return fmt.Errorf("rev must be >= 0")
	}
	r.ContentHash = strings.ToLower(strings.TrimSpace(r.ContentHash))

	if r.Format == "archive" {
		if !strings.HasPrefix(r.ID, "ext.") {
			return fmt.Errorf("format archive is valid only for ext.* pack bundles (exec.* archives are rejected)")
		}
		if m == nil {
			return fmt.Errorf("pack bundle %s@%d requires a validated manifest index (fail-closed)", r.ID, r.Rev)
		}
	} else if m != nil {
		return fmt.Errorf("extension manifest index is valid only for format archive (got %q)", r.Format)
	}
	if m != nil {
		if m.PackID != r.ID || m.Rev != r.Rev {
			return fmt.Errorf("manifest index %s@%d does not match asset %s@%d (fail-closed)",
				m.PackID, m.Rev, r.ID, r.Rev)
		}
		if len(m.ManifestHash) != 64 || len(m.ManifestJSON) == 0 || len(m.ProvidesJSON) == 0 {
			return fmt.Errorf("manifest index %s@%d is incomplete (fail-closed)", r.ID, r.Rev)
		}
		if hasJSON(m.SignatureJSON) {
			var sig packsig.Signature
			if err := json.Unmarshal(m.SignatureJSON, &sig); err != nil {
				return fmt.Errorf("manifest index %s@%d: signature: %w (fail-closed)", r.ID, r.Rev, err)
			}
			if err := sig.Validate(); err != nil {
				return fmt.Errorf("manifest index %s@%d: %w", r.ID, r.Rev, err)
			}
			if strings.TrimSpace(m.SigningKeyID) == "" {
				return fmt.Errorf("manifest index %s@%d: signature without signing key id (fail-closed)", r.ID, r.Rev)
			}
			if sig.KeyID != m.SigningKeyID {
				return fmt.Errorf("manifest index %s@%d: signature key id %q does not match signing key id %q (fail-closed)",
					r.ID, r.Rev, sig.KeyID, m.SigningKeyID)
			}
			if !strings.EqualFold(strings.TrimSpace(m.SignedHash), r.ContentHash) {
				return fmt.Errorf("manifest index %s@%d: signed hash %q does not match content hash %s (fail-closed)",
					r.ID, r.Rev, m.SignedHash, r.ContentHash)
			}
		} else if strings.TrimSpace(m.SigningKeyID) != "" || strings.TrimSpace(m.SignedHash) != "" {
			return fmt.Errorf("manifest index %s@%d: signing key id/signed hash without a signature (fail-closed)", r.ID, r.Rev)
		}
	}

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var existingHash, existingFormat string
	err = tx.QueryRow(ctx, `
		SELECT content_hash, format FROM rm.executor_asset
		WHERE executor_id=$1 AND rev=$2`, r.ID, r.Rev).Scan(&existingHash, &existingFormat)
	switch {
	case err == nil:
		if !strings.EqualFold(existingHash, r.ContentHash) {
			return fmt.Errorf("%w: executor %s@%d already exists with contentHash %s (P4 immutable)",
				ErrConflict, r.ID, r.Rev, existingHash)
		}
		if existingFormat != r.Format {
			return fmt.Errorf("%w: executor %s@%d already exists with format %s (P4 immutable)",
				ErrConflict, r.ID, r.Rev, existingFormat)
		}
	case errors.Is(err, pgx.ErrNoRows):
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.executor_asset (executor_id, rev, content_hash, format, params_schema)
			VALUES ($1,$2,$3,$4,$5)`,
			r.ID, r.Rev, r.ContentHash, r.Format, nullJSON(r.ParamsSchema)); err != nil {
			return err
		}
	default:
		return err
	}

	if m != nil {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.extension_manifest (
				pack_id, rev, manifest_hash, manifest_json, provides_json,
				signature_json, signing_key_id, signed_hash, validated_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
			ON CONFLICT (pack_id, rev) DO UPDATE SET
				manifest_hash  = EXCLUDED.manifest_hash,
				manifest_json  = EXCLUDED.manifest_json,
				provides_json  = EXCLUDED.provides_json,
				signature_json = COALESCE(EXCLUDED.signature_json, rm.extension_manifest.signature_json),
				signing_key_id = COALESCE(EXCLUDED.signing_key_id, rm.extension_manifest.signing_key_id),
				signed_hash    = COALESCE(EXCLUDED.signed_hash, rm.extension_manifest.signed_hash),
				validated_at   = now()
			WHERE rm.extension_manifest.manifest_hash <> EXCLUDED.manifest_hash
			   OR rm.extension_manifest.manifest_json <> EXCLUDED.manifest_json
			   OR rm.extension_manifest.provides_json <> EXCLUDED.provides_json
			   OR COALESCE(EXCLUDED.signature_json, rm.extension_manifest.signature_json) IS DISTINCT FROM rm.extension_manifest.signature_json
			   OR COALESCE(EXCLUDED.signing_key_id, rm.extension_manifest.signing_key_id) IS DISTINCT FROM rm.extension_manifest.signing_key_id
			   OR COALESCE(EXCLUDED.signed_hash, rm.extension_manifest.signed_hash) IS DISTINCT FROM rm.extension_manifest.signed_hash`,
			m.PackID, m.Rev, m.ManifestHash, m.ManifestJSON, m.ProvidesJSON,
			nullableJSON(m.SignatureJSON), nullableText(m.SigningKeyID), nullableText(m.SignedHash)); err != nil {
			return err
		}
	}

	// C5/M4: the pack's admission proposals land in the same transaction as the
	// asset and manifest rows. A failure rolls the pack back, so an indexed pack
	// always has its edges recorded.
	if len(proposals) > 0 || len(edges) > 0 {
		if m == nil {
			return fmt.Errorf("admission proposals require a validated manifest index (fail-closed)")
		}
		if err := lockAdmissionTx(ctx, tx); err != nil {
			return err
		}
		for _, in := range proposals {
			if in.PackID != r.ID || in.PackRev != r.Rev {
				return fmt.Errorf("proposal %s@%d belongs to pack %s@%d, not %s@%d (fail-closed)",
					in.Contract.ID, in.Contract.SchemaVersion, in.PackID, in.PackRev, r.ID, r.Rev)
			}
			if strings.TrimSpace(in.ProposerKind) == "" {
				in.ProposerKind = ProposerKindPack
			}
			if _, err := proposeParameterTx(ctx, tx, in); err != nil {
				return err
			}
		}
		for _, edge := range edges {
			if edge.PackID != r.ID || edge.Rev != r.Rev {
				return fmt.Errorf("provider edge %s@%d belongs to pack %s@%d, not %s@%d (fail-closed)",
					edge.ParameterID, edge.SchemaVersion, edge.PackID, edge.Rev, r.ID, r.Rev)
			}
			if err := proposeProviderEdgeTx(ctx, tx, edge); err != nil {
				return err
			}
		}
	}

	return tx.Commit(ctx)
}

// GetExecutor loads one executor asset registry row.
func (db *DB) GetExecutor(ctx context.Context, id string, rev int) (ExecutorAssetRow, error) {
	var r ExecutorAssetRow
	err := db.Pool.QueryRow(ctx, `
		SELECT executor_id, rev, content_hash, format, COALESCE(params_schema,'{}')
		FROM rm.executor_asset WHERE executor_id=$1 AND rev=$2`, id, rev).
		Scan(&r.ID, &r.Rev, &r.ContentHash, &r.Format, &r.ParamsSchema)
	if err != nil {
		return r, err
	}
	return r, nil
}

// ExtensionPin is a fleet-wide Gallery pin (ADR-0007 §9).
type ExtensionPin struct {
	PackID    string  `json:"packId"`
	PinnedRev int     `json:"pinnedRev"`
	Enabled   bool    `json:"enabled"`
	UpdatedBy *string `json:"updatedBy,omitempty"`
}

// ExtensionGalleryRow is an index row for Portal Gallery (asset + optional pin).
// Provides are resolved per rev: latestProvides from the latest rev and
// pinnedProvides from the pinned rev (ADR-0010 §8).
type ExtensionGalleryRow struct {
	PackID            string        `json:"packId"`
	LatestRev         int           `json:"latestRev"`
	ContentHash       string        `json:"contentHash"`
	Format            string        `json:"format"`
	PinnedRev         *int          `json:"pinnedRev,omitempty"`
	PinnedContentHash *string       `json:"pinnedContentHash,omitempty"`
	Enabled           *bool         `json:"enabled,omitempty"`
	UpdatedBy         *string       `json:"updatedBy,omitempty"`
	LatestProvides    *PackProvides `json:"latestProvides,omitempty"`
	PinnedProvides    *PackProvides `json:"pinnedProvides,omitempty"`
	Capabilities      []string      `json:"capabilities,omitempty"`
}

// EnabledPack is the Agent-facing enabled pin with resolved content hash and
// the provides projection at the pinned rev (not the latest rev).
type EnabledPack struct {
	ID          string        `json:"id"`
	Rev         int           `json:"rev"`
	ContentHash string        `json:"contentHash,omitempty"`
	Provides    *PackProvides `json:"provides,omitempty"`
	// ParameterProvides is the pack's parameter provides edge set (id,
	// schemaVersion) at the pinned rev. It is not part of the /due wire shape:
	// the admission projection keys a provider edge by (id, schemaVersion,
	// pack, rev), and a probe declaration carries no schemaVersion of its own.
	ParameterProvides []ParameterDecl `json:"-"`
	// Signature and SigningKeyID are the pinned rev's detached pack signature
	// (ADR-0010 §10, F3). They are omitted for unsigned packs.
	Signature    *packsig.Signature `json:"signature,omitempty"`
	SigningKeyID string             `json:"signingKeyId,omitempty"`
}

// UpsertExtensionPin pins a pack rev and sets enablement (fleet-wide v1).
func (db *DB) UpsertExtensionPin(ctx context.Context, pin ExtensionPin) (ExecutorAssetRow, error) {
	if pin.PackID == "" {
		return ExecutorAssetRow{}, fmt.Errorf("packId required")
	}
	if !strings.HasPrefix(pin.PackID, "ext.") {
		return ExecutorAssetRow{}, fmt.Errorf("packId must use ext.* namespace")
	}
	if pin.PinnedRev < 0 {
		return ExecutorAssetRow{}, fmt.Errorf("pinnedRev must be >= 0")
	}
	asset, err := db.GetExecutor(ctx, pin.PackID, pin.PinnedRev)
	if err != nil {
		if err == pgx.ErrNoRows {
			return ExecutorAssetRow{}, fmt.Errorf("pack %s@%d not in executor asset registry", pin.PackID, pin.PinnedRev)
		}
		return ExecutorAssetRow{}, err
	}
	_, err = db.Pool.Exec(ctx, `
		INSERT INTO rm.extension_pin (pack_id, pinned_rev, enabled, updated_by, updated_at)
		VALUES ($1,$2,$3,$4,now())
		ON CONFLICT (pack_id) DO UPDATE SET
			pinned_rev = EXCLUDED.pinned_rev,
			enabled = EXCLUDED.enabled,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()`,
		pin.PackID, pin.PinnedRev, pin.Enabled, pin.UpdatedBy)
	return asset, err
}

// ListExtensionGallery returns ext.* assets (latest rev) left-joined to pins,
// with provides resolved for the latest and pinned revs (ADR-0010 §8).
func (db *DB) ListExtensionGallery(ctx context.Context) ([]ExtensionGalleryRow, error) {
	rows, err := db.Pool.Query(ctx, `
		WITH latest AS (
			SELECT DISTINCT ON (executor_id)
				executor_id, rev, content_hash, format
			FROM rm.executor_asset
			WHERE executor_id LIKE 'ext.%'
			ORDER BY executor_id, rev DESC
		)
		SELECT l.executor_id, l.rev, l.content_hash, l.format,
		       p.pinned_rev, p.enabled, p.updated_by,
		       pa.content_hash, pa.format,
		       lm.provides_json, lm.manifest_json,
		       pm.provides_json, pm.manifest_json
		FROM latest l
		LEFT JOIN rm.extension_pin p ON p.pack_id = l.executor_id
		LEFT JOIN rm.executor_asset pa
		  ON pa.executor_id = p.pack_id AND pa.rev = p.pinned_rev
		LEFT JOIN rm.extension_manifest lm
		  ON lm.pack_id = l.executor_id AND lm.rev = l.rev
		LEFT JOIN rm.extension_manifest pm
		  ON pm.pack_id = p.pack_id AND pm.rev = p.pinned_rev
		ORDER BY l.executor_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExtensionGalleryRow{}
	for rows.Next() {
		var r ExtensionGalleryRow
		var pinnedRev *int
		var enabled *bool
		var updatedBy *string
		var pinnedHash, pinnedFormat *string
		var latestProvidesRaw, latestManifestRaw []byte
		var pinnedProvidesRaw, pinnedManifestRaw []byte
		if err := rows.Scan(&r.PackID, &r.LatestRev, &r.ContentHash, &r.Format,
			&pinnedRev, &enabled, &updatedBy,
			&pinnedHash, &pinnedFormat,
			&latestProvidesRaw, &latestManifestRaw,
			&pinnedProvidesRaw, &pinnedManifestRaw); err != nil {
			return nil, err
		}
		r.PinnedRev = pinnedRev
		r.Enabled = enabled
		r.UpdatedBy = updatedBy
		r.PinnedContentHash = pinnedHash

		if len(latestProvidesRaw) > 0 {
			provides, err := decodeProvides(latestProvidesRaw)
			if err != nil {
				return nil, fmt.Errorf("pack %s@%d: %w", r.PackID, r.LatestRev, err)
			}
			r.LatestProvides = &provides
		} else if isLegacyPackFormat(r.Format) {
			provides := SynthesizedProvides(r.PackID)
			r.LatestProvides = &provides
		}
		if pinnedRev != nil {
			if len(pinnedProvidesRaw) > 0 {
				provides, err := decodeProvides(pinnedProvidesRaw)
				if err != nil {
					return nil, fmt.Errorf("pack %s@%d: %w", r.PackID, *pinnedRev, err)
				}
				r.PinnedProvides = &provides
			} else if pinnedFormat != nil && isLegacyPackFormat(*pinnedFormat) {
				provides := SynthesizedProvides(r.PackID)
				r.PinnedProvides = &provides
			}
		}

		latestCaps, err := manifestCapabilities(latestManifestRaw)
		if err != nil {
			return nil, fmt.Errorf("pack %s@%d: %w", r.PackID, r.LatestRev, err)
		}
		pinnedCaps, err := manifestCapabilities(pinnedManifestRaw)
		if err != nil {
			return nil, fmt.Errorf("pack %s: %w", r.PackID, err)
		}
		if caps := mergeCapabilities(latestCaps, pinnedCaps); len(caps) > 0 {
			r.Capabilities = caps
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListEnabledPacks returns enabled pins with content hashes for /due. Provides
// are joined at the pinned rev (ADR-0010 §8); legacy packs synthesize the pack
// itself as a whole executor. Archive packs without a manifest index omit
// provides so older rows keep the Agent lazy-inspection compatibility path.
func (db *DB) ListEnabledPacks(ctx context.Context) ([]EnabledPack, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT p.pack_id, p.pinned_rev, COALESCE(a.content_hash,''), a.format,
		       m.provides_json, m.manifest_json, m.signature_json, COALESCE(m.signing_key_id,'')
		FROM rm.extension_pin p
		LEFT JOIN rm.executor_asset a
		  ON a.executor_id = p.pack_id AND a.rev = p.pinned_rev
		LEFT JOIN rm.extension_manifest m
		  ON m.pack_id = p.pack_id AND m.rev = p.pinned_rev
		WHERE p.enabled
		ORDER BY p.pack_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EnabledPack{}
	for rows.Next() {
		var e EnabledPack
		var format *string
		var providesRaw, manifestRaw, signatureRaw []byte
		if err := rows.Scan(&e.ID, &e.Rev, &e.ContentHash, &format, &providesRaw,
			&manifestRaw, &signatureRaw, &e.SigningKeyID); err != nil {
			return nil, err
		}
		if len(providesRaw) > 0 {
			provides, err := decodeProvides(providesRaw)
			if err != nil {
				return nil, fmt.Errorf("pack %s@%d: %w", e.ID, e.Rev, err)
			}
			e.Provides = &provides
		} else if format != nil && isLegacyPackFormat(*format) {
			provides := SynthesizedProvides(e.ID)
			e.Provides = &provides
		}
		if len(manifestRaw) > 0 {
			provides, err := parameterProvidesFromManifest(manifestRaw)
			if err != nil {
				return nil, fmt.Errorf("pack %s@%d: %w", e.ID, e.Rev, err)
			}
			e.ParameterProvides = provides
		}
		if hasJSON(signatureRaw) {
			var sig packsig.Signature
			if err := json.Unmarshal(signatureRaw, &sig); err != nil {
				return nil, fmt.Errorf("pack %s@%d: stored signature is malformed: %w (fail-closed)", e.ID, e.Rev, err)
			}
			if err := sig.Validate(); err != nil {
				return nil, fmt.Errorf("pack %s@%d: stored signature: %w", e.ID, e.Rev, err)
			}
			if strings.TrimSpace(e.SigningKeyID) == "" {
				return nil, fmt.Errorf("pack %s@%d: stored signature has no signing key id (fail-closed)", e.ID, e.Rev)
			}
			e.Signature = &sig
		} else {
			e.SigningKeyID = ""
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// EntriesAsMatcher converts catalog rows to matcher entries.
// compensationFromRow parses the optional O6 declaration. A malformed stored
// declaration is a fail-closed catalog error, never silently ignored.
func compensationFromRow(r CatalogRow) (*matcher.Compensation, error) {
	if len(r.CompensationRef) == 0 || string(r.CompensationRef) == "null" || string(r.CompensationRef) == "{}" {
		return nil, nil
	}
	var ref ExecutorRef
	if err := json.Unmarshal(r.CompensationRef, &ref); err != nil {
		return nil, err
	}
	if strings.TrimSpace(ref.ID) == "" {
		return nil, fmt.Errorf("compensationRef.id is required")
	}
	if ref.Rev <= 0 {
		ref.Rev = 1
	}
	var params map[string]any
	if len(r.CompensationOps) > 0 && string(r.CompensationOps) != "null" {
		if err := json.Unmarshal(r.CompensationOps, &params); err != nil {
			return nil, err
		}
	}
	return &matcher.Compensation{ExecutorID: ref.ID, ExecutorRev: ref.Rev, Params: params}, nil
}

func EntriesAsMatcher(rows []CatalogRow) ([]matcher.Entry, error) {
	out := make([]matcher.Entry, 0, len(rows))
	for _, r := range rows {
		var when, req matcher.PredicateDoc
		if err := json.Unmarshal(nullJSON(r.WhenDoc), &when); err != nil {
			return nil, fmt.Errorf("catalog entry %s@%d whenDoc: %w", r.EntryID, r.Rev, err)
		}
		// Fail closed (P9): malformed docs must never degrade into empty
		// (vacuously true) predicates.
		if err := json.Unmarshal(nullJSON(r.RequiresDoc), &req); err != nil {
			return nil, fmt.Errorf("catalog entry %s@%d requiresDoc: %w", r.EntryID, r.Rev, err)
		}
		var adv map[string]any
		if err := json.Unmarshal(nullJSON(r.AdvancesDoc), &adv); err != nil {
			return nil, fmt.Errorf("catalog entry %s@%d advancesDoc: %w", r.EntryID, r.Rev, err)
		}
		var params map[string]any
		if err := json.Unmarshal(nullJSON(r.ParamsDoc), &params); err != nil {
			return nil, fmt.Errorf("catalog entry %s@%d paramsDoc: %w", r.EntryID, r.Rev, err)
		}
		e := matcher.Entry{
			ID: r.EntryID, Family: r.Family, Rev: r.Rev, Priority: r.Priority,
			When: when, Requires: req, Offer: r.OfferMode, Start: r.StartMode,
			Replaces: r.Replaces, Advances: adv,
			ExecutorID: r.ExecutorRef.ID, ExecutorRev: r.ExecutorRef.Rev, Params: params,
			SchemaVersion: r.SchemaVersion,
		}
		if r.Compensable || len(r.CompensationRef) > 0 {
			comp, err := compensationFromRow(r)
			if err != nil {
				return nil, fmt.Errorf("catalog entry %s@%d compensation: %w", r.EntryID, r.Rev, err)
			}
			e.Compensable = comp != nil
			e.Compensation = comp
		}
		if r.ContentHash != nil {
			e.ContentHash = *r.ContentHash
		}
		if r.ArtifactURI != nil {
			e.ArtifactURI = *r.ArtifactURI
		}
		out = append(out, e)
	}
	return out, nil
}
