package store

// Control-plane parameter catalog revisions (C5/M2).
//
// A revision is an immutable, content-addressed parameter catalog document.
// document_json stores the canonical bytes and digest is their identity;
// jsonb is never the source of truth because it does not preserve key order or
// whitespace (the stored bytes would stop hashing to the stored digest).
//
// parseCatalogRevision is the one validator: it parses with pkg/paramcatalog,
// re-canonicalizes, and requires both the bytes and the digest to match
// exactly. validateCatalogRevision is its error-only wrapper for every read;
// SeedCatalogRevision uses the parsed catalog it returns. A row that fails
// validation is never served — the caller falls back to the embedded floor as
// a whole (I4).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/jackc/pgx/v5"
)

// Catalog revision sources.
const (
	CatalogRevisionSourceMigration = "migration"
	CatalogRevisionSourceImport    = "import"
)

// CatalogRevisionMigrationVersion is the migration that introduced the
// parameter catalog revision table; the embedded floor is seeded with it.
const CatalogRevisionMigrationVersion = "015_parameter_catalog.sql"

// CatalogRevisionSystemActor is the actor recorded on the startup seed.
const CatalogRevisionSystemActor = "system:catalog-migration"

// catalogRevisionLockKey serializes catalog revision seeding across Engine
// instances (pg_advisory_xact_lock). It is the fixed ASCII value "RELCAT01" as
// an int64; the value itself has no other meaning.
const catalogRevisionLockKey int64 = 0x52454c4341543031

var (
	// ErrCatalogRevisionNotFound signals an unknown catalog revision digest
	// (HTTP 404 in the M2 read surface).
	ErrCatalogRevisionNotFound = errors.New("catalog revision not found")

	// ErrCatalogRevisionInvalid signals a row whose stored document is not the
	// canonical form of its digest. The row is reported as found and never
	// served; the caller falls back to the embedded floor and logs.
	ErrCatalogRevisionInvalid = errors.New("catalog revision invalid")
)

// CatalogRevision is one immutable parameter catalog document. DocumentJSON
// holds the canonical bytes; ListCatalogRevisions leaves it nil to keep the
// list small.
type CatalogRevision struct {
	RevisionID       int64
	Digest           string
	SchemaVersion    int
	DocumentJSON     []byte
	SignatureJSON    json.RawMessage
	SigningKeyID     string
	Source           string
	MigrationVersion string
	CreatedAt        time.Time
	CreatedBy        string
	IsActive         bool
}

const catalogRevisionSelect = `revision_id, digest, schema_version, document_json,
	COALESCE(signature_json::text, ''), COALESCE(signing_key_id, ''), source,
	COALESCE(migration_version, ''), created_at, COALESCE(created_by, ''), is_active`

const catalogRevisionMetaSelect = `revision_id, digest, schema_version,
	COALESCE(signature_json::text, ''), COALESCE(signing_key_id, ''), source,
	COALESCE(migration_version, ''), created_at, COALESCE(created_by, ''), is_active`

// scanCatalogRevision scans a full row (document included).
func scanCatalogRevision(row pgx.Row) (CatalogRevision, error) {
	var (
		rev CatalogRevision
		doc string
		sig string
	)
	if err := row.Scan(&rev.RevisionID, &rev.Digest, &rev.SchemaVersion, &doc, &sig,
		&rev.SigningKeyID, &rev.Source, &rev.MigrationVersion, &rev.CreatedAt,
		&rev.CreatedBy, &rev.IsActive); err != nil {
		return CatalogRevision{}, err
	}
	rev.DocumentJSON = []byte(doc)
	if sig != "" {
		rev.SignatureJSON = json.RawMessage(sig)
	}
	return rev, nil
}

// scanCatalogRevisionMeta scans a row without the document.
func scanCatalogRevisionMeta(row pgx.Row) (CatalogRevision, error) {
	var (
		rev CatalogRevision
		sig string
	)
	if err := row.Scan(&rev.RevisionID, &rev.Digest, &rev.SchemaVersion, &sig,
		&rev.SigningKeyID, &rev.Source, &rev.MigrationVersion, &rev.CreatedAt,
		&rev.CreatedBy, &rev.IsActive); err != nil {
		return CatalogRevision{}, err
	}
	if sig != "" {
		rev.SignatureJSON = json.RawMessage(sig)
	}
	return rev, nil
}

// parseCatalogRevision validates a revision and returns the parsed catalog.
// The stored bytes must be exactly the canonical form and must hash to the
// stored digest; schema_version, when set, must match the document.
func parseCatalogRevision(rev CatalogRevision) (*paramcatalog.Catalog, error) {
	if strings.TrimSpace(rev.Digest) == "" {
		return nil, fmt.Errorf("%w: empty digest", ErrCatalogRevisionInvalid)
	}
	if len(rev.DocumentJSON) == 0 {
		return nil, fmt.Errorf("%w: empty document", ErrCatalogRevisionInvalid)
	}
	parsed, err := paramcatalog.Parse(rev.DocumentJSON)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCatalogRevisionInvalid, err)
	}
	canonical, err := paramcatalog.Canonical(parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCatalogRevisionInvalid, err)
	}
	if !bytes.Equal(canonical, rev.DocumentJSON) {
		return nil, fmt.Errorf("%w: document is not the canonical form", ErrCatalogRevisionInvalid)
	}
	if got := paramcatalog.CanonicalDigest(parsed); got != rev.Digest {
		return nil, fmt.Errorf("%w: digest %s does not match document %s", ErrCatalogRevisionInvalid, rev.Digest, got)
	}
	if rev.SchemaVersion != 0 && rev.SchemaVersion != parsed.SchemaVersion {
		return nil, fmt.Errorf("%w: schema version %d does not match document %d", ErrCatalogRevisionInvalid, rev.SchemaVersion, parsed.SchemaVersion)
	}
	return parsed, nil
}

// validateCatalogRevision is the single validator for the seed and every read.
func validateCatalogRevision(rev CatalogRevision) error {
	_, err := parseCatalogRevision(rev)
	return err
}

// SeedCatalogRevision inserts the revision if its digest is new and activates
// it only when no active revision exists. It never overrides an operator's
// active revision: a restart after an explicit activation is a no-op.
//
// Concurrent Engine starts serialize on a transaction-scoped advisory lock, so
// two seeders cannot race the "insert if absent, activate if none" sequence.
// It reports whether the row was inserted and whether it became active.
func (db *DB) SeedCatalogRevision(ctx context.Context, rev CatalogRevision) (seeded, activated bool, err error) {
	parsed, err := parseCatalogRevision(rev)
	if err != nil {
		return false, false, err
	}
	if strings.TrimSpace(rev.Source) == "" {
		return false, false, fmt.Errorf("catalog revision: source required (fail-closed)")
	}
	schemaVersion := rev.SchemaVersion
	if schemaVersion == 0 {
		schemaVersion = parsed.SchemaVersion
	}

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return false, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, catalogRevisionLockKey); err != nil {
		return false, false, fmt.Errorf("catalog revision seed lock: %w", err)
	}

	ct, err := tx.Exec(ctx, `
		INSERT INTO rm.parameter_catalog_revision (
			digest, schema_version, document_json, signature_json, signing_key_id,
			source, migration_version, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (digest) DO NOTHING`,
		rev.Digest, schemaVersion, string(rev.DocumentJSON), nullableJSON(rev.SignatureJSON),
		nullableText(rev.SigningKeyID), rev.Source, nullableText(rev.MigrationVersion),
		nullableText(rev.CreatedBy),
	)
	if err != nil {
		return false, false, err
	}
	seeded = ct.RowsAffected() > 0

	ct, err = tx.Exec(ctx, `
		UPDATE rm.parameter_catalog_revision SET is_active = true
		WHERE digest = $1
		  AND NOT EXISTS (SELECT 1 FROM rm.parameter_catalog_revision WHERE is_active)`,
		rev.Digest)
	if err != nil {
		return false, false, err
	}
	activated = ct.RowsAffected() > 0

	if err := tx.Commit(ctx); err != nil {
		return false, false, err
	}
	return seeded, activated, nil
}

// SeedEmbeddedCatalogRevision seeds the embedded floor as a revision. The
// document is the canonical form of pkg/paramcatalog.Load(), so the revision
// digest equals paramcatalog.EmbeddedVersion().
func (db *DB) SeedEmbeddedCatalogRevision(ctx context.Context) (seeded, activated bool, err error) {
	catalog, err := paramcatalog.Load()
	if err != nil {
		return false, false, fmt.Errorf("seed embedded catalog revision: %w", err)
	}
	canonical, err := paramcatalog.Canonical(catalog)
	if err != nil {
		return false, false, fmt.Errorf("seed embedded catalog revision: %w", err)
	}
	digest, err := paramcatalog.Digest(catalog)
	if err != nil {
		return false, false, fmt.Errorf("seed embedded catalog revision: %w", err)
	}
	return db.SeedCatalogRevision(ctx, CatalogRevision{
		Digest:           digest,
		SchemaVersion:    catalog.SchemaVersion,
		DocumentJSON:     canonical,
		Source:           CatalogRevisionSourceMigration,
		MigrationVersion: CatalogRevisionMigrationVersion,
		CreatedBy:        CatalogRevisionSystemActor,
	})
}

// ActiveCatalogRevision returns the active revision. When found is true the
// row exists; a corrupt row returns found=true together with
// ErrCatalogRevisionInvalid so the caller can fall back to the floor and log.
func (db *DB) ActiveCatalogRevision(ctx context.Context) (CatalogRevision, bool, error) {
	rev, err := scanCatalogRevision(db.Pool.QueryRow(ctx,
		`SELECT `+catalogRevisionSelect+` FROM rm.parameter_catalog_revision WHERE is_active`))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CatalogRevision{}, false, nil
		}
		return CatalogRevision{}, false, err
	}
	if err := validateCatalogRevision(rev); err != nil {
		return rev, true, err
	}
	return rev, true, nil
}

// GetCatalogRevision returns one revision by exact digest. A corrupt row
// returns found=true together with ErrCatalogRevisionInvalid.
func (db *DB) GetCatalogRevision(ctx context.Context, digest string) (CatalogRevision, bool, error) {
	if strings.TrimSpace(digest) == "" {
		return CatalogRevision{}, false, nil
	}
	rev, err := scanCatalogRevision(db.Pool.QueryRow(ctx,
		`SELECT `+catalogRevisionSelect+` FROM rm.parameter_catalog_revision WHERE digest = $1`, digest))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CatalogRevision{}, false, nil
		}
		return CatalogRevision{}, false, err
	}
	if err := validateCatalogRevision(rev); err != nil {
		return rev, true, err
	}
	return rev, true, nil
}

// ListCatalogRevisions returns revision metadata newest first
// (created_at DESC, revision_id DESC). DocumentJSON is left nil: the list is a
// metadata surface, and the canonical document is fetched by digest.
func (db *DB) ListCatalogRevisions(ctx context.Context) ([]CatalogRevision, error) {
	rows, err := db.Pool.Query(ctx,
		`SELECT `+catalogRevisionMetaSelect+` FROM rm.parameter_catalog_revision
		 ORDER BY created_at DESC, revision_id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CatalogRevision{}
	for rows.Next() {
		rev, err := scanCatalogRevisionMeta(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rev)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ActivateCatalogRevision makes digest the one active revision. The target is
// loaded FOR UPDATE and validated before anything changes; a missing digest is
// ErrCatalogRevisionNotFound and a corrupt one ErrCatalogRevisionInvalid. An
// already-active target is a no-op. The partial unique index on is_active is
// the backstop if two activations race.
//
// This writes no audit event: the M2 HTTP surface audits the operator action.
func (db *DB) ActivateCatalogRevision(ctx context.Context, digest string) error {
	if strings.TrimSpace(digest) == "" {
		return fmt.Errorf("%w: empty digest", ErrCatalogRevisionNotFound)
	}
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	rev, err := scanCatalogRevision(tx.QueryRow(ctx,
		`SELECT `+catalogRevisionSelect+` FROM rm.parameter_catalog_revision WHERE digest = $1 FOR UPDATE`, digest))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: %s", ErrCatalogRevisionNotFound, digest)
		}
		return err
	}
	if err := validateCatalogRevision(rev); err != nil {
		return err
	}
	if rev.IsActive {
		return tx.Commit(ctx)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE rm.parameter_catalog_revision SET is_active = false
		WHERE is_active AND digest <> $1`, digest); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE rm.parameter_catalog_revision SET is_active = true
		WHERE digest = $1`, digest); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
