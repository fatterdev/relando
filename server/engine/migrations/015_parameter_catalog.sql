-- C5/M2: control-plane parameter catalog revisions (D1, D10).
--
-- A revision is an immutable, content-addressed catalog document. The digest
-- is sha256("relando-vocabulary-v1\n" + canonical document) computed by
-- pkg/paramcatalog; the row is identified by that digest.
--
-- document_json stores the CANONICAL bytes as TEXT, never jsonb: jsonb does
-- not preserve key order or whitespace, so a re-serialized document would no
-- longer hash to the stored digest. The Engine verifies the bytes against the
-- digest on every read (store.validateCatalogRevision).
--
-- At most one row is active (partial unique index). The Engine seeds the
-- embedded floor at startup (source migration) and only activates it when no
-- active row exists, so a restart never overrides an operator's revision.
-- Activation is a single transaction that clears the current row then sets the
-- target; the partial index is the backstop.
CREATE TABLE IF NOT EXISTS rm.parameter_catalog_revision (
  revision_id       bigserial PRIMARY KEY,
  digest            text NOT NULL UNIQUE,
  schema_version    integer NOT NULL,
  document_json     text NOT NULL,
  signature_json    jsonb,
  signing_key_id    text,
  source            text NOT NULL,
  migration_version text,
  created_at        timestamptz NOT NULL DEFAULT now(),
  created_by        text,
  is_active         boolean NOT NULL DEFAULT false
);

-- At most one active revision: a unique index on a column that is only
-- indexed WHERE is_active, so two active rows cannot coexist.
CREATE UNIQUE INDEX IF NOT EXISTS parameter_catalog_revision_one_active_idx
  ON rm.parameter_catalog_revision (is_active) WHERE is_active;

-- ListCatalogRevisions reads metadata newest first.
CREATE INDEX IF NOT EXISTS parameter_catalog_revision_created_at_idx
  ON rm.parameter_catalog_revision (created_at DESC, revision_id DESC);
