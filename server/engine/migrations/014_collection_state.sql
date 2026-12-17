-- Collection transition events (D11 follow-up, 2026-11-18).
--
-- rm.host_collection_state is the durable per-host collection projection used
-- only to detect a collection-digest change on the per-host /due path. The
-- digest stays informational: planDigest + supplyLockDigest still gate
-- execution (P14 unchanged), and the fleet pass / GET /parameters never write
-- this table.
--
-- digest is the informational collection digest reported by /due at the last
-- recorded transition. It hashes the requirement identity/provider/reason/
-- blocks, not the requirement detail (the stale detail carries a relative age
-- that would otherwise turn a ticking clock into an event storm at fleet
-- scale).
--
-- requirements is the capped summary that was actually emitted in the audit
-- payload (not the full projection), so the row can never become a secret or
-- PII dump. A host that has always been ready has no row (first-event rule).
--
-- This table is OPTIONAL at runtime. If it is missing (rollback, disaster
-- recovery, or migration-before-binary skipped), the Engine detects SQLSTATE
-- 42P01 on the /due read, degrades to "no transition detection" and keeps
-- /due, /parameters and observation reporting up; it never drops core data to
-- protect the audit surface. Rollback is `DROP TABLE rm.host_collection_state`;
-- audit events already written remain as append-only history.
CREATE TABLE IF NOT EXISTS rm.host_collection_state (
  host_id      text PRIMARY KEY REFERENCES rm.host (host_id) ON DELETE CASCADE,
  digest       text NOT NULL,
  state        text NOT NULL CHECK (state IN ('collecting','ready')),
  release_id   text NOT NULL DEFAULT '',
  requirements jsonb NOT NULL DEFAULT '[]'::jsonb,
  updated_at   timestamptz NOT NULL DEFAULT now()
);

-- The transition_key column existed only in the pre-merge iteration of this
-- migration; the digest is the single detector. Dropping it is idempotent on a
-- fresh table (no-op) and on a database that already ran the old shape.
ALTER TABLE rm.host_collection_state DROP COLUMN IF EXISTS transition_key;

-- ListHostEvents reads the audit trail touching one host with `subject = $1`
-- (plus actor/IN branches that cannot use this index). This index serves the
-- subject branch newest-first; without it that branch scans the append-only
-- table.
CREATE INDEX IF NOT EXISTS audit_event_subject_at_idx
  ON rm.audit_event (subject, at DESC);
