-- Phase 4+ protocol completion: plan-level confirmation digest, InstallJob error telemetry,
-- single-installing-slot guard (P6), and host_journal uniqueness for idempotent reports.

ALTER TABLE rm.install_job
  ADD COLUMN IF NOT EXISTS plan_digest   text,
  ADD COLUMN IF NOT EXISTS error_message text,
  ADD COLUMN IF NOT EXISTS confirmed_at  timestamptz,
  ADD COLUMN IF NOT EXISTS confirmed_by  text;

-- Clean up any pre-existing duplicate 'installing' rows per host before adding the P6 unique index.
WITH ranked AS (
  SELECT job_id,
         ROW_NUMBER() OVER (PARTITION BY host_id ORDER BY updated_at DESC, job_id) AS rn
  FROM rm.install_job
  WHERE state = 'installing'
)
UPDATE rm.install_job j
SET state = 'cancelled', error_message = 'superseded duplicate installing slot'
FROM ranked r
WHERE j.job_id = r.job_id AND r.rn > 1;

-- P6: at most one InstallJob in 'installing' state per host on the control plane.
CREATE UNIQUE INDEX IF NOT EXISTS install_job_one_installing_uidx
  ON rm.install_job (host_id)
  WHERE state = 'installing';

-- P14 strict: one plan-level confirmation record per host, bound to the canonical plan_digest.
CREATE TABLE IF NOT EXISTS rm.host_plan_confirm (
  host_id      text PRIMARY KEY REFERENCES rm.host (host_id) ON DELETE CASCADE,
  plan_digest  text NOT NULL,
  confirmed_at timestamptz NOT NULL DEFAULT now(),
  confirmed_by text NOT NULL
);

-- Deduplicate any pre-existing (host_id, entry_id, rev) journal rows before adding unique index.
DELETE FROM rm.host_journal a
USING rm.host_journal b
WHERE a.host_id = b.host_id
  AND a.entry_id = b.entry_id
  AND a.rev = b.rev
  AND a.ctid < b.ctid;

-- Latest journal entry per (host_id, entry_id, rev) for idempotent ObservedState ingestion.
CREATE UNIQUE INDEX IF NOT EXISTS host_journal_latest_uidx
  ON rm.host_journal (host_id, entry_id, rev);
