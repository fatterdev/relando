-- O5/O6: Agent health heartbeat, step progress, compensation evidence.
--
-- Health is a separate heartbeat, not an ObservedState extension (O5 D6). The
-- row is latest-only (retention A13); history stays in host history/audit.
--
-- reported_at is NULL for a row created by the /due activity touch before any
-- heartbeat arrived: "health present" is reported_at IS NOT NULL, so a
-- last-due-only row never makes an old Agent look live (I5 fail-closed).
CREATE TABLE IF NOT EXISTS rm.host_health (
  host_id            text PRIMARY KEY,
  reported_at        timestamptz NULL,
  last_due_at        timestamptz NULL,
  version            text NULL,
  last_tick_at       timestamptz NULL,
  tick_lag_seconds   integer NULL,
  queue_depth        integer NULL,
  lease              text NULL,              -- held | free | unknown
  current_step       text NULL,
  last_error         text NULL,              -- capped, redacted
  probe_health       jsonb NULL,             -- {ok, failing, lastError}
  disk_free_bytes    bigint NULL,
  sqlite_ok          boolean NULL,
  clock_skew_seconds integer NULL,
  capabilities       jsonb NULL              -- capped
);

-- Progress is step-level in v1 (A5: 1-based; 0 = not started). No intra-step
-- executor ABI. last_progress_at drives progressStuck.
ALTER TABLE rm.install_job
  ADD COLUMN IF NOT EXISTS progress_step_index integer NULL,
  ADD COLUMN IF NOT EXISTS progress_step_total integer NULL,
  ADD COLUMN IF NOT EXISTS progress_label      text NULL,
  ADD COLUMN IF NOT EXISTS progress_pct        integer NULL,
  ADD COLUMN IF NOT EXISTS last_progress_at    timestamptz NULL;

-- O6: compensation is a normal recovery step/Op, never a new job state (D1).
-- The evidence is bounded and redacted by the Agent before it is sent.
ALTER TABLE rm.install_job
  ADD COLUMN IF NOT EXISTS compensation_status       text NULL,
  ADD COLUMN IF NOT EXISTS compensation_evidence_uri text NULL,
  ADD COLUMN IF NOT EXISTS compensation_at           timestamptz NULL;

CREATE INDEX IF NOT EXISTS host_health_reported_at_idx
  ON rm.host_health (reported_at DESC);

-- O6: an executor contract may declare a recovery step. The catalog row keeps
-- the declaration; the plan step carries it to the Agent. The recovery runs as
-- a normal executor invocation (no new job state) and the job records evidence.
ALTER TABLE rm.catalog_entry
  ADD COLUMN IF NOT EXISTS compensable       boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS compensation_ref  jsonb,
  ADD COLUMN IF NOT EXISTS compensation_ops  jsonb;

-- O6: self-update is an OpsJob with executorRef exec.self_update; the Agent
-- reports the detailed phase (staged|applying|healthy|rolled-back|failed).
ALTER TABLE rm.ops_job
  ADD COLUMN IF NOT EXISTS self_update_phase text NULL;
