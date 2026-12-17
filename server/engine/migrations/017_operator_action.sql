-- O1 operator intents (fleet operations contract §4).
--
-- rm.operator_action is the single writer's record of an operator request:
-- requested -> acknowledged -> completed | failed | expired | cancelled.
-- The state machine lives in server/engine/internal/intent; SQL deliberately
-- has no CHECK constraint duplicating the state or kind lists, so an Engine
-- upgrade can add a status/kind without a database migration.
--
-- A row is a control record, not an execution gate (D2): it never changes
-- planDigest or supplyLockDigest, and a missing/stale intent never blocks a
-- retry. The fleet pass (/fleet, /fleet/stream, /parameters, ?release=) never
-- writes this table; intents are written on the per-host control paths and
-- read per request (never in the cached fleet snapshot, I4).
--
-- One row per host for a batch (A8): batch_id groups the rows, the per-host
-- confirm effect stays one transaction per host, and the rows are inserted in
-- one batch transaction. A batch with an idempotency key also stores one
-- terminal receipt row (subject_kind = 'batch') so the same key + request
-- hash can return the stored response; the receipt is not an actionable
-- intent and does not block the per-host rows.
--
-- result_doc and payload_doc are capped at 8 KiB and redacted (A7); they never
-- contain secrets, observation values, presigned URLs or machine keys.
--
-- Retention (A13): operator actions are kept for 1 year. A maintenance job may
-- delete rows older than requested_at + 1 year; terminal rows are safe to
-- delete, open/acknowledged rows are never removed by retention (the expiry
-- sweeper closes them first).
CREATE TABLE IF NOT EXISTS rm.operator_action (
  action_id        uuid PRIMARY KEY,
  kind             text NOT NULL,
  subject_kind     text NOT NULL,
  subject_id       text NOT NULL,
  batch_id         uuid NULL,
  requested_by     text NOT NULL,
  requested_at     timestamptz NOT NULL DEFAULT now(),
  expected_digest  text NULL,
  status           text NOT NULL,
  ack_at           timestamptz NULL,
  completed_at     timestamptz NULL,
  outcome          text NULL,
  reason           text NULL,
  expires_at       timestamptz NULL,
  idempotency_key  text NULL,
  request_hash     text NULL,
  result_doc       jsonb NULL,
  payload_doc      jsonb NULL
);

-- Same idempotency key + same request hash returns the stored response; a
-- different hash is a 409. Postgres allows many NULL keys in a unique index.
CREATE UNIQUE INDEX IF NOT EXISTS operator_action_idempotency_uidx
  ON rm.operator_action (idempotency_key);

-- One open/acknowledged intent per (kind, subject). A terminal intent does not
-- block a retry: the new request inserts a new row.
CREATE UNIQUE INDEX IF NOT EXISTS operator_action_open_subject_uidx
  ON rm.operator_action (kind, subject_kind, subject_id)
  WHERE status IN ('open', 'acknowledged');

-- Operator-action lists: host/release drill-down newest first.
CREATE INDEX IF NOT EXISTS operator_action_subject_idx
  ON rm.operator_action (subject_kind, subject_id, requested_at DESC);

-- Status filters and the expiry sweeper (the partial expiry index below is
-- the hot path; this one also serves the operator-actions list).
CREATE INDEX IF NOT EXISTS operator_action_status_idx
  ON rm.operator_action (status, requested_at);

CREATE INDEX IF NOT EXISTS operator_action_expires_idx
  ON rm.operator_action (expires_at)
  WHERE status IN ('open', 'acknowledged');
