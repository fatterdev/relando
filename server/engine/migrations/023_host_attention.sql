-- O7: per-host attention state for durable operator notifications.
--
-- rm.host_attention remembers, for one host, the last projected Fleet state and
-- the set of notification attention kinds observed by the per-host paths
-- (GET /hosts/{hostId}/due and PUT /hosts/{hostId}/state). A notification is
-- generated only when a kind enters that set (transition into attention, D8):
-- an unacked notification absorbs repeats, and a condition that clears and
-- recurs after the operator acked the previous row creates a new row.
--
-- This table is NOT execution state. It never gates a plan, a job, P9 or P14;
-- it exists only to compare two consecutive attention projections. It is
-- written only by the two authenticated per-host paths, never by the fleet
-- pass, /fleet, /fleet/stream, /parameters or the read-only ?release= drill-down
-- (I4), and it is not a heartbeat: an unchanged observation writes nothing.
--
-- `state` is the previous projected Fleet state (the exact fleetRowState
-- vocabulary). It is what makes host.regressed (satisfied -> non-satisfied) a
-- transition even though a regression is not an attention reason. `attention`
-- is a JSON array of notification kinds (internal/notification) in spec order;
-- it is not a second state vocabulary and has no CHECK constraint so an
-- additive kind does not require a migration.
--
-- First observation: a host with no row has an empty previous set, so a
-- condition that is already true (failed, stale, stuck, ...) notifies once on
-- its first per-host evaluation after this migration. That is the intended
-- one-time backfill of current attention; after the row exists, only a
-- transition into a kind notifies.
--
-- No foreign key: hosts can be re-registered or removed by lab fixtures, and a
-- dangling attention row must never block host maintenance.
--
-- Retention: latest row per host only. The row is superseded by the next
-- per-host observation; it is not a history (transitions live in
-- rm.host_state_transition, notifications in rm.notification).
--
-- Rollback: DROP TABLE rm.host_attention. Notification generation then degrades
-- fail-open (the Engine logs once and keeps serving /due and reports), and the
-- existing rm.notification rows remain readable and ackable.
CREATE TABLE IF NOT EXISTS rm.host_attention (
  host_id    text PRIMARY KEY,
  state      text NOT NULL,
  attention  jsonb NOT NULL DEFAULT '[]'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now()
);
