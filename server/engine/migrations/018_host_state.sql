-- O3: host state projection and transition ledger (fleet operations contract §6).
--
-- rm.host_state_current is the latest projected Fleet state per host. It is the
-- durable source of `stateSince` for the per-request Fleet projection; the
-- fleet pass only reads it (I4) and never writes. A row is created by the first
-- observation, which establishes `since` without a transition: there is no
-- previous projected state to change from, and the flow `stock` already covers
-- hosts that never moved.
--
-- rm.host_state_transition is the append-only ledger behind release flow, daily
-- history, and regression/re-entry. It records one row per observed state
-- change only. A reason-only change updates host_state_current.reason /
-- updated_at and writes no transition (D4); a release change is a transition
-- only when the state also differs. The state columns deliberately carry no
-- CHECK: the Fleet state vocabulary is owned by fleetRowState, and a second
-- list here would drift. `source` is a closed writer-side enum, not a product
-- state, so it is checked.
--
-- Neither table has a foreign key to rm.host or rm.release: the transition
-- ledger is append-only history and must outlive host/release row churn, and
-- the writer only runs on an authenticated per-host path. A missing host or
-- release therefore cannot fail the projection write.
--
-- Retention (A13): 90 days of raw transitions. A daily rollup is added only if
-- the O3 load gate fails; until then this raw table is the only flow source and
-- an operator purge is
--   DELETE FROM rm.host_state_transition WHERE at < now() - interval '90 days';
-- No automatic purge is installed by this migration.
--
-- Rollback: drop rm.host_state_transition, then rm.host_state_current. Both are
-- additive projections; no execution state or digest depends on them.
CREATE TABLE IF NOT EXISTS rm.host_state_current (
  host_id     text PRIMARY KEY,
  release_id  text NULL,
  state       text NOT NULL,
  reason      text NULL,
  since       timestamptz NOT NULL,
  plan_digest text NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rm.host_state_transition (
  id          bigserial PRIMARY KEY,
  host_id     text NOT NULL,
  release_id  text NULL,
  from_state  text NOT NULL,
  to_state    text NOT NULL,
  at          timestamptz NOT NULL DEFAULT now(),
  reason      text NULL,
  plan_digest text NULL,
  source      text NOT NULL CHECK (source IN ('due','report','backfill'))
);

-- Flow reads one release over a UTC day window, oldest/newest by `at`.
CREATE INDEX IF NOT EXISTS host_state_transition_release_at_idx
  ON rm.host_state_transition (release_id, at);

-- The Diagnosis timeline reads one host newest-first; the index also keeps a
-- per-host retention/read scan bounded.
CREATE INDEX IF NOT EXISTS host_state_transition_host_at_idx
  ON rm.host_state_transition (host_id, at DESC);
