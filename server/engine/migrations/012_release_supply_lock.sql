-- C3/D8: the release base of the effective SupplyChainLock. The lock is
-- resolved once per release and reused; a provider admission or upgrade does
-- not silently change an existing release. Explicit re-resolution is a later
-- operator action.
CREATE TABLE IF NOT EXISTS rm.release_supply_lock (
  release_id     uuid PRIMARY KEY REFERENCES rm.release (release_id) ON DELETE CASCADE,
  policy_version text NOT NULL,
  lock_json      jsonb NOT NULL,
  lock_digest    text NOT NULL,
  resolved_at    timestamptz NOT NULL DEFAULT now()
);

-- The last effective lock digest served to a host. Observation reports echo it;
-- a mismatch fails closed instead of mixing observations from two resolutions.
CREATE TABLE IF NOT EXISTS rm.host_supply_lock (
  host_id     text PRIMARY KEY REFERENCES rm.host (host_id) ON DELETE CASCADE,
  lock_digest text NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
