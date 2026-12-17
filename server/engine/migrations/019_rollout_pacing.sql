-- O4: rollout pacing and retry backoff.
--
-- rm.rollout_start records the first `installing` transition for a
-- (host, release). The primary key makes it idempotent: a retry never inserts a
-- second row, so retries do not consume the day/hour start budget. The
-- (release_id, started_at) index serves both the UTC reporting-day count and the
-- trailing-hour count.
--
-- rm.host_retry is the latest-only retry projection for a (host, release):
-- attempts counts failed attempts, and next_eligible_at is the fixed-delay
-- schedule (last_failed_at + retryBackoffSeconds) computed by the Engine.
-- There is deliberately no exponential multiplier column: exponential backoff
-- would require a new policy field, not a hidden inference.
--
-- rm.host_override stores explicit operator overrides. An expired row is
-- ignored by admission and is never deleted on the read path; retention keeps
-- rows until expires_at + 90 days, then the retention job removes them. A NULL
-- expires_at means the override has no expiry and remains until deleted.
--
-- These tables are additive. Rollback is:
--   DROP TABLE rm.host_override, rm.host_retry, rm.rollout_start;
-- dropping them disables pacing without touching releases, jobs, or audit
-- history.

CREATE TABLE IF NOT EXISTS rm.rollout_start (
  host_id    text NOT NULL,
  release_id text NOT NULL,
  started_at timestamptz NOT NULL,
  job_id     uuid NULL,
  PRIMARY KEY (host_id, release_id)
);

CREATE INDEX IF NOT EXISTS rollout_start_release_started_idx
  ON rm.rollout_start (release_id, started_at);

CREATE TABLE IF NOT EXISTS rm.host_retry (
  host_id          text NOT NULL,
  release_id       text NOT NULL,
  attempts         integer NOT NULL DEFAULT 0,
  last_failed_at   timestamptz NULL,
  next_eligible_at timestamptz NULL,
  last_job_id      uuid NULL,
  PRIMARY KEY (host_id, release_id)
);

-- The pacing gauge reads retries for one release; the composite primary key
-- starts with host_id, so it cannot serve that read.
CREATE INDEX IF NOT EXISTS host_retry_release_next_idx
  ON rm.host_retry (release_id, next_eligible_at);

CREATE TABLE IF NOT EXISTS rm.host_override (
  host_id    text NOT NULL,
  release_id text NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('pacing', 'backoff', 'fleetCap', 'canary')),
  reason     text NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NULL,
  PRIMARY KEY (host_id, release_id, kind)
);

-- The pacing gauge and admission lookup read active overrides by release.
CREATE INDEX IF NOT EXISTS host_override_release_expires_idx
  ON rm.host_override (release_id, expires_at);
