-- C2: per-parameter observations with status/freshness/provenance.
-- The latest row is authoritative for plan evaluation; the history table is
-- append-only for diagnosis. `stale` and `missing` are computed by the Engine
-- from observed_at + the catalog freshness, never stored as reported status.
CREATE TABLE IF NOT EXISTS rm.parameter_observation (
  host_id               text NOT NULL REFERENCES rm.host (host_id) ON DELETE CASCADE,
  endpoint_id           text NOT NULL DEFAULT '',
  parameter_id          text NOT NULL,
  schema_version        int  NOT NULL,
  value_json            jsonb,
  status                text NOT NULL CHECK (status IN ('ok', 'error', 'unknown')),
  observed_at           timestamptz NOT NULL,
  reported_at           timestamptz NOT NULL DEFAULT now(),
  provider_ref          text NOT NULL DEFAULT '',
  provider_version      text,
  provider_content_hash text,
  signing_key_id        text,
  evidence_ref          text,
  error_code            text,
  error_detail          text,
  PRIMARY KEY (host_id, endpoint_id, parameter_id)
);

CREATE TABLE IF NOT EXISTS rm.parameter_observation_history (
  observation_id        bigserial PRIMARY KEY,
  host_id               text NOT NULL REFERENCES rm.host (host_id) ON DELETE CASCADE,
  endpoint_id           text NOT NULL DEFAULT '',
  parameter_id          text NOT NULL,
  schema_version        int  NOT NULL,
  value_json            jsonb,
  status                text NOT NULL,
  observed_at           timestamptz NOT NULL,
  reported_at           timestamptz NOT NULL DEFAULT now(),
  provider_ref          text NOT NULL DEFAULT '',
  provider_version      text,
  provider_content_hash text,
  signing_key_id        text,
  evidence_ref          text,
  error_code            text,
  error_detail          text
);

CREATE INDEX IF NOT EXISTS parameter_observation_host_idx
  ON rm.parameter_observation (host_id, parameter_id);
CREATE INDEX IF NOT EXISTS parameter_observation_history_host_idx
  ON rm.parameter_observation_history (host_id, parameter_id, observed_at DESC);
