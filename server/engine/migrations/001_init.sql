-- Relando control plane — portable adjacency (Postgres lab)
-- Pattern: blob meta + node/edge tables + volume tables (ADR-0003)

CREATE SCHEMA IF NOT EXISTS rm;

CREATE TABLE IF NOT EXISTS rm.schema_info (
  key   text PRIMARY KEY,
  value text NOT NULL
);

INSERT INTO rm.schema_info (key, value) VALUES ('catalogSchemaVersion', '1')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;

CREATE TABLE IF NOT EXISTS rm.catalog_entry (
  entry_id        text NOT NULL,
  rev             int  NOT NULL DEFAULT 0,
  family          text NOT NULL,
  when_doc        jsonb NOT NULL DEFAULT '{}',
  requires_doc    jsonb NOT NULL DEFAULT '{}',
  advances_doc    jsonb NOT NULL DEFAULT '{}',
  offer_mode      text NOT NULL DEFAULT 'always',
  start_mode      text NOT NULL DEFAULT 'unattended',
  priority        int  NOT NULL DEFAULT 0,
  artifact_uri    text,
  content_hash    text,
  executor        text,
  executor_rev    int  NOT NULL DEFAULT 1,
  params_doc      jsonb NOT NULL DEFAULT '{}',
  ownership       text,
  schema_version  int  NOT NULL DEFAULT 1,
  published_at    timestamptz NOT NULL DEFAULT now(),
  published_by    text,
  is_disabled     boolean NOT NULL DEFAULT false,
  PRIMARY KEY (entry_id, rev)
);

CREATE TABLE IF NOT EXISTS rm.requires_edge (
  from_entry_id text NOT NULL,
  from_rev      int  NOT NULL,
  to_entry_id   text NOT NULL,
  to_rev        int  NOT NULL,
  PRIMARY KEY (from_entry_id, from_rev, to_entry_id, to_rev)
);

CREATE TABLE IF NOT EXISTS rm.replaces_edge (
  from_entry_id text NOT NULL,
  from_rev      int  NOT NULL,
  to_entry_id   text NOT NULL,
  to_rev        int  NOT NULL,
  PRIMARY KEY (from_entry_id, from_rev, to_entry_id, to_rev)
);

CREATE TABLE IF NOT EXISTS rm.release (
  release_id                 uuid PRIMARY KEY,
  label                      text NOT NULL,
  policy_doc                 jsonb NOT NULL DEFAULT '{}',
  requirement_schema_version int  NOT NULL DEFAULT 1,
  opened_at                  timestamptz NOT NULL DEFAULT now(),
  closed_at                  timestamptz,
  created_by                 text NOT NULL
);

CREATE TABLE IF NOT EXISTS rm.requirement (
  requirement_id uuid PRIMARY KEY,
  predicate_doc  jsonb NOT NULL,
  schema_version int  NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS rm.release_requires (
  id             bigserial PRIMARY KEY,
  release_id     uuid NOT NULL REFERENCES rm.release (release_id),
  kind           text NOT NULL CHECK (kind IN ('entry', 'requirement')),
  entry_id       text,
  entry_rev      int,
  requirement_id uuid REFERENCES rm.requirement (requirement_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS release_requires_entry_uidx
  ON rm.release_requires (release_id, entry_id, entry_rev)
  WHERE kind = 'entry';

CREATE UNIQUE INDEX IF NOT EXISTS release_requires_req_uidx
  ON rm.release_requires (release_id, requirement_id)
  WHERE kind = 'requirement';

CREATE TABLE IF NOT EXISTS rm.host (
  host_id      text PRIMARY KEY,
  display_name text,
  last_seen_at timestamptz,
  state_doc    jsonb NOT NULL DEFAULT '{}',
  legacy_sql_num int,
  legacy_net_num int
);

CREATE TABLE IF NOT EXISTS rm.host_journal (
  host_id      text NOT NULL REFERENCES rm.host (host_id),
  entry_id     text NOT NULL,
  rev          int  NOT NULL,
  content_hash text,
  status       text NOT NULL,
  applied_at   timestamptz NOT NULL DEFAULT now(),
  source       text NOT NULL DEFAULT 'agent',
  PRIMARY KEY (host_id, entry_id, rev, applied_at)
);

CREATE TABLE IF NOT EXISTS rm.install_job (
  job_id          uuid PRIMARY KEY,
  host_id         text NOT NULL REFERENCES rm.host (host_id),
  entry_id        text NOT NULL,
  rev             int  NOT NULL,
  state           text NOT NULL,
  transition_id   uuid,
  last_exit_code  int,
  reboot_pending  boolean NOT NULL DEFAULT false,
  updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS install_job_transition_uidx
  ON rm.install_job (transition_id) WHERE transition_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS rm.ops_job (
  ops_id       uuid PRIMARY KEY,
  host_id      text NOT NULL REFERENCES rm.host (host_id),
  archive_uri  text NOT NULL,
  archive_hash text NOT NULL,
  entrypoint   text NOT NULL,
  state        text NOT NULL,
  evidence_uri text,
  requested_by text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rm.audit_event (
  event_id   uuid PRIMARY KEY,
  at         timestamptz NOT NULL DEFAULT now(),
  actor      text NOT NULL,
  action     text NOT NULL,
  subject    text,
  payload    jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS rm.artifact_blob_meta (
  content_hash text PRIMARY KEY,
  size_bytes   bigint,
  storage_uri  text NOT NULL,
  kind         text
);

CREATE INDEX IF NOT EXISTS host_journal_host_applied_idx ON rm.host_journal (host_id, applied_at DESC);
CREATE INDEX IF NOT EXISTS install_job_host_state_idx ON rm.install_job (host_id, state);
CREATE INDEX IF NOT EXISTS ops_job_host_state_idx ON rm.ops_job (host_id, state);
