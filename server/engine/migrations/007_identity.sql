-- Phase 5 identity: per-host machine keys and Portal sessions (ADR-0008).

CREATE TABLE IF NOT EXISTS rm.host_key (
  key_id       text PRIMARY KEY,
  host_id      text NOT NULL REFERENCES rm.host (host_id),
  secret_hash  text NOT NULL,
  label        text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  created_by   text NOT NULL DEFAULT 'system',
  retire_after timestamptz,
  revoked_at   timestamptz,
  last_used_at timestamptz
);

CREATE INDEX IF NOT EXISTS host_key_host_idx ON rm.host_key (host_id);
CREATE INDEX IF NOT EXISTS host_key_active_idx
  ON rm.host_key (host_id)
  WHERE revoked_at IS NULL AND retire_after IS NULL;

CREATE TABLE IF NOT EXISTS rm.portal_session (
  session_hash text PRIMARY KEY,
  subject      text NOT NULL,
  roles_doc    jsonb NOT NULL DEFAULT '[]',
  csrf_hash    text NOT NULL,
  auth_mode    text NOT NULL CHECK (auth_mode IN ('lab-key', 'oidc')),
  issuer       text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  revoked_at   timestamptz
);

CREATE INDEX IF NOT EXISTS portal_session_expires_idx
  ON rm.portal_session (expires_at);
