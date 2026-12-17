-- ADR-0007: executor asset registry (id+rev → content hash)
CREATE TABLE IF NOT EXISTS rm.executor_asset (
  executor_id   text NOT NULL,
  rev           int  NOT NULL,
  content_hash  text NOT NULL,
  format        text NOT NULL DEFAULT 'manifest',
  params_schema jsonb NOT NULL DEFAULT '{}',
  published_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (executor_id, rev)
);

CREATE INDEX IF NOT EXISTS executor_asset_hash_idx ON rm.executor_asset (content_hash);
