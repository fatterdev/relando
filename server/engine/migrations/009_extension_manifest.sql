-- ADR-0010 §8.1: control-plane extension manifest index.
-- Pack bundles (ext.* + format archive) are validated at publish time and
-- indexed by (pack_id, rev). Legacy manifest/wasm packs are synthesized at
-- read time and have no row here. Idempotent: safe to re-apply.
CREATE TABLE IF NOT EXISTS rm.extension_manifest (
  pack_id       text NOT NULL,
  rev           int  NOT NULL,
  manifest_hash text NOT NULL,
  manifest_json jsonb NOT NULL,
  provides_json jsonb NOT NULL,
  validated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (pack_id, rev),
  CONSTRAINT extension_manifest_rev_nonneg CHECK (rev >= 0),
  CONSTRAINT extension_manifest_asset_fk
    FOREIGN KEY (pack_id, rev) REFERENCES rm.executor_asset (executor_id, rev)
);
