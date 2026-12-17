-- ADR-0007 §9: control-plane Extension Gallery pin index (fleet-wide v1).
-- Packs themselves remain content-addressed in rm.executor_asset (id ext.*).
CREATE TABLE IF NOT EXISTS rm.extension_pin (
  pack_id     text NOT NULL PRIMARY KEY,
  pinned_rev  int  NOT NULL,
  enabled     boolean NOT NULL DEFAULT true,
  updated_by  text,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT extension_pin_rev_nonneg CHECK (pinned_rev >= 0)
);

CREATE INDEX IF NOT EXISTS extension_pin_enabled_idx
  ON rm.extension_pin (enabled) WHERE enabled;
