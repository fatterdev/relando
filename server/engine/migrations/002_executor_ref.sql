-- ADR-0007: executor asset ref (id + rev) + optional params_doc
ALTER TABLE rm.catalog_entry
  ADD COLUMN IF NOT EXISTS executor_rev int NOT NULL DEFAULT 1;

ALTER TABLE rm.catalog_entry
  ADD COLUMN IF NOT EXISTS params_doc jsonb NOT NULL DEFAULT '{}';

-- Existing executor text column holds executor asset id (no longer an installer enum).
UPDATE rm.catalog_entry
SET executor = 'exec.statement_batch'
WHERE executor IS NULL OR executor IN ('sql_script', 'msi', 'chain', 'custom', '');
