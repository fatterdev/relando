-- OpsJob preferred payload: executorRef (ADR-0004 amended / ADR-0007).
-- Escape hatch archive+entrypoint remains; columns become nullable when executor is set.

ALTER TABLE rm.ops_job
  ALTER COLUMN archive_uri DROP NOT NULL,
  ALTER COLUMN archive_hash DROP NOT NULL,
  ALTER COLUMN entrypoint DROP NOT NULL;

ALTER TABLE rm.ops_job
  ADD COLUMN IF NOT EXISTS executor text,
  ADD COLUMN IF NOT EXISTS executor_rev int,
  ADD COLUMN IF NOT EXISTS params_doc jsonb NOT NULL DEFAULT '{}';

ALTER TABLE rm.ops_job
  DROP CONSTRAINT IF EXISTS ops_job_payload_chk;

ALTER TABLE rm.ops_job
  ADD CONSTRAINT ops_job_payload_chk CHECK (
    (executor IS NOT NULL AND executor_rev IS NOT NULL)
    OR (archive_uri IS NOT NULL AND archive_hash IS NOT NULL AND entrypoint IS NOT NULL)
  );
