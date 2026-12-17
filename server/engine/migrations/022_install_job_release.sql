-- O4: associate an InstallJob with the Release it was materialized for.
--
-- Pacing and retry recording need the (host, release) pair of a job that is
-- transitioning to `installing` or `failed`. The job already belongs to the
-- plan the Engine synced it from, but that release was never persisted: a host
-- can select a different release between two /due polls, and deriving the
-- release from the current fleet pass at transition time would be a guess.
--
-- release_id is populated only by SyncPlanInstallJobs, from the release the
-- plan was actually built for. A legacy job that predates this column keeps
-- NULL; the transition path then skips the pacing/retry write (fail closed,
-- counted and logged) instead of inventing a release. No foreign key: the
-- column is an association for admission and must not block release cleanup or
-- survive a re-opened release row; the job is history and outlives the release
-- row's lifecycle by design.
--
-- Rollback: DROP INDEX rm.install_job_release_idx; ALTER TABLE rm.install_job
-- DROP COLUMN release_id; dropping the column disables start/retry association
-- without touching jobs, plans, or audit history.

ALTER TABLE rm.install_job
  ADD COLUMN IF NOT EXISTS release_id text NULL;

-- Diagnosis and release-scoped job reads look up jobs by release. The partial
-- index skips legacy rows, which are never queried by release.
CREATE INDEX IF NOT EXISTS install_job_release_idx
  ON rm.install_job (release_id)
  WHERE release_id IS NOT NULL;
