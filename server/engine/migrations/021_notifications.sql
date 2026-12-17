-- O7: durable operator notifications.
--
-- Notifications are generated only on a transition into attention (D8), never
-- per heartbeat or fleet snapshot. The dedupe key is `kind:subject`.
--
-- The unique index is PARTIAL on unacked rows (A2): an unacked notification
-- absorbs repeats of the same condition, while a condition that clears and
-- recurs after the operator acked the previous row creates a new row. A
-- table-wide unique would suppress every recurrence forever.
--
-- kind/severity/subject_kind deliberately have no CHECK constraint: the
-- vocabulary is owned by internal/notification (and the later API enum), so an
-- additive kind does not require a migration. The Engine validates every write.
--
-- Retention (A13): 90 days. ExpireNotifications deletes rows older than the
-- cutoff, and rows whose optional expires_at has passed. Acked rows age out on
-- the same schedule; the ack itself is audited by the API layer.
CREATE TABLE IF NOT EXISTS rm.notification (
  id           uuid PRIMARY KEY,
  kind         text NOT NULL,
  severity     text NOT NULL,          -- info | warning | critical
  subject_kind text NOT NULL,          -- host | release | agent
  subject_id   text NOT NULL,
  title        text NOT NULL,
  body         text NOT NULL,          -- capped at 8 KiB, redacted
  dedupe_key   text NOT NULL,          -- kind:subject
  created_at   timestamptz NOT NULL DEFAULT now(),
  acked_at     timestamptz NULL,
  acked_by     text NULL,
  expires_at   timestamptz NULL
);

-- The inbox reads unacked rows newest-first and the badge counts them.
CREATE INDEX IF NOT EXISTS notification_acked_created_idx
  ON rm.notification (acked_at, created_at);

-- The diagnosis/drill-down path reads notifications for one subject.
CREATE INDEX IF NOT EXISTS notification_subject_idx
  ON rm.notification (subject_kind, subject_id);

-- A2: dedupe only while the notification is unacked.
CREATE UNIQUE INDEX IF NOT EXISTS notification_dedupe_unacked_uidx
  ON rm.notification (dedupe_key)
  WHERE acked_at IS NULL;
