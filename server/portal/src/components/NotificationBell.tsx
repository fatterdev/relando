import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import {
  ackAllNotifications,
  ackNotification,
  ApiError,
  fetchUnackedNotificationCount,
  listNotifications,
  type Notification,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatLocalTime, shortId } from "../lib/format";
import {
  notificationAge,
  notificationHint,
  notificationKindLabel,
  notificationSubjectLabel,
  notificationSubjectLink,
  notificationTone,
} from "../lib/notifications";

type InboxFilter = "unacked" | "all";

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function isUnauthorized(err: unknown): boolean {
  return err instanceof ApiError && err.status === 401;
}

// NotificationBell is the Shell inbox (O7). It polls the unacked count every
// 30s while authenticated and never toasts: the badge and the panel are the
// only surfaces. Reads need the fleet role; ack/ack-all are rendered only for
// ops/admin, and the Engine enforces the same rule.
export function NotificationBell() {
  const { settings, authenticated, hasRole } = useAuth();
  const canRead = hasRole("fleet");
  const canAck = hasRole("ops");

  const [open, setOpen] = useState(false);
  const [filter, setFilter] = useState<InboxFilter>("unacked");
  const [count, setCount] = useState(0);
  const [rows, setRows] = useState<Notification[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const rootRef = useRef<HTMLDivElement | null>(null);
  const toggleRef = useRef<HTMLButtonElement | null>(null);

  const loadCount = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const next = await fetchUnackedNotificationCount(settings, signal);
        if (!signal?.aborted) setCount(next);
      } catch (err) {
        if (signal?.aborted || isUnauthorized(err)) return;
        setError(messageOf(err));
      }
    },
    [settings],
  );

  const loadRows = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const next = await listNotifications(
          settings,
          { unacked: filter === "unacked", limit: 50 },
          signal,
        );
        if (!signal?.aborted) {
          setRows(next);
          setError(null);
        }
      } catch (err) {
        if (signal?.aborted || isUnauthorized(err)) return;
        setError(messageOf(err));
      }
    },
    [settings, filter],
  );

  // The badge poll is the only background traffic: one count request every 30s.
  useEffect(() => {
    if (!authenticated || !canRead) {
      setCount(0);
      setRows([]);
      setOpen(false);
      setError(null);
      return;
    }
    const ac = new AbortController();
    void loadCount(ac.signal);
    const timer = window.setInterval(() => {
      void loadCount(ac.signal);
    }, 30_000);
    return () => {
      ac.abort();
      window.clearInterval(timer);
    };
  }, [authenticated, canRead, loadCount]);

  // The open panel refreshes on the same cadence so a new transition appears
  // without a manual reload.
  useEffect(() => {
    if (!authenticated || !canRead || !open) return;
    const ac = new AbortController();
    setLoading(true);
    void loadRows(ac.signal).finally(() => {
      if (!ac.signal.aborted) setLoading(false);
    });
    const timer = window.setInterval(() => {
      void loadRows(ac.signal);
    }, 30_000);
    return () => {
      ac.abort();
      window.clearInterval(timer);
    };
  }, [authenticated, canRead, open, loadRows]);

  // A popover, not a modal: Escape and an outside click close it, and Escape
  // returns focus to the bell.
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setOpen(false);
        toggleRef.current?.focus();
      }
    };
    const onClick = (event: MouseEvent) => {
      const target = event.target as Node | null;
      if (target && rootRef.current && !rootRef.current.contains(target)) {
        setOpen(false);
      }
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClick);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onClick);
    };
  }, [open]);

  if (!authenticated || !canRead) return null;

  const refresh = async () => {
    await Promise.all([loadRows(), loadCount()]);
  };

  const onAck = async (id: string) => {
    setBusy(true);
    try {
      await ackNotification(settings, id);
      await refresh();
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  };

  const onAckAll = async () => {
    setBusy(true);
    try {
      await ackAllNotifications(settings);
      await refresh();
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  };

  const badge = count > 99 ? "99+" : String(count);

  return (
    <div className="notif" ref={rootRef}>
      <button
        type="button"
        ref={toggleRef}
        className="notif-toggle"
        aria-expanded={open}
        aria-controls="notification-inbox"
        aria-label={
          count > 0
            ? `Notifications, ${count} unacknowledged`
            : "Notifications"
        }
        onClick={() => setOpen((value) => !value)}
      >
        <svg
          className="notif-bell-icon"
          viewBox="0 0 24 24"
          aria-hidden="true"
          focusable="false"
        >
          <path
            d="M12 3a5.5 5.5 0 0 0-5.5 5.5v3.2L5 15.2V16h14v-.8l-1.5-3.5V8.5A5.5 5.5 0 0 0 12 3Z"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinejoin="round"
          />
          <path
            d="M9.8 18.4a2.4 2.4 0 0 0 4.4 0"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinecap="round"
          />
        </svg>
        <span className="notif-toggle-label">Notifications</span>
        {count > 0 ? (
          <span className="notif-badge" aria-hidden="true">
            {badge}
          </span>
        ) : null}
      </button>

      {open ? (
        <div
          className="notif-panel"
          id="notification-inbox"
          role="region"
          aria-label="Notifications"
        >
          <div className="notif-panel-head">
            <h2 className="notif-panel-title">Notifications</h2>
            <div className="notif-filter" role="group" aria-label="Inbox filter">
              <button
                type="button"
                className={filter === "unacked" ? "mini-tab active" : "mini-tab"}
                aria-pressed={filter === "unacked"}
                onClick={() => setFilter("unacked")}
              >
                Unacked
              </button>
              <button
                type="button"
                className={filter === "all" ? "mini-tab active" : "mini-tab"}
                aria-pressed={filter === "all"}
                onClick={() => setFilter("all")}
              >
                All
              </button>
            </div>
            {canAck ? (
              <button
                type="button"
                className="btn secondary notif-ack-all"
                disabled={busy || count === 0}
                onClick={() => {
                  void onAckAll();
                }}
              >
                Ack all
              </button>
            ) : null}
          </div>

          {error ? (
            <div className="notif-error" role="alert">
              <span>{error}</span>
              <button
                type="button"
                className="btn secondary"
                onClick={() => {
                  void refresh();
                }}
              >
                Retry
              </button>
            </div>
          ) : null}

          {loading && rows.length === 0 ? (
            <p className="note notif-empty">Loading notifications…</p>
          ) : rows.length === 0 ? (
            <div className="notif-empty">
              <p className="empty-title">
                {filter === "unacked"
                  ? "No unacknowledged notifications"
                  : "No notifications yet"}
              </p>
              <p className="empty-hint">
                {filter === "unacked"
                  ? "A host that transitions into attention appears here once."
                  : "Failures, stale hosts, stuck jobs and regressions are recorded on the per-host paths."}
              </p>
            </div>
          ) : (
            <ul className="notif-list">
              {rows.map((row) => {
                const tone = notificationTone(row.severity);
                const unacked = !row.ackedAt;
                return (
                  <li
                    key={row.id}
                    className={unacked ? "notif-item" : "notif-item acked"}
                    data-severity={row.severity}
                    aria-label={`${row.severity} notification: ${row.title}`}
                  >
                    <span className={`notif-severity ${tone}`} aria-hidden="true" />
                    <div className="notif-body">
                      <div className="notif-row-head">
                        <span className="notif-title" title={notificationHint(row.kind)}>
                          {row.title}
                        </span>
                        <span className={`chip ${tone}`}>
                          {notificationKindLabel(row.kind)}
                        </span>
                      </div>
                      <p className="notif-text">{row.body}</p>
                      <div className="notif-meta">
                        <Link
                          className="notif-subject"
                          to={notificationSubjectLink(row.subjectKind, row.subjectId)}
                          title={row.subjectId}
                        >
                          {notificationSubjectLabel(row.subjectKind, row.subjectId)}
                        </Link>
                        <span
                          className="notif-age"
                          title={formatLocalTime(row.createdAt)}
                        >
                          {notificationAge(row.createdAt)}
                        </span>
                        {row.ackedAt ? (
                          <span className="notif-acked">
                            acked{row.ackedBy ? ` by ${row.ackedBy}` : ""}
                          </span>
                        ) : null}
                      </div>
                    </div>
                    {canAck && unacked ? (
                      <button
                        type="button"
                        className="btn secondary notif-ack"
                        disabled={busy}
                        onClick={() => {
                          void onAck(row.id);
                        }}
                        aria-label={`Ack ${notificationKindLabel(row.kind)} on ${shortId(row.subjectId)}`}
                      >
                        Ack
                      </button>
                    ) : null}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      ) : null}
    </div>
  );
}
