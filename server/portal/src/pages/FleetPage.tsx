import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AsyncButton } from "../components/AsyncButton";
import { EmptyState } from "../components/EmptyState";
import { SignInNotice } from "../components/SignInNotice";
import {
  confirmFleetBatch,
  fetchReleaseFlow,
  listReleases,
  type FleetBatchConfirmResponse,
  type ReleaseFlow,
  type ReleaseSummary,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import {
  countActionStuck,
  countAttention,
  countByState,
  countStale,
  fetchFleet,
  isAttention,
  type FleetHost,
  type FleetSnapshot,
} from "../lib/fleet";
import { formatAgeSeconds, formatLocalTime, shortId } from "../lib/format";
import {
  attentionHint,
  attentionLabel,
  attentionTone,
  compareQueueHosts,
  isQueueHost,
  nextActionHint,
  nextActionLabel,
  nextActionTone,
} from "../lib/nextaction";
import {
  SETTINGS_CHANGED_EVENT,
  fleetStreamUrl,
  fleetUrl,
  loadSettings,
  type PortalSettings,
} from "../lib/settings";

type FeedMode = "idle" | "sse" | "poll" | "error";
type SortField = "hostId" | "state" | "stateAgeSeconds" | "planLen" | "lastSeenAt";
type SortDir = "asc" | "desc";

type SegmentDef = {
  key: string;
  cls: string;
  label: string;
  value: number;
  states: string[];
  staleOnly?: boolean;
  attentionOnly?: boolean;
  livenessOnly?: string[];
  progressStuckOnly?: boolean;
  actionStuckOnly?: boolean;
  queueOnly?: boolean;
};

function livenessClass(liveness: string | undefined): string {
  switch (liveness) {
    case "live":
      return "ok";
    case "silent":
    case "never":
      return "attn";
    case "polling-only":
      return "warn";
    default:
      return "";
  }
}

const POLL_MS = 2000;
// Stable empty snapshot while the first /fleet response is pending. A fresh
// [] on every render would retrigger the selection-pruning effect forever and
// starve React Router's navigation transition.
const EMPTY_HOSTS: FleetHost[] = [];

export function FleetPage() {
  const { hasRole, authenticated } = useAuth();
  const canControl = hasRole("ops");
  const canPublish = hasRole("publish");
  const [searchParams] = useSearchParams();

  const [settings, setSettings] = useState<PortalSettings>(() => loadSettings());
  const [snapshot, setSnapshot] = useState<FleetSnapshot | null>(null);
  const [mode, setMode] = useState<FeedMode>("idle");
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [sseNote, setSseNote] = useState<string | null>(null);
  const [releaseFilter, setReleaseFilter] = useState<string>(() => {
    // O7 notification links open the Fleet release filter directly
    // (/?releaseId=...). An unknown id is dropped by the open-release check
    // below, so a stale link degrades to the unfiltered fleet.
    return searchParams.get("releaseId") ?? "";
  });
  // A notification's release link can target the page already open; apply the
  // URL filter on navigation without fighting a manual filter change (the
  // effect only runs when the search params object changes).
  useEffect(() => {
    const fromUrl = searchParams.get("releaseId");
    if (fromUrl) setReleaseFilter(fromUrl);
  }, [searchParams]);

  const [releaseOptions, setReleaseOptions] = useState<ReleaseSummary[]>([]);
  const [flow, setFlow] = useState<ReleaseFlow | null>(null);
  const [flowError, setFlowError] = useState<string | null>(null);
  const [stateFilter, setStateFilter] = useState("");

  const [searchQuery, setSearchQuery] = useState("");
  const [sortField, setSortField] = useState<SortField>("hostId");
  const [sortDir, setSortDir] = useState<SortDir>("asc");
  const [pageSize, setPageSize] = useState<number>(25);
  const [page, setPage] = useState<number>(1);

  const [selectedHostIds, setSelectedHostIds] = useState<string[]>([]);
  const [batchBusy, setBatchBusy] = useState(false);
  const [batchPreview, setBatchPreview] = useState<FleetBatchConfirmResponse | null>(null);
  const [batchOutcome, setBatchOutcome] = useState<FleetBatchConfirmResponse | null>(null);
  const [batchKey, setBatchKey] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const refresh = () => setSettings(loadSettings());
    window.addEventListener(SETTINGS_CHANGED_EVENT, refresh);
    window.addEventListener("storage", refresh);
    return () => {
      window.removeEventListener(SETTINGS_CHANGED_EVENT, refresh);
      window.removeEventListener("storage", refresh);
    };
  }, []);

  useEffect(() => {
    if (!authenticated) {
      setReleaseOptions([]);
      return;
    }
    const ac = new AbortController();
    void (async () => {
      try {
        const rows = await listReleases(settings, ac.signal);
        const open = rows.filter((row) => !row.closedAt);
        setReleaseOptions(open);
        setReleaseFilter((prev) =>
          prev && !open.some((row) => row.releaseId === prev) ? "" : prev,
        );
      } catch {
        if (!ac.signal.aborted) setReleaseOptions([]);
      }
    })();
    return () => ac.abort();
  }, [settings, authenticated]);

  // O3 rollout flow is release-scoped and separate from the fleet snapshot.
  // It changes only on a state transition, so a 15s refresh keeps "today"
  // honest without polling the ledger at the fleet cadence.
  useEffect(() => {
    if (!authenticated || !releaseFilter) {
      setFlow(null);
      setFlowError(null);
      return;
    }
    const ac = new AbortController();
    setFlow(null);
    setFlowError(null);
    const load = async () => {
      try {
        const next = await fetchReleaseFlow(settings, releaseFilter, 14, ac.signal);
        if (!ac.signal.aborted) {
          setFlow(next);
          setFlowError(null);
        }
      } catch (err) {
        if (!ac.signal.aborted) {
          setFlowError(err instanceof Error ? err.message : String(err));
        }
      }
    };
    void load();
    const timer = window.setInterval(() => {
      void load();
    }, 15_000);
    return () => {
      ac.abort();
      window.clearInterval(timer);
    };
  }, [settings, releaseFilter, authenticated]);

  useEffect(() => {
    setSseNote(null);
    setError(null);
    setMode("idle");
    const fleetBase = fleetUrl(settings);
    const url = releaseFilter
      ? `${fleetBase}?releaseId=${encodeURIComponent(releaseFilter)}`
      : fleetBase;
    const streamUrl = fleetStreamUrl(settings);
    let cancelled = false;
    let pollTimer: number | undefined;
    let es: EventSource | null = null;

    const apply = (next: FleetSnapshot) => {
      if (cancelled) return;
      setSnapshot(next);
      setError(null);
    };

    const pollOnce = async (signal: AbortSignal) => {
      const next = await fetchFleet(url, signal);
      apply(next);
    };

    const startPolling = (reason?: string) => {
      if (cancelled) return;
      if (reason) setSseNote(reason);
      setMode("poll");
      abortRef.current?.abort();
      const ac = new AbortController();
      abortRef.current = ac;

      const tick = async () => {
        try {
          await pollOnce(ac.signal);
        } catch (err) {
          if (ac.signal.aborted || cancelled) return;
          setMode("error");
          setError(err instanceof Error ? err.message : String(err));
        }
      };

      void tick();
      pollTimer = window.setInterval(() => {
        void tick();
      }, POLL_MS);
    };

    const boot = async () => {
      if (!authenticated) {
        setMode("idle");
        return;
      }

      const initial = new AbortController();
      abortRef.current = initial;
      try {
        await pollOnce(initial.signal);
      } catch (err) {
        if (cancelled || initial.signal.aborted) return;
        setMode("error");
        setError(err instanceof Error ? err.message : String(err));
        return;
      }

      if (cancelled) return;

      if (!settings.preferSse) {
        startPolling("SSE disabled in Settings; using 2s fetch polling.");
        return;
      }

      try {
        const streamParams = new URLSearchParams();
        if (releaseFilter) streamParams.set("releaseId", releaseFilter);
        const suffix = streamParams.toString() ? `?${streamParams}` : "";
        es = new EventSource(`${streamUrl}${suffix}`, {
          withCredentials: true,
        });
      } catch {
        startPolling("EventSource unavailable; using 2s fetch polling.");
        return;
      }

      let opened = false;
      const sseFailTimer = window.setTimeout(() => {
        if (opened || cancelled) return;
        es?.close();
        es = null;
        startPolling("SSE stream did not open; using 2s fetch polling.");
      }, 2500);

      es.onopen = () => {
        opened = true;
        window.clearTimeout(sseFailTimer);
        if (cancelled) return;
        setMode("sse");
        setSseNote(null);
      };

      es.onmessage = (ev) => {
        try {
          const data = JSON.parse(ev.data) as FleetSnapshot;
          apply({
            hosts: Array.isArray(data.hosts) ? data.hosts : [],
            at: data.at,
          });
          setMode("sse");
        } catch (err) {
          setError(err instanceof Error ? err.message : String(err));
        }
      };

      es.onerror = () => {
        window.clearTimeout(sseFailTimer);
        es?.close();
        es = null;
        startPolling("SSE stream reconnecting via 2s fetch polling.");
      };
    };

    const stopFeed = () => {
      cancelled = true;
      es?.close();
      es = null;
      abortRef.current?.abort();
      if (pollTimer !== undefined) {
        window.clearInterval(pollTimer);
        pollTimer = undefined;
      }
    };
    // Abort the feed as soon as an internal link is clicked, before React
    // Router's transition starts. Otherwise the 2s polling/SSE updates can
    // keep interrupting the low-priority route transition indefinitely.
    window.addEventListener("relando:navigate", stopFeed);

    void boot();

    return () => {
      window.removeEventListener("relando:navigate", stopFeed);
      stopFeed();
    };
  }, [settings, releaseFilter, authenticated]);

  const hosts = snapshot?.hosts ?? EMPTY_HOSTS;
  const counts = countByState(hosts);
  const staleCount = countStale(hosts);
  const attentionCount = countAttention(hosts);
  const livenessCounts = hosts.reduce<Record<string, number>>((acc, h) => {
    const key = h.liveness ?? "unknown";
    acc[key] = (acc[key] ?? 0) + 1;
    return acc;
  }, {});
  const progressStuckCount = hosts.filter((h) => Boolean(h.progressStuck)).length;
  const actionStuckCount = countActionStuck(hosts);
  const queueCount = hosts.filter(isQueueHost).length;

  const feed = !authenticated
    ? { label: "not signed in", cls: "" }
    : mode === "sse"
      ? { label: "SSE live", cls: "live" }
      : mode === "poll"
        ? { label: "polling 2s", cls: "live" }
        : mode === "error"
          ? { label: "unavailable", cls: "attn" }
          : { label: "starting…", cls: "" };

  const segments: SegmentDef[] = [
    { key: "queue", cls: "s-queue", label: "Queue", value: queueCount, states: [], queueOnly: true },
    { key: "attention", cls: "s-attn", label: "Attention", value: attentionCount, states: [], attentionOnly: true },
    { key: "satisfied", cls: "s-satisfied", label: "Satisfied", value: counts.satisfied, states: ["satisfied"] },
    { key: "partial", cls: "s-partial", label: "Partial", value: counts.partial, states: ["partial"] },
    { key: "collecting", cls: "s-collecting", label: "Collecting", value: counts.collecting, states: ["collecting"] },
    { key: "missing", cls: "s-missing", label: "Missing", value: counts.missing, states: ["missing"] },
    { key: "pending", cls: "s-pending", label: "Pending confirm", value: counts["pending-confirm"], states: ["pending-confirm"] },
    { key: "queued", cls: "s-queued", label: "Queued", value: counts.queued, states: ["queued"] },
    {
      key: "active",
      cls: "s-active",
      label: "Active",
      value: counts.installing + counts["reboot-pending"] + counts["lease-held"],
      states: ["installing", "reboot-pending", "lease-held"],
    },
    { key: "failed", cls: "s-failed", label: "Failed", value: counts.failed, states: ["failed"] },
    { key: "ineligible", cls: "s-ineligible", label: "Ineligible", value: counts.ineligible, states: ["ineligible"] },
    { key: "stale", cls: "s-stale", label: "Stale", value: staleCount, states: [], staleOnly: true },
    {
      key: "silent",
      cls: "s-stale",
      label: "Silent",
      value: livenessCounts.silent ?? 0,
      states: [],
      livenessOnly: ["silent"],
    },
    {
      key: "never",
      cls: "s-missing",
      label: "Never",
      value: livenessCounts.never ?? 0,
      states: [],
      livenessOnly: ["never"],
    },
    {
      key: "polling-only",
      cls: "s-pending",
      label: "Polling only",
      value: livenessCounts["polling-only"] ?? 0,
      states: [],
      livenessOnly: ["polling-only"],
    },
    {
      key: "progress-stuck",
      cls: "s-active",
      label: "Progress stuck",
      value: progressStuckCount,
      states: [],
      progressStuckOnly: true,
    },
    {
      key: "action-stuck",
      cls: "s-attn",
      label: "Action stuck",
      value: actionStuckCount,
      states: [],
      actionStuckOnly: true,
    },
  ];
  const activeSegment = segments.find((s) => s.key === stateFilter) ?? null;
  const selectedReleaseLabel =
    releaseOptions.find((row) => row.releaseId === releaseFilter)?.label ??
    releaseFilter;
  const flowToday = flow?.flow[flow.flow.length - 1] ?? null;

  const filteredAndSortedHosts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const bySeg = activeSegment
      ? hosts.filter((h) => {
          if (activeSegment.queueOnly) return isQueueHost(h);
          if (activeSegment.attentionOnly) return isAttention(h);
          if (activeSegment.staleOnly) return Boolean(h.stale);
          if (activeSegment.livenessOnly) {
            return activeSegment.livenessOnly.includes(h.liveness ?? "unknown");
          }
          if (activeSegment.progressStuckOnly) return Boolean(h.progressStuck);
          if (activeSegment.actionStuckOnly) return Boolean(h.actionStuck);
          return activeSegment.states.includes(h.state);
        })
      : hosts;

    const bySearch = q
      ? bySeg.filter(
          (h) =>
            h.hostId.toLowerCase().includes(q) ||
            h.state.toLowerCase().includes(q) ||
            (h.reason ?? "").toLowerCase().includes(q) ||
            (h.nextAction ?? "").toLowerCase().includes(q) ||
            (h.nextActionReason ?? "").toLowerCase().includes(q),
        )
      : bySeg;

    if (activeSegment?.queueOnly) {
      return [...bySearch].sort(compareQueueHosts);
    }

    const sorted = [...bySearch].sort((a: FleetHost, b: FleetHost) => {
      let cmp = 0;
      if (sortField === "hostId") {
        cmp = a.hostId.localeCompare(b.hostId);
      } else if (sortField === "state") {
        cmp = a.state.localeCompare(b.state);
      } else if (sortField === "stateAgeSeconds") {
        cmp = (a.stateAgeSeconds ?? -1) - (b.stateAgeSeconds ?? -1);
      } else if (sortField === "planLen") {
        cmp = (a.planLen ?? 0) - (b.planLen ?? 0);
      } else if (sortField === "lastSeenAt") {
        const ta = a.lastSeenAt ? new Date(a.lastSeenAt).getTime() : 0;
        const tb = b.lastSeenAt ? new Date(b.lastSeenAt).getTime() : 0;
        cmp = ta - tb;
      }
      return sortDir === "asc" ? cmp : -cmp;
    });
    return sorted;
  }, [hosts, activeSegment, searchQuery, sortField, sortDir]);

  const totalPages = Math.max(1, Math.ceil(filteredAndSortedHosts.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedHosts = filteredAndSortedHosts.slice(
    (safePage - 1) * pageSize,
    safePage * pageSize,
  );

  // Prune selection to hosts still in pending-confirm
  useEffect(() => {
    const pendingSet = new Set(
      hosts
        .filter((h) => h.state === "pending-confirm" || h.planNeedsConfirm)
        .map((h) => h.hostId),
    );
    setSelectedHostIds((prev) => {
      const next = prev.filter((id) => pendingSet.has(id));
      return next.length === prev.length ? prev : next;
    });
  }, [hosts]);

  // A preview is a snapshot of the selected confirmable hosts. If the live
  // snapshot drops one (the plan changed or another operator confirmed it),
  // discard the preview instead of confirming a host the operator no longer
  // sees as selected.
  useEffect(() => {
    if (!batchPreview) return;
    const selected = new Set(selectedHostIds);
    if ((batchPreview.confirmable ?? []).some((c) => !selected.has(c.hostId))) {
      setBatchPreview(null);
      setBatchKey(null);
    }
  }, [selectedHostIds, batchPreview]);

  const confirmableVisible = pagedHosts.filter(
    (h) => h.state === "pending-confirm" || h.planNeedsConfirm,
  );

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortField(field);
      setSortDir("asc");
    }
  };

  const sortArrow = (field: SortField) =>
    sortField === field ? (sortDir === "asc" ? " ▲" : " ▼") : "";

  const resetBatch = () => {
    setBatchPreview(null);
    setBatchOutcome(null);
    setBatchKey(null);
  };

  const onPreviewBatch = async (hostIds?: string[]) => {
    const ids = hostIds ?? selectedHostIds;
    if (ids.length === 0) return;
    setBatchBusy(true);
    setError(null);
    setNote(null);
    setBatchOutcome(null);
    setBatchPreview(null);
    setBatchKey(null);
    try {
      const res = await confirmFleetBatch(settings, ids, { dryRun: true });
      setBatchPreview(res);
      setBatchKey(crypto.randomUUID());
      if ((res.confirmable?.length ?? 0) === 0) {
        setNote(
          `Nothing to confirm — ${res.skipped?.length ?? 0} host(s) skipped. No confirm request was sent.`,
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBatchBusy(false);
    }
  };

  const onConfirmBatch = async () => {
    const preview = batchPreview;
    if (!preview || (preview.confirmable?.length ?? 0) === 0) return;
    const confirmable = preview.confirmable ?? [];
    const hostIds = confirmable.map((c) => c.hostId);
    const expectedDigests = Object.fromEntries(
      confirmable
        .filter((c) => Boolean(c.planDigest))
        .map((c) => [c.hostId, c.planDigest as string]),
    );
    setBatchBusy(true);
    setError(null);
    setNote(null);
    try {
      const res = await confirmFleetBatch(settings, hostIds, {
        expectedDigests,
        idempotencyKey: batchKey ?? undefined,
      });
      setBatchOutcome(res);
      setBatchPreview(null);
      setBatchKey(null);
      setNote(
        `Confirmed ${res.confirmedHosts.length} host(s) (${res.jobsQueued} step job(s) queued).` +
          `${res.skipped?.length ? ` Skipped ${res.skipped.length}.` : ""}` +
          `${res.idempotentReplay ? " Replayed the stored response for this idempotency key." : ""}`,
      );
      setSelectedHostIds([]);
      const fleetBase = fleetUrl(settings);
      const url = releaseFilter
        ? `${fleetBase}?releaseId=${encodeURIComponent(releaseFilter)}`
        : fleetBase;
      const fresh = await fetchFleet(url);
      setSnapshot(fresh);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBatchBusy(false);
    }
  };

  // A Queue row's confirm-plan action pre-fills the existing O1 batch flow with
  // that one host: the dry run is still the gate, so the operator sees the
  // confirmable/skipped outcome before anything is queued.
  const onQueueConfirm = (hostId: string) => {
    if (!canControl || batchBusy) return;
    setSelectedHostIds([hostId]);
    setBatchOutcome(null);
    void onPreviewBatch([hostId]);
  };

  const onFilterRelease = (releaseId: string) => {
    setReleaseFilter(releaseId);
    setPage(1);
  };

  const empty = !authenticated
    ? {
        title: "Not signed in",
        hint: "Sign in to the Portal; hosts appear here as Agents report them.",
      }
    : error
      ? {
          title: "Fleet projection unavailable",
          hint: "The last fetch failed — see the connection banner above.",
        }
      : {
          title: "No hosts reporting yet",
          hint: "Hosts appear here once Agents register and send a snapshot.",
        };

  return (
    <>
      <h1>
        <span>Fleet</span>
        <span className={`chip ${feed.cls}`.trim()}>{feed.label}</span>
        {snapshot?.at ? (
          <span className="h1-meta" title={snapshot.at}>
            snapshot {formatLocalTime(snapshot.at)}
          </span>
        ) : null}
      </h1>

      {!authenticated ? (
        <SignInNotice hint="Lab mode accepts the shared lab key at sign-in." />
      ) : null}
      {sseNote ? (
        <p className="note" style={{ margin: "0 0 12px" }}>
          {sseNote}
        </p>
      ) : null}
      {error ? <div className="banner error">{error}</div> : null}
      {note ? <div className="banner ok">{note}</div> : null}

      <div className="toolbar">
        <input
          value={searchQuery}
          onChange={(e) => {
            setSearchQuery(e.target.value);
            setPage(1);
          }}
          placeholder="Search host id, state or reason…"
          aria-label="Search fleet hosts"
          style={{ width: 240 }}
        />
        {releaseOptions.length > 0 ? (
          <>
            <label htmlFor="fleetRelease">Campaign</label>
            <select
              id="fleetRelease"
              value={releaseFilter}
              onChange={(e) => {
                setReleaseFilter(e.target.value);
                setPage(1);
              }}
            >
              <option value="">All open releases</option>
              {releaseOptions.map((row) => (
                <option key={row.releaseId} value={row.releaseId}>
                  {row.label}
                </option>
              ))}
            </select>
          </>
        ) : null}
        {canControl && selectedHostIds.length > 0 ? (
          <AsyncButton
            type="button"
            className="btn"
            busy={batchBusy}
            busyLabel="Preflighting…"
            onClick={() => void onPreviewBatch()}
          >
            Preview selected ({selectedHostIds.length})
          </AsyncButton>
        ) : null}
        {batchPreview || batchOutcome ? (
          <button
            type="button"
            className="btn secondary"
            onClick={resetBatch}
            disabled={batchBusy}
          >
            Clear batch
          </button>
        ) : null}
      </div>

      {releaseFilter ? (
        <section className="rollout" aria-labelledby="rolloutTitle">
          <div className="rollout-head">
            <h2 className="section-title" id="rolloutTitle">
              Rollout
              <span className="h1-meta">{selectedReleaseLabel}</span>
            </h2>
            <span className="note" style={{ margin: 0 }}>
              UTC days · last {flow?.flow.length ?? 14} · refreshed 15s
            </span>
          </div>
          {flowError ? (
            <p className="note" role="status">
              Rollout flow unavailable: {flowError}
            </p>
          ) : null}
          {flow && flowToday ? (
            <>
              <p className="rollout-today">
                <span>
                  Today <strong>{flowToday.entered}</strong> started
                </span>
                <span>
                  <strong>{flowToday.satisfied}</strong> satisfied
                </span>
                <span>
                  <strong>{flowToday.failed}</strong> failed
                </span>
                <span className={flowToday.reentered > 0 ? "attn" : undefined}>
                  <strong>{flowToday.reentered}</strong> regressed
                </span>
              </p>
              <div className="table-scroll">
                <table
                  className="rollout-table"
                  aria-label={`Rollout flow for ${selectedReleaseLabel}, last ${flow.flow.length} UTC days`}
                >
                  <thead>
                    <tr>
                      <th scope="col">UTC day</th>
                      {flow.flow.map((day) => (
                        <th key={day.day} scope="col" title={day.day}>
                          {day.day.slice(5)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <th scope="row">Started</th>
                      {flow.flow.map((day) => (
                        <td key={day.day}>{day.entered}</td>
                      ))}
                    </tr>
                    <tr>
                      <th scope="row">Satisfied</th>
                      {flow.flow.map((day) => (
                        <td key={day.day}>{day.satisfied}</td>
                      ))}
                    </tr>
                    <tr>
                      <th scope="row">Failed</th>
                      {flow.flow.map((day) => (
                        <td key={day.day}>{day.failed}</td>
                      ))}
                    </tr>
                    <tr>
                      <th scope="row">Regressed</th>
                      {flow.flow.map((day) => (
                        <td key={day.day} className={day.reentered > 0 ? "attn" : undefined}>
                          {day.reentered}
                        </td>
                      ))}
                    </tr>
                  </tbody>
                </table>
              </div>
              {flow.regressions.length > 0 ? (
                <div
                  className="rollout-regressions"
                  role="group"
                  aria-label="Regressed hosts"
                >
                  {(() => {
                    const newest = flow.regressions[0];
                    return (
                      <Link
                        className="chip attn"
                        to={`/diagnosis?host=${encodeURIComponent(newest.hostId)}`}
                        title={`${newest.hostId}: ${newest.fromState} → ${newest.toState} at ${formatLocalTime(newest.at)}${newest.reason ? ` · ${newest.reason}` : ""}`}
                      >
                        Regressions {flow.regressions.length}
                      </Link>
                    );
                  })()}
                  {flow.regressions.slice(1, 6).map((regression) => (
                    <Link
                      key={`${regression.hostId}-${regression.at}`}
                      to={`/diagnosis?host=${encodeURIComponent(regression.hostId)}`}
                      title={`${regression.fromState} → ${regression.toState} at ${formatLocalTime(regression.at)}${regression.reason ? ` · ${regression.reason}` : ""}`}
                    >
                      {regression.hostId}
                    </Link>
                  ))}
                  {flow.regressions.length > 6 ? (
                    <span className="note" style={{ margin: 0 }}>
                      +{flow.regressions.length - 6} more in the 14-day window
                    </span>
                  ) : null}
                </div>
              ) : null}
            </>
          ) : null}
        </section>
      ) : null}

      {batchPreview ? (
        <div className="banner ok" role="status">
          <strong>
            {batchPreview.confirmable?.length ?? 0} confirmable,{" "}
            {batchPreview.skipped?.length ?? 0} skipped
          </strong>
          <span className="note" style={{ marginLeft: 8 }}>
            dry run · nothing has been queued yet
          </span>
          {(batchPreview.skipped?.length ?? 0) > 0 ? (
            <ul className="plain-list" style={{ marginTop: 6, marginBottom: 8 }}>
              {(batchPreview.skipped ?? []).slice(0, 12).map((s) => (
                <li key={`${s.hostId}-${s.reason}`}>
                  <code>{s.hostId}</code> — {s.reason}
                  {s.detail ? ` (${s.detail})` : ""}
                </li>
              ))}
              {(batchPreview.skipped?.length ?? 0) > 12 ? (
                <li>… {(batchPreview.skipped?.length ?? 0) - 12} more</li>
              ) : null}
            </ul>
          ) : null}
          {(batchPreview.confirmable?.length ?? 0) > 0 ? (
            <button
              type="button"
              className="btn"
              disabled={batchBusy}
              onClick={() => void onConfirmBatch()}
            >
              Confirm {batchPreview.confirmable?.length} host(s)
            </button>
          ) : (
            <p className="note" style={{ margin: "4px 0 0" }}>
              Nothing to confirm — no confirm request will be sent.
            </p>
          )}
        </div>
      ) : null}

      {batchOutcome ? (
        <div
          className={`banner ${(batchOutcome.skipped?.length ?? 0) > 0 ? "warn" : "ok"}`}
          role="status"
        >
          <strong>
            Confirmed {batchOutcome.confirmedHosts.length} host(s) ·{" "}
            {batchOutcome.jobsQueued} step job(s) queued ·{" "}
            {batchOutcome.skipped?.length ?? 0} skipped
          </strong>
          {batchOutcome.idempotentReplay ? (
            <span className="note" style={{ marginLeft: 8 }}>
              stored response replayed
            </span>
          ) : null}
          {(batchOutcome.skipped?.length ?? 0) > 0 ? (
            <ul className="plain-list" style={{ marginTop: 6, marginBottom: 0 }}>
              {(batchOutcome.skipped ?? []).slice(0, 12).map((s) => (
                <li key={`${s.hostId}-${s.reason}`}>
                  <code>{s.hostId}</code> — {s.reason}
                  {s.detail ? ` (${s.detail})` : ""}
                </li>
              ))}
              {(batchOutcome.skipped?.length ?? 0) > 12 ? (
                <li>… {(batchOutcome.skipped?.length ?? 0) - 12} more</li>
              ) : null}
            </ul>
          ) : null}
        </div>
      ) : null}

      <div className="fleet-strip">
        {segments.map((s) => (
          <button
            key={s.key}
            type="button"
            className={`seg ${s.cls}${s.value === 0 ? " zero" : ""}${stateFilter === s.key ? " on" : ""}`}
            onClick={() => {
              setStateFilter((prev) => (prev === s.key ? "" : s.key));
              setPage(1);
            }}
            title={stateFilter === s.key ? "Clear filter" : `Show only: ${s.label}`}
          >
            <div className="n">{s.value}</div>
            <div className="l">{s.label}</div>
          </button>
        ))}
      </div>
      {activeSegment ? (
        <p className="note" style={{ margin: "0 0 12px" }}>
          Filtered: {activeSegment.label} — click the segment again to clear.
        </p>
      ) : null}

      {activeSegment?.queueOnly ? (
        <QueueTable
          hosts={pagedHosts}
          fleetEmpty={hosts.length === 0}
          searchQuery={searchQuery}
          canControl={canControl}
          canPublish={canPublish}
          batchBusy={batchBusy}
          releaseFilter={releaseFilter}
          onConfirm={onQueueConfirm}
          onFilterRelease={onFilterRelease}
        />
      ) : (
      <table className="fleet">
        <thead>
          <tr>
            {canControl ? (
              <th style={{ width: 34 }}>
                <input
                  type="checkbox"
                  aria-label="Select all confirmable hosts on page"
                  disabled={confirmableVisible.length === 0}
                  checked={
                    confirmableVisible.length > 0 &&
                    confirmableVisible.every((h) =>
                      selectedHostIds.includes(h.hostId),
                    )
                  }
                  onChange={(e) => {
                    if (e.target.checked) {
                      const add = confirmableVisible.map((h) => h.hostId);
                      setSelectedHostIds((prev) => [
                        ...new Set([...prev, ...add]),
                      ]);
                    } else {
                      const remove = new Set(
                        confirmableVisible.map((h) => h.hostId),
                      );
                      setSelectedHostIds((prev) =>
                        prev.filter((id) => !remove.has(id)),
                      );
                    }
                  }}
                />
              </th>
            ) : null}
            <th className="sortable-th" onClick={() => toggleSort("hostId")}>
              Host{sortArrow("hostId")}
            </th>
            <th className="sortable-th" onClick={() => toggleSort("state")}>
              State{sortArrow("state")}
            </th>
            <th
              className="sortable-th"
              onClick={() => toggleSort("stateAgeSeconds")}
              title="Time since the host entered its current projected state"
            >
              In state for{sortArrow("stateAgeSeconds")}
            </th>
            <th>Health</th>
            <th>Progress</th>
            <th>Open action</th>
            <th className="sortable-th" onClick={() => toggleSort("planLen")}>
              Plan len{sortArrow("planLen")}
            </th>
            <th>Needs confirm</th>
            <th className="sortable-th" onClick={() => toggleSort("lastSeenAt")}>
              Last seen{sortArrow("lastSeenAt")}
            </th>
            <th>Reason</th>
          </tr>
        </thead>
        <tbody>
          {pagedHosts.length === 0 ? (
            <tr>
              <td colSpan={canControl ? 11 : 10}>
                <EmptyState
                  title={hosts.length === 0 ? empty.title : "No hosts in this view"}
                  hint={
                    hosts.length === 0
                      ? empty.hint
                      : "Clear the search or segment filter to see the whole fleet."
                  }
                />
              </td>
            </tr>
          ) : (
            pagedHosts.map((h) => {
              const confirmable =
                h.state === "pending-confirm" || Boolean(h.planNeedsConfirm);
              const collectionRequirements = h.collectionRequirements ?? 0;
              const collectingEntries = h.collectingEntries ?? 0;
              const skip = batchPreview?.skipped?.find((s) => s.hostId === h.hostId);
              return (
                <tr
                  key={h.hostId}
                  className={skip ? "row-dim" : undefined}
                  title={skip ? `Not confirmable: ${skip.reason}` : undefined}
                >
                  {canControl ? (
                    <td>
                      {confirmable ? (
                        <input
                          type="checkbox"
                          aria-label={`Select ${h.hostId} for batch confirm`}
                          title={skip ? `Not confirmable: ${skip.reason}` : undefined}
                          disabled={Boolean(skip)}
                          checked={selectedHostIds.includes(h.hostId)}
                          onChange={(e) => {
                            setBatchPreview(null);
                            setBatchKey(null);
                            setSelectedHostIds((prev) =>
                              e.target.checked
                                ? [...prev, h.hostId]
                                : prev.filter((x) => x !== h.hostId),
                            );
                          }}
                        />
                      ) : null}
                    </td>
                  ) : null}
                  <td>
                    <Link to={`/diagnosis?host=${encodeURIComponent(h.hostId)}`}>
                      {h.hostId}
                    </Link>
                  </td>
                  <td>
                    {h.state}
                    {h.collecting ? (
                      <Link
                        to={`/diagnosis?host=${encodeURIComponent(h.hostId)}#collection`}
                        className="chip"
                        title={`Read-only collection phase: ${collectionRequirements} requirement(s), ${collectingEntries} collecting entr${collectingEntries === 1 ? "y" : "ies"}. The Agent re-reads them on its next tick; no confirmation is required. Open Diagnosis for the requirement rows.`}
                      >
                        {collectionRequirements} req
                        {collectingEntries > 0
                          ? ` · ${collectingEntries} ${collectingEntries === 1 ? "entry" : "entries"}`
                          : ""}
                      </Link>
                    ) : null}
                    {h.stale ? (
                      <span
                        className="chip attn"
                        title={`No report for ${formatAgeSeconds(h.staleForSeconds)}`}
                      >
                        stale {formatAgeSeconds(h.staleForSeconds)}
                      </span>
                    ) : null}
                    {h.jobStuck ? (
                      <span
                        className="chip warn"
                        title={`Oldest install job age ${formatAgeSeconds(h.oldestJobAgeSeconds)}`}
                      >
                        stuck {formatAgeSeconds(h.oldestJobAgeSeconds)}
                      </span>
                    ) : null}
                    {h.policyReason ? (
                      <span
                        className={`chip ${
                          h.policyReason === "retry-exhausted" ||
                          h.policyReason === "backoff"
                            ? "attn"
                            : "warn"
                        }`.trim()}
                        title={
                          h.policyReason === "pacing"
                            ? "Deferred by the release start budget (first starts only; retries do not consume it)."
                            : h.policyReason === "backoff"
                              ? "Waiting for the retry backoff window after a failed attempt."
                              : h.policyReason === "retry-exhausted"
                                ? "Max attempts reached; an operator override or a manual retry is required."
                                : `Release policy gate: ${h.policyReason}.`
                        }
                      >
                        {h.policyReason}
                      </span>
                    ) : null}
                    {h.overrideKind ? (
                      <span
                        className="chip live"
                        title={`Operator override ${h.overrideKind}${
                          h.overrideReason ? `: ${h.overrideReason}` : ""
                        }${
                          h.overrideExpiresAt
                            ? ` (expires ${formatLocalTime(h.overrideExpiresAt)})`
                            : " (no expiry)"
                        }`}
                      >
                        override {h.overrideKind}
                      </span>
                    ) : null}
                  </td>
                  <td title={h.stateSince ? `Since ${formatLocalTime(h.stateSince)}` : undefined}>
                    {typeof h.stateAgeSeconds === "number"
                      ? h.stateAgeSeconds < 60
                        ? "<1m"
                        : formatAgeSeconds(h.stateAgeSeconds)
                      : "—"}
                  </td>
                  <td>
                    <span
                      className={`chip ${livenessClass(h.liveness)}`.trim()}
                      title={
                        h.liveness === "unknown"
                          ? "No health heartbeat from this Agent (old Agent) or a residual signal combination."
                          : `Liveness: ${h.liveness ?? "unknown"}`
                      }
                    >
                      {h.liveness ?? "unknown"}
                    </span>
                    {typeof h.healthAgeSeconds === "number" ? (
                      <span className="note" style={{ marginLeft: 6 }}>
                        {formatAgeSeconds(h.healthAgeSeconds)}
                      </span>
                    ) : null}
                    {typeof h.tickLagSeconds === "number" ? (
                      <span className="note" style={{ marginLeft: 6 }}>
                        lag {formatAgeSeconds(h.tickLagSeconds)}
                      </span>
                    ) : null}
                    {typeof h.queueDepth === "number" ? (
                      <span className="note" style={{ marginLeft: 6 }}>
                        q{h.queueDepth}
                      </span>
                    ) : null}
                  </td>
                  <td>
                    {typeof h.progressStepIndex === "number" &&
                    typeof h.progressStepTotal === "number" ? (
                      <span title={h.progressLabel ?? ""}>
                        step {h.progressStepIndex}/{h.progressStepTotal}
                        {h.progressLabel ? ` · ${h.progressLabel}` : ""}
                      </span>
                    ) : (
                      "—"
                    )}
                    {h.progressStuck ? (
                      <span
                        className="chip warn"
                        title={`No step progress for ${formatAgeSeconds(h.progressAgeSeconds ?? 0)}`}
                      >
                        stuck {formatAgeSeconds(h.progressAgeSeconds ?? 0)}
                      </span>
                    ) : null}
                    {h.compensationStatus ? (
                      <span
                        className={`chip ${h.compensationStatus === "failed" ? "attn" : ""}`.trim()}
                        title={h.compensationEvidenceUri ?? "Compensation evidence"}
                      >
                        recovery {h.compensationStatus}
                      </span>
                    ) : null}
                  </td>
                  <td>
                    {h.openActionKind ? (
                      <span
                        className={`chip ${h.actionStuck ? "attn" : h.openActionStatus === "acknowledged" ? "live" : "warn"}`.trim()}
                        title={`${h.openActionKind} is ${h.openActionStatus} since ${formatAgeSeconds(h.openActionAgeSeconds ?? 0)} ago${h.actionStuck ? " — action stuck" : ""}`}
                      >
                        {h.openActionKind} · {h.openActionStatus} ·{" "}
                        {formatAgeSeconds(h.openActionAgeSeconds ?? 0)}
                      </span>
                    ) : (
                      "—"
                    )}
                    {h.actionStuck ? (
                      <span className="chip attn" title="Open/acknowledged operator intent past its stuck threshold">
                        action stuck
                      </span>
                    ) : null}
                  </td>
                  <td>{h.planLen ?? "—"}</td>
                  <td>{h.planNeedsConfirm ? "yes" : "—"}</td>
                  <td>{formatLocalTime(h.lastSeenAt)}</td>
                  <td>{h.reason || "—"}</td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>
      )}

      {filteredAndSortedHosts.length > 0 ? (
        <div className="pagination-bar">
          <div>
            Showing {(safePage - 1) * pageSize + 1}–
            {Math.min(safePage * pageSize, filteredAndSortedHosts.length)} of{" "}
            {filteredAndSortedHosts.length} host(s)
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <label htmlFor="fleetPageSize">Rows</label>
            <select
              id="fleetPageSize"
              value={pageSize}
              onChange={(e) => {
                setPageSize(Number(e.target.value));
                setPage(1);
              }}
              style={{ padding: "3px 6px", fontSize: 12 }}
            >
              <option value={25}>25</option>
              <option value={50}>50</option>
              <option value={100}>100</option>
            </select>
            <button
              type="button"
              className="btn secondary"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
            >
              Prev
            </button>
            <span>
              Page {safePage} / {totalPages}
            </span>
            <button
              type="button"
              className="btn secondary"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
            >
              Next
            </button>
          </div>
        </div>
      ) : null}

      <p className="note">
        The <strong>Queue</strong> orders hosts by the Engine&apos;s next-action
        priority and time; a confirm-plan row opens the same dry-run batch
        preview with that host pre-selected. Select{" "}
        <code>pending-confirm</code> hosts above for a multi-host batch, preview
        it to see confirmable and skipped hosts with reasons, then confirm only
        the confirmable ones. Click a host for Desired vs Observed Diagnosis.
      </p>
    </>
  );
}

function diagnosisHref(hostId: string): string {
  return `/diagnosis?host=${encodeURIComponent(hostId)}`;
}

// QueueAction renders the single action for one Queue row. It only chooses a
// destination from the Engine code; it never derives a code from row state.
function QueueAction({
  host,
  canControl,
  canPublish,
  batchBusy,
  releaseFilter,
  onConfirm,
  onFilterRelease,
}: {
  host: FleetHost;
  canControl: boolean;
  canPublish: boolean;
  batchBusy: boolean;
  releaseFilter: string;
  onConfirm: (hostId: string) => void;
  onFilterRelease: (releaseId: string) => void;
}) {
  switch (host.nextAction) {
    case "confirm-plan":
      return canControl ? (
        <button
          type="button"
          className="btn secondary"
          disabled={batchBusy}
          onClick={() => onConfirm(host.hostId)}
        >
          Preview &amp; confirm
        </button>
      ) : (
        <Link className="btn secondary" to={diagnosisHref(host.hostId)}>
          Review plan
        </Link>
      );
    case "review-failure":
      return (
        <Link className="btn secondary" to={diagnosisHref(host.hostId)}>
          Review failure
        </Link>
      );
    case "investigate-stale":
      return (
        <Link className="btn secondary" to={diagnosisHref(host.hostId)}>
          Investigate host
        </Link>
      );
    case "fix-eligibility":
      return (
        <Link className="btn secondary" to={diagnosisHref(host.hostId)}>
          Fix eligibility
        </Link>
      );
    case "collect-inputs":
      return (
        <Link
          className="btn secondary"
          to={`${diagnosisHref(host.hostId)}#collection`}
        >
          Open collection
        </Link>
      );
    case "review-policy":
      if (canPublish) {
        return (
          <Link className="btn secondary" to="/publish?tab=releases">
            Release policy
          </Link>
        );
      }
      if (host.releaseId && host.releaseId !== releaseFilter) {
        return (
          <button
            type="button"
            className="btn secondary"
            onClick={() => onFilterRelease(host.releaseId as string)}
          >
            Filter release
          </button>
        );
      }
      return <span className="note">policy limit</span>;
    case "wait-agent":
      return <span className="note">waiting</span>;
    default:
      // `none` never enters the Queue; an unknown future code stays visible in
      // the chip but gets no invented action.
      return null;
  }
}

// QueueTable is the O2 client-side view: hosts with an Engine-projected next
// action, ordered by priority desc then nextActionSince asc. It is not a second
// state vocabulary: every label and code comes from the Engine fields.
function QueueTable({
  hosts,
  fleetEmpty,
  searchQuery,
  canControl,
  canPublish,
  batchBusy,
  releaseFilter,
  onConfirm,
  onFilterRelease,
}: {
  hosts: FleetHost[];
  fleetEmpty: boolean;
  searchQuery: string;
  canControl: boolean;
  canPublish: boolean;
  batchBusy: boolean;
  releaseFilter: string;
  onConfirm: (hostId: string) => void;
  onFilterRelease: (releaseId: string) => void;
}) {
  const emptyTitle = fleetEmpty
    ? "No hosts reporting yet"
    : searchQuery.trim()
      ? "No queued host matches the search"
      : "Queue is clear";
  const emptyHint = fleetEmpty
    ? "Hosts appear here once Agents register and send a snapshot."
    : searchQuery.trim()
      ? "Clear the search to see the whole queue."
      : "No host has a next action; Agents are idle or the fleet is satisfied.";

  return (
    <table className="fleet queue">
      <thead>
        <tr>
          <th>Host</th>
          <th>Next action</th>
          <th>Why</th>
          <th>Since</th>
          <th>State</th>
          <th>Release</th>
        </tr>
      </thead>
      <tbody>
        {hosts.length === 0 ? (
          <tr>
            <td colSpan={6}>
              <EmptyState title={emptyTitle} hint={emptyHint} />
            </td>
          </tr>
        ) : (
          hosts.map((h) => {
            const attention = h.attentionReasons ?? [];
            return (
              <tr key={h.hostId}>
                <td>
                  <Link to={diagnosisHref(h.hostId)}>{h.hostId}</Link>
                </td>
                <td>
                  <span
                    className={`chip ${nextActionTone(h.nextAction)}`.trim()}
                    title={nextActionHint(h.nextAction)}
                  >
                    {nextActionLabel(h.nextAction)}
                  </span>
                  <div style={{ marginTop: 6 }}>
                    <QueueAction
                      host={h}
                      canControl={canControl}
                      canPublish={canPublish}
                      batchBusy={batchBusy}
                      releaseFilter={releaseFilter}
                      onConfirm={onConfirm}
                      onFilterRelease={onFilterRelease}
                    />
                  </div>
                </td>
                <td>{h.nextActionReason || "—"}</td>
                <td title={h.nextActionSince ?? undefined}>
                  {formatLocalTime(h.nextActionSince)}
                </td>
                <td>
                  {h.state}
                  {attention.map((reason) => (
                    <span
                      key={reason}
                      className={`chip ${attentionTone(reason)}`.trim()}
                      title={attentionHint(reason)}
                    >
                      {attentionLabel(reason)}
                    </span>
                  ))}
                </td>
                <td>
                  {h.releaseId ? (
                    <code title={h.releaseId}>{shortId(h.releaseId)}</code>
                  ) : releaseFilter ? (
                    <span className="note">filtered</span>
                  ) : (
                    "—"
                  )}
                </td>
              </tr>
            );
          })
        )}
      </tbody>
    </table>
  );
}
