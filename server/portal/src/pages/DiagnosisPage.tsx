import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { AdmissionStateChip, LifecycleChip } from "../components/AdmissionChips";
import { AsyncButton } from "../components/AsyncButton";
import { ConfirmButton } from "../components/ConfirmButton";
import { contractDigestVersion } from "../components/ContractSemantics";
import { CopyIdPill } from "../components/CopyIdPill";
import { EmptyState } from "../components/EmptyState";
import { SignInNotice } from "../components/SignInNotice";
import {
  confirmHostPlan,
  confirmJob,
  createHostOverride,
  deleteHostOverride,
  fetchDue,
  fetchHostHistory,
  fetchHostHealth,
  fetchHostOperatorActions,
  fetchHostSelfUpdate,
  fetchHostParameters,
  fetchHostState,
  fetchHostTransitions,
  fetchParameters,
  ineligibleReason,
  listAdmissions,
  planStepId,
  transitionJob,
  type AuditEventRow,
  type CollectionState,
  type DueBundle,
  type HostObservedState,
  type HostHealth,
  type HostOverrideCreate,
  type HostParameters,
  type HostTransition,
  type SelfUpdateStatus,
  type InstallJob,
  type InstallJobRow,
  type OpsJob,
  type OperatorAction,
  type Parameter,
  type ParameterAdmission,
  type ParameterCatalog,
  type PlanStep,
} from "../lib/api";
import { parameterDetailUrl } from "../lib/admission";
import { useAuth } from "../lib/auth";
import { fetchFleet, type FleetHost } from "../lib/fleet";
import { formatAgeSeconds, formatLocalTime } from "../lib/format";
import {
  SETTINGS_CHANGED_EVENT,
  fleetUrl,
  loadSettings,
  type PortalSettings,
} from "../lib/settings";

function jobIdOf(job: InstallJob): string | undefined {
  const id = job.jobId;
  return typeof id === "string" && id ? id : undefined;
}

type PackRef = { id?: string; rev?: number; contentHash?: string };

type HistoryBundle = {
  hostId: string;
  installJobs: InstallJobRow[];
  opsJobs: OpsJob[];
  events: AuditEventRow[];
};

type DiffRow = {
  dim: string;
  observedVal: string;
  targetVal: string;
  viaStep: string;
  status: "drift" | "aligned";
};

function formatDimValue(v: unknown): string {
  if (v === undefined) return "absent";
  if (v === null) return "null";
  if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
    return String(v);
  }
  return JSON.stringify(v);
}

function buildDesiredVsObservedDiff(
  observed: HostObservedState | null,
  plan: PlanStep[],
): DiffRow[] {
  const obsDims = observed?.dimensions ?? {};
  const targetByDim = new Map<string, { val: unknown; stepId: string }>();
  for (const step of plan) {
    const adv = step.advances ?? {};
    for (const [dim, val] of Object.entries(adv)) {
      if (dim === "rebootPending") continue;
      targetByDim.set(dim, { val, stepId: `${step.id}@${step.rev}` });
    }
  }
  const allDims = new Set<string>([
    ...Object.keys(obsDims),
    ...targetByDim.keys(),
  ]);
  const rows: DiffRow[] = [];
  for (const dim of [...allDims].sort((a, b) => a.localeCompare(b))) {
    const cur = obsDims[dim];
    const target = targetByDim.get(dim);
    if (!target) {
      rows.push({
        dim,
        observedVal: formatDimValue(cur),
        targetVal: formatDimValue(cur),
        viaStep: "—",
        status: "aligned",
      });
    } else {
      const curStr = formatDimValue(cur);
      const tgtStr = formatDimValue(target.val);
      rows.push({
        dim,
        observedVal: curStr,
        targetVal: tgtStr,
        viaStep: target.stepId,
        status: curStr === tgtStr ? "aligned" : "drift",
      });
    }
  }
  return rows;
}

function compactJson(value: unknown): string {
  if (value == null) return "—";
  const text = typeof value === "object" ? JSON.stringify(value) : String(value);
  return text.length > 80 ? `${text.slice(0, 80)}…` : text;
}

// Collection (D11) is the read-only phase between evaluation and execution:
// the Engine re-reads stale/missing parameters before the plan can run. It is
// informational only — no confirmation gate — and collecting entries never
// surface as ineligible (P16).
function CollectionSection({
  collection,
  catalog,
  admissions,
}: {
  collection: CollectionState;
  catalog: ParameterCatalog | null;
  admissions: ParameterAdmission[];
}) {
  const collecting = collection.state === "collecting";
  // The Fleet row links here with #collection; scroll once the block renders so
  // the requirement rows are visible without a manual scroll.
  useEffect(() => {
    if (window.location.hash !== "#collection") return;
    document.getElementById("collection")?.scrollIntoView({ block: "start" });
  }, []);
  return (
    <>
      <h2 className="section-title" id="collection">
        Collection phase
        <span className={`chip ${collecting ? "" : "live"}`}>
          {collection.state}
        </span>
        <span className="note" style={{ marginLeft: 10 }}>
          <CopyIdPill value={collection.digest} head={10} tail={6} />
        </span>
      </h2>

      {collecting ? (
        <>
          <p className="note" style={{ marginTop: -4 }}>
            Read-only collection phase — the Agent reads these parameters from
            their providers on request from the Engine, nothing is applied on
            the host, and no operator confirmation is required. Collecting
            entries are never reported as ineligible; they join the plan once
            fresh observations arrive, and any gated plan still needs
            confirmation.
          </p>
          {collection.requirements.length > 0 ? (
            <div className="table-scroll">
              <table className="fleet" style={{ marginBottom: 14 }}>
                <thead>
                  <tr>
                    <th>Parameter</th>
                    <th>Endpoint</th>
                    <th>Provider</th>
                    <th>Reason</th>
                    <th>Blocked entries</th>
                  </tr>
                </thead>
                <tbody>
                  {collection.requirements.map((req) => {
                    const blocks = req.blocks ?? [];
                    const parameter = catalog?.parameters.find(
                      (item) => item.id === req.parameterId,
                    );
                    const admission =
                      admissions.find(
                        (item) =>
                          item.parameterId === req.parameterId &&
                          (!parameter ||
                            item.schemaVersion === parameter.schemaVersion),
                      ) ??
                      admissions.find(
                        (item) => item.parameterId === req.parameterId,
                      );
                    const detailHref = parameterDetailUrl(
                      req.parameterId,
                      admission?.schemaVersion ?? parameter?.schemaVersion,
                    );
                    return (
                      <tr key={req.id}>
                        <td>
                          <Link to={detailHref}>
                            <code>{req.parameterId}</code>
                          </Link>
                          {parameter?.lifecycle || admission?.state ? (
                            <div className="admission-chips">
                              <LifecycleChip lifecycle={parameter?.lifecycle} />
                              <AdmissionStateChip state={admission?.state} />
                            </div>
                          ) : null}
                        </td>
                        <td>{req.endpointId || "host"}</td>
                        <td>
                          <code>{req.providerRef || "—"}</code>
                        </td>
                        <td>
                          <span
                            className={`chip ${
                              req.reason === "error"
                                ? "attn"
                                : req.reason === "stale"
                                  ? "warn"
                                  : ""
                            }`}
                            style={{ marginLeft: 0 }}
                          >
                            {req.reason}
                          </span>
                          {req.detail ? (
                            <div className="note" style={{ marginTop: 2 }} title={req.detail}>
                              {req.detail}
                            </div>
                          ) : null}
                        </td>
                        <td>
                          {blocks.length > 0
                            ? blocks.map((entryId) => (
                                <code
                                  key={entryId}
                                  className="chip"
                                  style={{ marginLeft: 0, marginRight: 6 }}
                                >
                                  {entryId}
                                </code>
                              ))
                            : "—"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : null}
        </>
      ) : (
        <p className="note" style={{ marginTop: -4 }}>
          No collection requirements.
        </p>
      )}

      {collection.entries.length > 0 ? (
        <>
          <h3 className="section-title">Collecting entries</h3>
          <div className="table-scroll">
          <table className="fleet">
            <thead>
              <tr>
                <th>Entry</th>
                <th>Requirements</th>
              </tr>
            </thead>
            <tbody>
              {collection.entries.map((entry) => (
                <tr key={entry.entryId}>
                  <td>
                    <code>{entry.entryId}</code>
                  </td>
                  <td>
                    {entry.requirements.length > 0
                      ? entry.requirements.map((requirementId) => (
                          <code
                            key={requirementId}
                            className="chip"
                            style={{ marginLeft: 0, marginRight: 6 }}
                          >
                            {requirementId}
                          </code>
                        ))
                      : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </>
      ) : null}
    </>
  );
}

// Collection transition events (D11 follow-up) are the durable audit trail of
// the read-only collection phase: one `host.collection.transition` event per
// collection-digest change (the digest hashes requirement identity/provider/
// reason/blocks and excludes display-only detail), written by the Engine on the
// Agent /due path only. The digest stays informational and never gates
// execution (P14), so this is a compact diagnostic timeline, not a control
// surface. It reuses the existing host history fetch (no new endpoint) and
// hides itself when there is nothing to show.
type CollectionTransitionPayload = {
  previousState?: string;
  previousDigest?: string;
  state?: string;
  digest?: string;
  releaseId?: string;
  requirementCount?: number;
  trigger?: string;
  truncated?: boolean;
};

type CollectionTransitionRow = {
  eventId: string;
  at: string;
  payload: CollectionTransitionPayload;
};

const COLLECTION_TRANSITION_LIMIT = 8;

function collectionTransitionRows(
  events: AuditEventRow[],
): CollectionTransitionRow[] {
  const rows: CollectionTransitionRow[] = [];
  for (const event of events) {
    if (event.action !== "host.collection.transition") continue;
    const payload = (event.payloadDoc ?? {}) as CollectionTransitionPayload;
    rows.push({ eventId: event.eventId, at: event.at, payload });
    if (rows.length >= COLLECTION_TRANSITION_LIMIT) break;
  }
  return rows;
}

function CollectionTransitions({ events }: { events: AuditEventRow[] }) {
  const rows = collectionTransitionRows(events);
  if (rows.length === 0) return null;
  return (
    <>
      <h3 className="section-title">Collection transitions</h3>
      <p className="note" style={{ marginTop: -6 }}>
        One audit event per collection transition, detected on the Agent /due
        path (a relative-age change in a stale detail is not a transition).
        Informational only — the collection digest never gates execution (P14).
        Showing the newest {rows.length}.
      </p>
      <table className="fleet" style={{ marginBottom: 14 }}>
        <thead>
          <tr>
            <th>At</th>
            <th>Transition</th>
            <th>Requirements</th>
            <th>Digest</th>
            <th>Trigger</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.eventId}>
              <td>{formatLocalTime(row.at)}</td>
              <td>
                <span className="chip" style={{ marginLeft: 0 }}>
                  {row.payload.previousState || "none"}
                </span>
                {" → "}
                <span
                  className={`chip ${row.payload.state === "ready" ? "live" : ""}`}
                  style={{ marginLeft: 0 }}
                >
                  {row.payload.state || "—"}
                </span>
              </td>
              <td>
                {row.payload.requirementCount ?? 0}
                {row.payload.truncated ? " (capped)" : ""}
              </td>
              <td>
                <CopyIdPill value={row.payload.digest} head={10} tail={6} />
              </td>
              <td>{row.payload.trigger || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

// O3 state transitions are the append-only Fleet-state ledger for this host:
// one row per projected state change, written by the Engine on the Agent /due
// path and the state-report path. Reason-only changes never append. The
// timeline is a diagnostic read, not a control surface; it reuses the same
// newest-first endpoint the Fleet "In state for" column is derived from.
function StateTransitions({ transitions }: { transitions: HostTransition[] | null }) {
  if (transitions === null) return null;
  return (
    <>
      <h2 className="section-title" id="state-transitions">
        State transitions
      </h2>
      <p className="note" style={{ marginTop: -6 }}>
        One row per projected Fleet-state change, newest first. A reason-only
        change updates the current projection without appending; state age on
        Fleet uses the same ledger.
      </p>
      {transitions.length === 0 ? (
        <EmptyState
          title="No state transitions recorded"
          hint="The Engine records one when the projected Fleet state changes on /due or a state report."
        />
      ) : (
        <table className="fleet" style={{ marginBottom: 14 }}>
          <thead>
            <tr>
              <th>At</th>
              <th>Transition</th>
              <th>Release</th>
              <th>Reason</th>
              <th>Source</th>
            </tr>
          </thead>
          <tbody>
            {transitions.map((row) => (
              <tr key={row.id}>
                <td>{formatLocalTime(row.at)}</td>
                <td>
                  <span className="chip" style={{ marginLeft: 0 }}>
                    {row.fromState}
                  </span>
                  {" → "}
                  <span
                    className={`chip ${row.toState === "satisfied" ? "live" : row.toState === "failed" ? "attn" : ""}`}
                    style={{ marginLeft: 0 }}
                  >
                    {row.toState}
                  </span>
                </td>
                <td>
                  {row.releaseId ? (
                    <CopyIdPill value={row.releaseId} head={8} tail={6} />
                  ) : (
                    "—"
                  )}
                </td>
                <td>{row.reason || "—"}</td>
                <td>
                  <span className="chip" style={{ marginLeft: 0 }}>
                    {row.source}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

// O1 operator intents are the durable request/ack/completed record of a
// control action. They are a control record, not an execution gate (D2), so
// this is a compact timeline next to the host history, not a second job view.
// It reuses the new host-scoped read; the audit trail remains the execution
// history.
function OperatorActionTimeline({ actions }: { actions: OperatorAction[] }) {
  if (actions.length === 0) return null;
  return (
    <>
      <h3 className="section-title">Operator actions</h3>
      <p className="note" style={{ marginTop: -6 }}>
        Requested → acknowledged → completed|failed|expired|cancelled. A
        plan.confirm is acknowledged when the jobs are queued and completed when
        they are terminal (or the host becomes satisfied); it never gates
        execution by itself.
      </p>
      <table className="fleet" style={{ marginBottom: 14 }}>
        <thead>
          <tr>
            <th>Requested</th>
            <th>Kind</th>
            <th>Status</th>
            <th>Ack</th>
            <th>Completed</th>
            <th>Outcome</th>
            <th>Reason</th>
            <th>Batch</th>
          </tr>
        </thead>
        <tbody>
          {actions.slice(0, 20).map((action) => (
            <tr key={action.actionId}>
              <td>{formatLocalTime(action.requestedAt)}</td>
              <td>
                <code>{action.kind}</code>
                <div className="note" style={{ marginTop: 2 }}>
                  <CopyIdPill value={action.actionId} head={8} tail={4} />
                </div>
              </td>
              <td>
                <span
                  className={`chip ${
                    action.status === "completed"
                      ? "live"
                      : action.status === "failed" || action.status === "expired"
                        ? "attn"
                        : action.status === "acknowledged"
                          ? "warn"
                          : ""
                  }`.trim()}
                  style={{ marginLeft: 0 }}
                >
                  {action.status}
                </span>
                <div className="note" style={{ marginTop: 2 }}>
                  by {action.requestedBy || "—"}
                </div>
              </td>
              <td>{action.ackAt ? formatLocalTime(action.ackAt) : "—"}</td>
              <td>{action.completedAt ? formatLocalTime(action.completedAt) : "—"}</td>
              <td>{action.outcome || "—"}</td>
              <td title={action.reason ?? ""}>{action.reason || "—"}</td>
              <td>
                {action.batchId ? (
                  <CopyIdPill value={action.batchId} head={8} tail={4} />
                ) : (
                  "—"
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

// O4 admission overrides are operator hints, not jobs (A10). The panel shows
// the applied override from the Fleet projection and lets ops/admin store or
// remove one; the next /due re-reads admission (read-your-writes), while the
// Fleet reason catches up within one snapshot interval.
function HostOverridePanel({
  hostId,
  releaseId,
  row,
  settings,
  canControl,
  onChanged,
}: {
  hostId: string;
  releaseId: string;
  row?: FleetHost;
  settings: PortalSettings;
  canControl: boolean;
  onChanged: () => void;
}) {
  const [kind, setKind] = useState<HostOverrideCreate["kind"]>("pacing");
  const [reason, setReason] = useState("");
  const [expiresAt, setExpiresAt] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const currentKind = row?.overrideKind;
  const currentReason = row?.overrideReason;
  const currentExpiry = row?.overrideExpiresAt;

  const submit = async () => {
    if (!hostId || !releaseId) {
      setError("The host has no selected open release; no override target.");
      return;
    }
    if (!reason.trim()) {
      setError("An override reason is required.");
      return;
    }
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      const created = await createHostOverride(settings, hostId, {
        kind,
        reason: reason.trim(),
        releaseId,
        expiresAt: expiresAt ? new Date(expiresAt).toISOString() : undefined,
      });
      setNote(
        `Stored ${created.kind} override for ${created.releaseId}${
          created.expiresAt ? ` until ${formatLocalTime(created.expiresAt)}` : " (no expiry)"
        }${created.actionId ? " · host.override intent completed (stored)" : ""}.`,
      );
      setReason("");
      setExpiresAt("");
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!hostId || !currentKind) return;
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      const res = await deleteHostOverride(settings, hostId, currentKind, releaseId || undefined);
      setNote(
        res.deleted
          ? `Removed ${res.kind} override for ${res.releaseId}.`
          : `No ${res.kind} override existed for ${res.releaseId}.`,
      );
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <h3 className="section-title">Admission override</h3>
      <p className="note" style={{ marginTop: -6 }}>
        An override admits this host past canary, wave cap, start budget,
        backoff or retry exhaustion for the selected release. It is an
        admission hint, not a job: the plan still follows P14/P9, and an
        admitted override never reads as a blocking policy reason.
      </p>
      {currentKind ? (
        <div className="banner ok" role="status" style={{ marginBottom: 10 }}>
          <strong>override {currentKind}</strong>
          <span style={{ marginLeft: 8 }}>{currentReason || "—"}</span>
          <span className="note" style={{ marginLeft: 8 }}>
            {currentExpiry ? `expires ${formatLocalTime(currentExpiry)}` : "no expiry"}
          </span>
          {canControl ? (
            <button
              type="button"
              className="btn secondary"
              style={{ marginLeft: 10 }}
              disabled={busy}
              onClick={() => void remove()}
            >
              Remove override
            </button>
          ) : null}
        </div>
      ) : (
        <p className="note" style={{ marginTop: -6 }}>
          No active override for this host/release.
        </p>
      )}
      {canControl ? (
        <div className="toolbar" style={{ marginBottom: 12 }}>
          <label htmlFor="override-kind">Kind</label>
          <select
            id="override-kind"
            value={kind}
            onChange={(e) => setKind(e.target.value as HostOverrideCreate["kind"])}
          >
            <option value="pacing">pacing</option>
            <option value="backoff">backoff</option>
            <option value="fleetCap">fleetCap</option>
            <option value="canary">canary</option>
          </select>
          <label htmlFor="override-reason">Reason</label>
          <input
            id="override-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Why this host is admitted"
            style={{ width: 260 }}
          />
          <label htmlFor="override-expiry">Expires (optional)</label>
          <input
            id="override-expiry"
            type="datetime-local"
            value={expiresAt}
            onChange={(e) => setExpiresAt(e.target.value)}
          />
          <AsyncButton
            type="button"
            className="btn"
            busy={busy}
            busyLabel="Storing…"
            disabled={!releaseId}
            onClick={() => void submit()}
          >
            Store override
          </AsyncButton>
          {!releaseId ? (
            <span className="note">No selected release — open one first.</span>
          ) : null}
        </div>
      ) : null}
      {error ? (
        <p className="field-error" role="alert">
          {error}
        </p>
      ) : null}
      {note ? <p className="note">{note}</p> : null}
    </>
  );
}

function HealthSection({
  health,
  jobs,
}: {
  health: HostHealth | null;
  jobs: InstallJob[];
}) {
  const liveness = health?.liveness ?? "unknown";
  const cls =
    liveness === "live"
      ? "live"
      : liveness === "silent" || liveness === "never"
        ? "attn"
        : liveness === "polling-only"
          ? "warn"
          : "";
  const progressJob =
    jobs.find((job) => job.state === "installing") ??
    jobs.find((job) => job.progressStepIndex != null);
  const compensationJob = jobs.find((job) => job.compensationStatus);
  const capabilities = health?.capabilities as
    | Record<string, unknown>
    | null
    | undefined;
  return (
    <>
      <h2 className="section-title" id="health">
        Agent health
        <span className={`chip ${cls}`.trim()}>{liveness}</span>
        {typeof health?.healthAgeSeconds === "number" ? (
          <span className="note" style={{ marginLeft: 10 }}>
            heartbeat {formatAgeSeconds(health.healthAgeSeconds)} ago
          </span>
        ) : null}
      </h2>
      {!health || health.reportedAt == null ? (
        <p className="note" style={{ marginTop: -4 }}>
          No health heartbeat from this Agent. An old Agent shows{" "}
          <code>unknown</code> liveness and no progress; this is not an error.
        </p>
      ) : (
        <div className="card kv-card" style={{ marginBottom: 16 }}>
          <dl className="kv">
            <dt>Version</dt>
            <dd>{health.version || "—"}</dd>
            <dt>Last tick</dt>
            <dd>{formatLocalTime(health.lastTickAt)}</dd>
            <dt>Tick lag</dt>
            <dd>
              {typeof health.tickLagSeconds === "number"
                ? formatAgeSeconds(health.tickLagSeconds)
                : "—"}
            </dd>
            <dt>Queue depth</dt>
            <dd>{typeof health.queueDepth === "number" ? health.queueDepth : "—"}</dd>
            <dt>Lease</dt>
            <dd>{health.lease || "unknown"}</dd>
            <dt>Current step</dt>
            <dd>{health.currentStep || "—"}</dd>
            <dt>Last due</dt>
            <dd>{formatLocalTime(health.lastDueAt)}</dd>
            <dt>Last observed</dt>
            <dd>{formatLocalTime(health.lastObservedAt)}</dd>
            <dt>Last error</dt>
            <dd title={health.lastError || ""}>{health.lastError || "—"}</dd>
            <dt>Capabilities</dt>
            <dd>{compactJson(capabilities)}</dd>
          </dl>
        </div>
      )}
      {health ? (
        <p className="note" style={{ marginTop: -6 }}>
          Vocabulary{" "}
          <code>{String(capabilities?.vocabularyRevision ?? capabilities?.vocabularyVersion ?? "—")}</code>{" "}
          source <span className="chip">{String(capabilities?.vocabularySource ?? "floor")}</span>
        </p>
      ) : null}
      {progressJob ? (
        <p className="note" style={{ marginTop: -6 }}>
          Step progress:{" "}
          {typeof progressJob.progressStepIndex === "number"
            ? `${progressJob.progressStepIndex}/${progressJob.progressStepTotal ?? "?"}`
            : "not started"}
          {progressJob.progressLabel ? ` · ${progressJob.progressLabel}` : ""}
          {typeof progressJob.progressPct === "number"
            ? ` · ${progressJob.progressPct}%`
            : ""}
          {progressJob.lastProgressAt
            ? ` · last update ${formatLocalTime(progressJob.lastProgressAt)}`
            : ""}
        </p>
      ) : null}
      {compensationJob ? (
        <p className="note" style={{ marginTop: -6 }}>
          Recovery: <span className="chip">{compensationJob.compensationStatus}</span>
          {compensationJob.compensationEvidenceUri ? (
            <>
              {" "}
              evidence <code>{compensationJob.compensationEvidenceUri}</code>
            </>
          ) : null}
        </p>
      ) : null}
    </>
  );
}

function SelfUpdateSection({ status }: { status: SelfUpdateStatus | null }) {
  if (!status) {
    return null;
  }
  const phase = status.phase ?? "unknown";
  const cls =
    phase === "healthy"
      ? "live"
      : phase === "rolled-back" || phase === "failed"
        ? "attn"
        : phase === "staged" || phase === "applying"
          ? "warn"
          : "";
  const params = (status.paramsDoc ?? {}) as Record<string, unknown>;
  const fromVersion = typeof params.fromVersion === "string" ? params.fromVersion : "";
  const toVersion = typeof params.toVersion === "string" ? params.toVersion : "";
  return (
    <>
      <h2 className="section-title" id="self-update">
        Agent self-update
        <span className={`chip ${cls}`.trim()}>{phase}</span>
      </h2>
      <p className="note" style={{ marginTop: -4 }}>
        {fromVersion || toVersion ? (
          <>
            {fromVersion || "?"} → {toVersion || "?"} ·{" "}
          </>
        ) : null}
        OpsJob <code>{status.opsId}</code> is <strong>{status.state}</strong>.
        {status.evidenceUri ? (
          <>
            {" "}
            Evidence <code>{status.evidenceUri}</code>
          </>
        ) : null}
      </p>
    </>
  );
}

export function DiagnosisPage() {
  const { hasRole, authenticated } = useAuth();
  const canControl = hasRole("ops");

  const [searchParams, setSearchParams] = useSearchParams();
  const hostFromUrl = searchParams.get("host") ?? "";

  const [settings, setSettings] = useState<PortalSettings>(() => loadSettings());
  const [hosts, setHosts] = useState<FleetHost[]>([]);
  const [hostId, setHostId] = useState(hostFromUrl);
  const [due, setDue] = useState<DueBundle | null>(null);
  const [history, setHistory] = useState<HistoryBundle | null>(null);
  const [transitions, setTransitions] = useState<HostTransition[] | null>(null);
  const [operatorActions, setOperatorActions] = useState<OperatorAction[]>([]);
  const [health, setHealth] = useState<HostHealth | null>(null);
  const [selfUpdate, setSelfUpdate] = useState<SelfUpdateStatus | null>(null);
  const [observed, setObserved] = useState<HostObservedState | null>(null);
  const [observedNote, setObservedNote] = useState<string | null>(null);
  const [parameters, setParameters] = useState<HostParameters | null>(null);
  const [parametersError, setParametersError] = useState<string | null>(null);
  const [catalog, setCatalog] = useState<ParameterCatalog | null>(null);
  const [admissions, setAdmissions] = useState<ParameterAdmission[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [actionNote, setActionNote] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [confirmingPlan, setConfirmingPlan] = useState(false);
  const [busyAction, setBusyAction] = useState<{
    action: "confirm" | "cancel" | "retry";
    jobId: string;
  } | null>(null);

  useEffect(() => {
    const refresh = () => setSettings(loadSettings());
    window.addEventListener(SETTINGS_CHANGED_EVENT, refresh);
    window.addEventListener("storage", refresh);
    return () => {
      window.removeEventListener(SETTINGS_CHANGED_EVENT, refresh);
      window.removeEventListener("storage", refresh);
    };
  }, []);

  // Diagnosis shows the contract lifecycle and admission state behind a
  // collection requirement or an ineligible reason (C5/M5.5). Both reads are
  // non-fatal: a fleet-only session that cannot read admissions still shows the
  // lifecycle from the catalog, and the reason text remains the source of truth.
  useEffect(() => {
    if (!authenticated) {
      setCatalog(null);
      setAdmissions([]);
      return;
    }
    const ac = new AbortController();
    void (async () => {
      const [nextCatalog, nextAdmissions] = await Promise.all([
        fetchParameters(settings, ac.signal).catch(() => null),
        listAdmissions(settings, undefined, ac.signal).catch(() => []),
      ]);
      if (ac.signal.aborted) return;
      setCatalog(nextCatalog);
      setAdmissions(nextAdmissions);
    })();
    return () => ac.abort();
  }, [settings, authenticated]);

  useEffect(() => {
    setHostId(hostFromUrl);
  }, [hostFromUrl]);

  const loadFleetHosts = useCallback(
    async (signal?: AbortSignal) => {
      if (!authenticated) {
        setHosts([]);
        return;
      }
      const snap = await fetchFleet(fleetUrl(settings), signal);
      setHosts(snap.hosts);
    },
    [settings, authenticated],
  );

  const loadAllForHost = useCallback(
    async (id: string, signal?: AbortSignal) => {
      if (!id || !authenticated) {
        setDue(null);
        setHistory(null);
        setTransitions(null);
        setOperatorActions([]);
        setHealth(null);
        setSelfUpdate(null);
        setObserved(null);
        setParameters(null);
        setParametersError(null);
        return;
      }
      setParameters(null);
      setParametersError(null);
      const [
        nextDue,
        nextHist,
        nextParams,
        nextHealth,
        nextSelfUpdate,
        nextTransitions,
        nextActions,
      ] = await Promise.all([
        fetchDue(settings, id, signal),
        fetchHostHistory(settings, id, signal).catch(() => null),
        fetchHostParameters(settings, id, signal).catch((err) => {
          if (!signal?.aborted) {
            setParametersError(err instanceof Error ? err.message : String(err));
          }
          return null;
        }),
        fetchHostHealth(settings, id, signal).catch(() => null),
        fetchHostSelfUpdate(settings, id, signal).catch(() => null),
        fetchHostTransitions(settings, id, 50, signal).catch(() => null),
        fetchHostOperatorActions(settings, id, 50, signal).catch(() => []),
      ]);
      if (signal?.aborted) return;
      setDue(nextDue);
      setParameters(nextParams);
      setHealth(nextHealth);
      setSelfUpdate(nextSelfUpdate);
      setTransitions(nextTransitions?.transitions ?? null);
      setOperatorActions(nextActions);
      if (nextHist) setHistory(nextHist);
      try {
        const st = await fetchHostState(settings, id, signal);
        if (!signal?.aborted) {
          setObserved(st);
          setObservedNote(null);
        }
      } catch (err) {
        if (signal?.aborted) return;
        setObserved(null);
        const message = err instanceof Error ? err.message : String(err);
        setObservedNote(
          message.includes("host not found")
            ? "No observed state reported yet — the Agent reports on connect."
            : message,
        );
      }
    },
    [settings, authenticated],
  );

  useEffect(() => {
    const ac = new AbortController();
    setError(null);
    void (async () => {
      try {
        await loadFleetHosts(ac.signal);
      } catch (err) {
        if (ac.signal.aborted) return;
        setError(err instanceof Error ? err.message : String(err));
      }
    })();
    return () => ac.abort();
  }, [loadFleetHosts]);

  useEffect(() => {
    if (!hostId) {
      setDue(null);
      setHistory(null);
      setObserved(null);
      return;
    }
    const ac = new AbortController();
    setError(null);
    void (async () => {
      try {
        await loadAllForHost(hostId, ac.signal);
      } catch (err) {
        if (ac.signal.aborted) return;
        setError(err instanceof Error ? err.message : String(err));
      }
    })();
    return () => ac.abort();
  }, [hostId, loadAllForHost]);

  // Live auto-refresh loop (3s) when enabled
  useEffect(() => {
    if (!autoRefresh || !hostId || !authenticated) return;
    const timer = window.setInterval(() => {
      void loadAllForHost(hostId).catch(() => {});
      void loadFleetHosts().catch(() => {});
    }, 3000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, hostId, authenticated, loadAllForHost, loadFleetHosts]);

  const selectHost = (id: string) => {
    setHostId(id);
    setActionNote(null);
    if (id) {
      setSearchParams({ host: id });
    } else {
      setSearchParams({});
    }
  };

  const refreshDue = async () => {
    if (!hostId) return;
    setError(null);
    try {
      await loadAllForHost(hostId);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const refreshAfterOverride = () => {
    if (hostId) {
      void loadAllForHost(hostId).catch(() => {});
    }
    void loadFleetHosts().catch(() => {});
  };

  const onConfirmPlan = async () => {
    if (!hostId || !due?.planDigest) return;
    setConfirmingPlan(true);
    setError(null);
    setActionNote(null);
    try {
      await confirmHostPlan(settings, hostId, due.planDigest);
      setActionNote(
        `Plan ${due.planDigest.slice(0, 12)}… confirmed — all gated steps are now queued for the Agent.`,
      );
      await loadAllForHost(hostId);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setConfirmingPlan(false);
    }
  };

  const runAction = async (
    action: "confirm" | "cancel" | "retry",
    note: string,
    fn: (jobId: string) => Promise<void>,
    job: InstallJob,
  ) => {
    const id = jobIdOf(job);
    if (!id || !hostId) return;
    setBusyAction({ action, jobId: id });
    setActionNote(null);
    setError(null);
    try {
      await fn(id);
      setActionNote(note);
      await loadAllForHost(hostId);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const planLen = due?.plan.length ?? 0;
  const needsConfirm = due?.planNeedsConfirm ?? false;
  const planAlreadyConfirmed =
    Boolean(due?.planDigest) &&
    due?.confirmedPlanDigest === due?.planDigest;
  const awaitingPlanConfirm = needsConfirm && !planAlreadyConfirmed && planLen > 0;
  const ineligible = due?.ineligible ?? [];
  const collection = due?.collection ?? parameters?.collection ?? null;
  const jobs = due?.installJobs ?? [];
  const opsJobs = due?.opsJobs ?? [];
  const enabledPacks = (due?.enabledPacks ?? []) as PackRef[];

  const diffRows = useMemo(
    () => buildDesiredVsObservedDiff(observed, due?.plan ?? []),
    [observed, due?.plan],
  );
  const selectedHost = hosts.find((h) => h.hostId === hostId) ?? null;

  // Parameter coverage shows the contract generation and the vocabulary fence
  // next to each row. The catalog is already fetched for the collection block;
  // the admission contract is the fallback when the catalog is unavailable.
  const coverageContracts = useMemo(() => {
    const contracts = new Map<string, Parameter>();
    for (const parameter of catalog?.parameters ?? []) {
      contracts.set(`${parameter.id}@${parameter.schemaVersion}`, parameter);
    }
    for (const admission of admissions) {
      const key = `${admission.parameterId}@${admission.schemaVersion}`;
      if (!contracts.has(key)) contracts.set(key, admission.contract);
    }
    return contracts;
  }, [catalog, admissions]);
  const fencedCoverage =
    parameters?.parameters.filter((parameter) => parameter.known === false) ??
    [];
  const knownSetNotReported =
    parameters?.knownParameters?.reported === false;
  const preV3Vocabulary =
    parameters !== null && parameters.knownParameters === undefined;
  const globalVocabularyFence =
    parameters !== null &&
    parameters.probeApi < 3 &&
    parameters.vocabularyVersion !== parameters.revision;
  const showVocabularyWave =
    parameters !== null &&
    (preV3Vocabulary || knownSetNotReported || fencedCoverage.length > 0);

  return (
    <>
      <p className="note" style={{ margin: "0 0 6px" }}>
        <Link to="/">← Fleet</Link>
      </p>
      <h1>
        <span>Diagnosis</span>
        {hostId ? (
          <span className="chip live">{hostId}</span>
        ) : null}
        {selectedHost?.stateSince ? (
          <span className="h1-meta">
            {selectedHost.state} for{" "}
            {typeof selectedHost.stateAgeSeconds === "number"
              ? selectedHost.stateAgeSeconds < 60
                ? "<1m"
                : formatAgeSeconds(selectedHost.stateAgeSeconds)
              : "—"}{" "}
            · since {formatLocalTime(selectedHost.stateSince)}
          </span>
        ) : null}
      </h1>

      {!authenticated ? <SignInNotice /> : null}
      {error ? (
        <div className="banner error" role="alert">
          {error}
        </div>
      ) : null}
      {actionNote ? (
        <div className="banner ok" role="status">
          {actionNote}
        </div>
      ) : null}

      <div className="toolbar" style={{ marginBottom: 16 }}>
        <label htmlFor="hostSelect">Host</label>
        <select
          id="hostSelect"
          value={hostId}
          onChange={(e) => selectHost(e.target.value)}
        >
          <option value="">Select host…</option>
          {hosts.map((h) => (
            <option key={h.hostId} value={h.hostId}>
              {h.hostId} ({h.state})
            </option>
          ))}
        </select>
        {hostId ? (
          <>
            <button
              type="button"
              className="btn secondary"
              onClick={() => void refreshDue()}
            >
              Refresh now
            </button>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <input
                type="checkbox"
                checked={autoRefresh}
                onChange={(e) => setAutoRefresh(e.target.checked)}
              />
              Live auto-refresh (3s)
            </label>
          </>
        ) : null}
      </div>

      {hostId && due ? (
        <>
          {awaitingPlanConfirm ? (
            <div className="banner warn" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12, flexWrap: "wrap" }}>
              <div>
                <strong>Operator confirmation required (strict P14):</strong>{" "}
                This {planLen}-step plan blocks upfront before step 0 until its
                digest <CopyIdPill value={due.planDigest} head={8} tail={6} /> is
                confirmed.
              </div>
              {canControl ? (
                <AsyncButton
                  type="button"
                  className="btn"
                  style={{ marginTop: 0 }}
                  busy={confirmingPlan}
                  busyLabel="Confirming plan…"
                  onClick={() => void onConfirmPlan()}
                >
                  Confirm Plan
                </AsyncButton>
              ) : (
                <span className="note">Requires ops role</span>
              )}
            </div>
          ) : null}

          <div className="row">
            <div className="card">
              <div className="n">{planLen}</div>
              <div className="l">Plan steps</div>
            </div>
            <div className="card">
              <div className="n">
                {awaitingPlanConfirm
                  ? "awaiting"
                  : planAlreadyConfirmed && needsConfirm
                    ? "confirmed"
                    : "no"}
              </div>
              <div className="l">Confirm gate</div>
            </div>
            <div className="card">
              <div className="n">{ineligible.length}</div>
              <div className="l">Ineligible</div>
            </div>
            <div className="card">
              <div className="n">{jobs.length}</div>
              <div className="l">Active install jobs</div>
            </div>
          </div>

          {parametersError ? (
            <div className="banner warn" role="status">
              Parameter coverage unavailable: {parametersError}
            </div>
          ) : null}

          {parameters ? (
            <>
              <h2 className="section-title">Parameter coverage</h2>
              <div
                className="identity-strip"
                style={{ marginTop: -6, marginBottom: 10 }}
              >
                <span className="chip">probeApi {parameters.probeApi}</span>
                <span
                  className="chip"
                  title={parameters.vocabularyVersion || "not reported"}
                >
                  vocabulary{" "}
                  {parameters.vocabularyVersion.slice(0, 12) || "not reported"}
                </span>
                <span className="chip" title={parameters.revision}>
                  serving {parameters.revision.slice(0, 12)}
                </span>
                {parameters.knownParameters ? (
                  <span
                    className={`chip ${
                      parameters.knownParameters.reported ? "live" : "warn"
                    }`.trim()}
                  >
                    known set{" "}
                    {parameters.knownParameters.reported
                      ? `${parameters.knownParameters.count} contract${
                          parameters.knownParameters.count === 1 ? "" : "s"
                        }${
                          parameters.knownParameters.truncated
                            ? " (capped)"
                            : ""
                        }`
                      : "not reported"}
                  </span>
                ) : (
                  <span className="chip">no per-parameter known set</span>
                )}
              </div>
              {showVocabularyWave ? (
                <div
                  className="banner warn"
                  role="status"
                  style={{ marginBottom: 10 }}
                >
                  <strong>Vocabulary wave.</strong>{" "}
                  {preV3Vocabulary ? (
                    <>
                      This Agent reports{" "}
                      <code>probeApi {parameters.probeApi}</code> and no
                      per-parameter known set. A probeApi 3 Agent is fenced per
                      parameter when it does not know a contract; a probeApi 2
                      Agent is fenced globally when its vocabulary differs from
                      the serving revision.{" "}
                      {parameters.probeApi < 2
                        ? "This Agent does not advertise the probe runtime (agent-probe-unsupported); upgrade it to run the v2 floor."
                        : globalVocabularyFence
                          ? "This host is globally fenced: probes are refused until it runs the v2 floor."
                          : "This host matches the serving revision."}
                    </>
                  ) : knownSetNotReported ? (
                    <>
                      The Agent reports{" "}
                      <code>probeApi {parameters.probeApi}</code> but no
                      known-contract set, so every contract is fenced
                      fail-closed until it reports one.
                    </>
                  ) : (
                    <>
                      Fenced per parameter:{" "}
                      <code>
                        {fencedCoverage
                          .map(
                            (row) =>
                              `${row.parameterId}@${row.schemaVersion}`,
                          )
                          .join(", ")}
                      </code>
                      . The Agent's known set does not include these
                      contracts, so the Engine issues no probe request for them.
                    </>
                  )}{" "}
                  The v2 floor migrated all seven floor contracts; a fence during
                  the Agent wave is planned, not an incident.{" "}
                  <Link to="/publish?tab=parameters">
                    Open the parameter catalog
                  </Link>
                </div>
              ) : null}
              {parameters.parameters.length > 0 ? (
              <div className="table-scroll">
                <table className="fleet" style={{ marginBottom: 14 }}>
                  <thead>
                    <tr>
                      <th>Parameter</th>
                      <th>Endpoint</th>
                      <th>Status</th>
                      <th>Vocabulary</th>
                      <th>Value</th>
                      <th>Observed</th>
                      <th>Provider</th>
                      <th>Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {parameters.parameters.map((p) => {
                      const contract = coverageContracts.get(
                        `${p.parameterId}@${p.schemaVersion}`,
                      );
                      return (
                        <tr key={`${p.parameterId}-${p.endpointId ?? ""}`}>
                          <td>
                            <code>{p.parameterId}</code>@{p.schemaVersion}
                            <div className="note">{p.displayName}</div>
                            {contract ? (
                              <div
                                className="admission-chips"
                                style={{ marginTop: 4 }}
                              >
                                <span
                                  className={`chip ${
                                    contractDigestVersion(contract) === 2
                                      ? "live"
                                      : ""
                                  }`.trim()}
                                  title="Contract digest version"
                                >
                                  digest v{contractDigestVersion(contract)}
                                </span>
                              </div>
                            ) : null}
                          </td>
                          <td>{p.endpointId || "host"}</td>
                          <td>
                            <span
                              className={`chip ${
                                p.status === "ok" ? "live" : "attn"
                              }`}
                            >
                              {p.status}
                            </span>
                          </td>
                          <td>
                            {p.known === true ? (
                              <span
                                className="chip live"
                                style={{ marginLeft: 0 }}
                                title="The Agent reported this contract in its known set"
                              >
                                known
                              </span>
                            ) : p.known === false ? (
                              <span
                                className="chip attn"
                                style={{ marginLeft: 0 }}
                                title="agent-vocabulary-unknown: the Agent did not report this contract"
                              >
                                fenced
                              </span>
                            ) : (
                              <span
                                className="chip"
                                style={{ marginLeft: 0 }}
                                title="No per-parameter knowledge: a probeApi 2 Agent is fenced globally by the vocabulary version"
                              >
                                pre-v3
                              </span>
                            )}
                          </td>
                          <td>{formatDimValue(p.value)}</td>
                          <td>
                            {p.observedAt ? formatLocalTime(p.observedAt) : "—"}
                          </td>
                          <td>
                            <code>{p.providerRef || "—"}</code>
                          </td>
                          <td>{p.reason || "—"}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
              ) : (
                <p className="note" style={{ marginTop: -4 }}>
                  No parameter coverage rows for this host. The vocabulary state
                  above still shows whether the Agent can resolve the serving
                  contracts.
                </p>
              )}
            </>
          ) : null}

          <h2 className="section-title">Desired vs Observed state</h2>
          {diffRows.length === 0 && !observed ? (
            <p className="note">
              {observedNote || "Waiting for host ObservedState report."}
            </p>
          ) : (
            <table className="fleet" style={{ marginBottom: 14 }}>
              <thead>
                <tr>
                  <th>Dimension</th>
                  <th>Observed on host</th>
                  <th>Desired after plan</th>
                  <th>Status</th>
                  <th>Advancing step</th>
                </tr>
              </thead>
              <tbody>
                {diffRows.length === 0 ? (
                  <tr>
                    <td colSpan={5}>
                      <EmptyState
                        title="No dimensions reported"
                        hint="Host reported an empty dimension map and has no pending advances."
                      />
                    </td>
                  </tr>
                ) : (
                  diffRows.map((row) => (
                    <tr key={row.dim}>
                      <td>
                        <code>{row.dim}</code>
                      </td>
                      <td>
                        <code>{row.observedVal}</code>
                      </td>
                      <td>
                        <code>{row.targetVal}</code>
                      </td>
                      <td>
                        <span
                          className={`chip ${row.status === "drift" ? "warn" : "live"}`}
                          style={{ marginLeft: 0 }}
                        >
                          {row.status}
                        </span>
                      </td>
                      <td>
                        {row.viaStep !== "—" ? <code>{row.viaStep}</code> : "—"}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}

          {observed ? (
            <div className="card kv-card" style={{ marginBottom: 16 }}>
              <dl className="kv">
                <dt>Last reported</dt>
                <dd>
                  {formatLocalTime(observed.reportedAt)}
                  {observed.rebootPending ? (
                    <span className="chip attn">reboot pending</span>
                  ) : null}
                  {observed.journalSource ? (
                    <span className="chip">{observed.journalSource}</span>
                  ) : null}
                </dd>
                <dt>Applied entries</dt>
                <dd>
                  {observed.appliedEntries && observed.appliedEntries.length > 0 ? (
                    observed.appliedEntries.map((ae) => (
                      <span
                        key={`${ae.entryId}@${ae.rev}`}
                        className="chip live"
                        style={{ marginLeft: 0, marginRight: 6 }}
                      >
                        {ae.entryId}@{ae.rev}
                      </span>
                    ))
                  ) : (
                    "—"
                  )}
                </dd>
                {due.planDigest ? (
                  <>
                    <dt>Plan digest</dt>
                    <dd>
                      <CopyIdPill value={due.planDigest} head={10} tail={6} />
                    </dd>
                  </>
                ) : null}
              </dl>
              <details className="advanced" style={{ marginTop: 12 }}>
                <summary>Raw ObservedState JSON</summary>
                <pre className="json" style={{ marginTop: 8 }}>
                  {JSON.stringify(observed, null, 2)}
                </pre>
              </details>
            </div>
          ) : null}

          {ineligible.length > 0 ? (
            <>
              <h2 className="section-title">Ineligible reasons (P16)</h2>
              <ul className="plain-list">
                {ineligible.map((item, i) => {
                  const text = ineligibleReason(item);
                  const prefix = text.split(": ")[0];
                  const admission =
                    admissions.find(
                      (candidate) => candidate.parameterId === prefix,
                    ) ??
                    admissions.find((candidate) =>
                      text.startsWith(`${candidate.parameterId}@`),
                    );
                  const parameterCode = [
                    "parameter-not-admitted",
                    "parameter-deprecated",
                    "parameter-retired",
                    "provider-not-admitted",
                    "provider-revoked",
                  ].find((code) => text.includes(code));
                  return (
                    <li key={i}>
                      {text}
                      {admission ? (
                        <>
                          {" — "}
                          <Link
                            to={parameterDetailUrl(
                              admission.parameterId,
                              admission.schemaVersion,
                            )}
                          >
                            Open parameter
                          </Link>
                        </>
                      ) : parameterCode ? (
                        <>
                          {" — "}
                          <Link to="/publish?tab=parameters">
                            Open admission queue
                          </Link>
                        </>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
            </>
          ) : null}

          {collection ? (
            <CollectionSection
              collection={collection}
              catalog={catalog}
              admissions={admissions}
            />
          ) : null}

          {history ? <CollectionTransitions events={history.events} /> : null}
          <OperatorActionTimeline actions={operatorActions} />
          <HostOverridePanel
            hostId={hostId}
            releaseId={due?.releaseId ?? ""}
            row={hosts.find((h) => h.hostId === hostId)}
            settings={settings}
            canControl={canControl}
            onChanged={refreshAfterOverride}
          />

          <StateTransitions transitions={transitions} />

          <HealthSection health={health} jobs={due?.installJobs ?? []} />
          <SelfUpdateSection status={selfUpdate} />

          <h2 className="section-title">Plan steps</h2>
          <table className="fleet">
            <thead>
              <tr>
                <th>#</th>
                <th>Entry</th>
                <th>Family</th>
                <th>Rev</th>
                <th>Start mode</th>
                <th>Executor</th>
              </tr>
            </thead>
            <tbody>
              {due.plan.length === 0 ? (
                <tr>
                  <td colSpan={6}>
                    <EmptyState
                      title="No pending plan steps"
                      hint="The host satisfies all active Release and Catalog requirements."
                    />
                  </td>
                </tr>
              ) : (
                due.plan.map((step, i) => (
                  <tr key={`${planStepId(step)}-${i}`}>
                    <td>{i + 1}</td>
                    <td>
                      <code>{planStepId(step)}</code>
                    </td>
                    <td>{step.family || "—"}</td>
                    <td>{step.rev}</td>
                    <td>{step.start ?? "unattended"}</td>
                    <td>
                      <code>
                        {step.executorId
                          ? `${step.executorId}@${step.executorRev ?? 1}`
                          : "exec.statement_batch@1"}
                      </code>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>

          <h2 className="section-title">Active install jobs</h2>
          {!canControl ? (
            <p className="note" style={{ marginTop: -4 }}>
              Read-only — confirm, cancel and retry require the ops role.
            </p>
          ) : null}
          <table className="fleet">
            <thead>
              <tr>
                <th>Job</th>
                <th>State</th>
                <th>Entry</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {jobs.length === 0 ? (
                <tr>
                  <td colSpan={4}>
                    <EmptyState
                      title="No active install jobs"
                      hint="Active jobs materialize automatically when the plan has pending steps."
                    />
                  </td>
                </tr>
              ) : (
                jobs.map((job, i) => {
                  const id = jobIdOf(job);
                  const state = String(job.state ?? "");
                  return (
                    <tr key={id ?? i}>
                      <td>
                        <CopyIdPill value={id} />
                      </td>
                      <td>{state || "—"}</td>
                      <td>
                        <code>
                          {job.entryId}@{job.rev}
                        </code>
                      </td>
                      <td>
                        <AsyncButton
                          className="btn"
                          busy={
                            busyAction?.action === "confirm" &&
                            busyAction.jobId === id
                          }
                          busyLabel="Confirming…"
                          disabled={
                            !canControl ||
                            !id ||
                            state !== "pending-confirm" ||
                            (busyAction?.jobId === id &&
                              busyAction.action !== "confirm")
                          }
                          onClick={() =>
                            void runAction(
                              "confirm",
                              "Plan confirmed — queued for Agent execution.",
                              (jobId) => confirmJob(settings, hostId, jobId),
                              job,
                            )
                          }
                        >
                          Confirm
                        </AsyncButton>
                        <ConfirmButton
                          className="btn secondary"
                          confirmLabel="Confirm cancel?"
                          busy={
                            busyAction?.action === "cancel" &&
                            busyAction.jobId === id
                          }
                          busyLabel="Cancelling…"
                          disabled={
                            !canControl ||
                            !id ||
                            (busyAction?.jobId === id &&
                              busyAction.action !== "cancel")
                          }
                          onConfirm={() =>
                            void runAction(
                              "cancel",
                              "Job cancelled.",
                              (jobId) =>
                                transitionJob(
                                  settings,
                                  hostId,
                                  jobId,
                                  "cancelled",
                                ),
                              job,
                            )
                          }
                        >
                          Cancel
                        </ConfirmButton>
                        <AsyncButton
                          className="btn secondary"
                          busy={
                            busyAction?.action === "retry" &&
                            busyAction.jobId === id
                          }
                          busyLabel="Re-queueing…"
                          disabled={
                            !canControl ||
                            !id ||
                            (busyAction?.jobId === id &&
                              busyAction.action !== "retry")
                          }
                          onClick={() =>
                            void runAction(
                              "retry",
                              "Job re-queued.",
                              (jobId) =>
                                transitionJob(settings, hostId, jobId, "queued"),
                              job,
                            )
                          }
                        >
                          Retry
                        </AsyncButton>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>

          {opsJobs.length > 0 ? (
            <>
              <h2 className="section-title">Pending OpsJobs</h2>
              <table className="fleet">
                <thead>
                  <tr>
                    <th>OpsId</th>
                    <th>State</th>
                    <th>Executor</th>
                  </tr>
                </thead>
                <tbody>
                  {opsJobs.map((o, i) => {
                    const opsId = String(o.opsId ?? "");
                    const ref = o.executorRef;
                    return (
                      <tr key={opsId || i}>
                        <td>
                          <CopyIdPill value={opsId} />
                        </td>
                        <td>{String(o.state ?? "—")}</td>
                        <td>
                          {ref?.id ? `${ref.id}@${ref.rev ?? "?"}` : "archive"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </>
          ) : null}

          {enabledPacks.length > 0 ? (
            <>
              <h2 className="section-title">Enabled extension packs</h2>
              <table className="fleet">
                <thead>
                  <tr>
                    <th>Pack</th>
                    <th>Rev</th>
                    <th>Content hash</th>
                  </tr>
                </thead>
                <tbody>
                  {enabledPacks.map((p, i) => (
                    <tr key={p.id ?? i}>
                      <td>
                        <code>{p.id ?? "—"}</code>
                      </td>
                      <td>{p.rev ?? "—"}</td>
                      <td>
                        <CopyIdPill value={p.contentHash} head={10} tail={6} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          ) : null}

          {history ? (
            <>
              <h2 className="section-title">Execution history & diagnostics</h2>
              <p className="note" style={{ marginTop: -6 }}>
                Complete record of install jobs (with exit codes and failure
                diagnostics), OpsJobs, and audit events for this host.
              </p>

              <table className="fleet">
                <thead>
                  <tr>
                    <th>Install job</th>
                    <th>Entry</th>
                    <th>State</th>
                    <th>Exit code</th>
                    <th>Updated</th>
                  </tr>
                </thead>
                <tbody>
                  {history.installJobs.length === 0 ? (
                    <tr>
                      <td colSpan={5}>
                        <EmptyState
                          title="No install job history"
                          hint="No update attempt on record for this host."
                        />
                      </td>
                    </tr>
                  ) : (
                    history.installJobs.map((j) => (
                      <tr key={j.jobId}>
                        <td>
                          <CopyIdPill value={j.jobId} />
                        </td>
                        <td>
                          <code>
                            {j.entryId}
                            {j.rev ? `@${j.rev}` : ""}
                          </code>
                        </td>
                        <td>
                          {j.state}
                          {j.state === "failed" ? (
                            <span className="chip attn">failed</span>
                          ) : null}
                          {j.state === "succeeded" ? (
                            <span className="chip live">succeeded</span>
                          ) : null}
                          {j.rebootPending ? (
                            <span className="chip warn">reboot</span>
                          ) : null}
                          {j.errorMessage ? (
                            <div className="error-callout">{j.errorMessage}</div>
                          ) : null}
                        </td>
                        <td>{j.exitCode ?? "—"}</td>
                        <td>{formatLocalTime(j.updatedAt)}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>

              {history.opsJobs.length > 0 ? (
                <>
                  <h3 className="section-title">OpsJobs (all states)</h3>
                  <table className="fleet">
                    <thead>
                      <tr>
                        <th>OpsId</th>
                        <th>State</th>
                        <th>Executor</th>
                        <th>Evidence</th>
                        <th>Created</th>
                      </tr>
                    </thead>
                    <tbody>
                      {history.opsJobs.map((o) => {
                        const ref = o.executorRef;
                        return (
                          <tr key={o.opsId}>
                            <td>
                              <CopyIdPill value={o.opsId} />
                            </td>
                            <td>{o.state ?? "—"}</td>
                            <td>
                              {ref?.id
                                ? `${ref.id}@${ref.rev ?? "?"}`
                                : o.entrypoint || "archive"}
                            </td>
                            <td>
                              {o.evidenceUri ? (
                                <Link to={`/ops?job=${encodeURIComponent(o.opsId ?? "")}`}>
                                  View in Ops
                                </Link>
                              ) : (
                                "—"
                              )}
                            </td>
                            <td>{formatLocalTime(o.createdAt)}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </>
              ) : null}

              {history.events.length > 0 ? (
                <>
                  <h3 className="section-title">Audit trail</h3>
                  <table className="fleet">
                    <thead>
                      <tr>
                        <th>At</th>
                        <th>Actor</th>
                        <th>Action</th>
                        <th>Subject</th>
                        <th>Payload</th>
                      </tr>
                    </thead>
                    <tbody>
                      {history.events.map((e) => (
                        <tr key={e.eventId}>
                          <td>{formatLocalTime(e.at)}</td>
                          <td>{e.actor}</td>
                          <td>{e.action}</td>
                          <td>
                            <CopyIdPill value={e.subject} />
                          </td>
                          <td>
                            <code title={JSON.stringify(e.payloadDoc ?? {})}>
                              {compactJson(e.payloadDoc)}
                            </code>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              ) : null}
            </>
          ) : null}
        </>
      ) : hostId && !error ? (
        <p className="note">Loading due bundle…</p>
      ) : !hostId ? (
        <EmptyState
          title="Select a host to diagnose"
          hint="Pick a host above or click any host row in Fleet."
        />
      ) : null}
    </>
  );
}
