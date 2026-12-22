import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ApiError,
  confirmPlan,
  endSession,
  getHost,
  getState,
  resetSession,
  sessionStatus,
  startSession,
} from "./api";
import type {
  BatchConfirmResponse,
  DemoState,
  HostDetail,
  HostState,
  Scenario,
  SessionStatus,
  TraceEvent,
} from "./types";

type Phase =
  | "loading"
  | "free"
  | "starting"
  | "busy"
  | "ready"
  | "expired"
  | "error";

const DOCS_URL = "https://github.com/fatterdev/relando/tree/main/docs/public";

const STATE_LABEL: Record<string, string> = {
  satisfied: "Satisfied",
  partial: "Partial",
  failed: "Failed",
  ineligible: "Ineligible",
  collecting: "Collecting",
  missing: "Missing",
  "pending-confirm": "Pending confirm",
  queued: "Queued",
  installing: "Installing",
  "reboot-pending": "Reboot pending",
  "lease-held": "Lease held",
};

export default function App() {
  const [phase, setPhase] = useState<Phase>("loading");
  const [status, setStatus] = useState<SessionStatus | null>(null);
  const [state, setState] = useState<DemoState | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [detail, setDetail] = useState<HostDetail | null>(null);
  const [preview, setPreview] = useState<BatchConfirmResponse | null>(null);
  const [result, setResult] = useState<BatchConfirmResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [startingAt, setStartingAt] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const loadState = useCallback(async () => {
    try {
      const next = await getState();
      setState(next);
      setSelected((current) => {
        if (current && next.hosts.some((h) => h.hostId === current)) {
          return current;
        }
        const pending = next.hosts.find((h) => h.planNeedsConfirm);
        return pending?.hostId ?? next.hosts[0]?.hostId ?? null;
      });
    } catch (err) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 404)) {
        setPhase("expired");
        setState(null);
        return;
      }
      setError(err instanceof Error ? err.message : "Unable to load the demo");
    }
  }, []);

  const applyStatus = useCallback(
    (next: SessionStatus) => {
      setStatus(next);
      switch (next.state) {
        case "ready":
          setPhase("ready");
          setStartingAt(null);
          void loadState();
          break;
        case "starting":
          setPhase("starting");
          setStartingAt((current) => current ?? Date.now());
          break;
        case "busy":
          setPhase("busy");
          break;
        case "expired":
          setPhase("expired");
          break;
        case "error":
          setPhase("error");
          break;
        default:
          setPhase("free");
      }
    },
    [loadState],
  );

  const refreshStatus = useCallback(async () => {
    try {
      applyStatus(await sessionStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : "The demo API is unreachable");
      setPhase("error");
    }
  }, [applyStatus]);

  useEffect(() => {
    void refreshStatus();
  }, [refreshStatus]);

  useEffect(() => {
    if (phase !== "starting" && phase !== "busy") {
      return;
    }
    const timer = window.setInterval(() => void refreshStatus(), 3000);
    return () => window.clearInterval(timer);
  }, [phase, refreshStatus]);

  useEffect(() => {
    if (phase !== "ready") {
      return;
    }
    const timer = window.setInterval(() => void loadState(), 3000);
    return () => window.clearInterval(timer);
  }, [phase, loadState]);

  useEffect(() => {
    if (phase !== "ready" || !selected) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    const load = async () => {
      try {
        const next = await getHost(selected);
        if (!cancelled) setDetail(next);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && (err.status === 401 || err.status === 404)) {
          setPhase("expired");
        }
      }
    };
    void load();
    const timer = window.setInterval(() => void load(), 3000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [phase, selected]);

  const start = async () => {
    setError(null);
    setPreview(null);
    setResult(null);
    setPhase("starting");
    setStartingAt(Date.now());
    try {
      await startSession();
      await refreshStatus();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setPhase("busy");
        await refreshStatus();
        return;
      }
      setError(err instanceof Error ? err.message : "The sandbox did not start");
      setPhase("error");
    }
  };

  const end = async () => {
    try {
      await endSession();
    } catch {
      // The lease may already be gone; the UI still returns to the gate.
    }
    setPhase("expired");
    setStatus(null);
    setState(null);
    setSelected(null);
    setDetail(null);
    setPreview(null);
    setResult(null);
  };

  const reset = async () => {
    setError(null);
    setPreview(null);
    setResult(null);
    try {
      await resetSession();
      await loadState();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The scenario did not reset");
    }
  };

  const digestsFrom = (current: DemoState) => {
    const out: Record<string, string> = {};
    for (const host of current.hosts) {
      if (host.planDigest) out[host.hostId] = host.planDigest;
    }
    return out;
  };

  const reviewWave = async () => {
    if (!state || state.confirmable.length === 0) return;
    setError(null);
    setResult(null);
    try {
      const next = await confirmPlan({
        hostIds: state.confirmable,
        expectedDigests: digestsFrom(state),
        dryRun: true,
      });
      setPreview(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The preview failed");
    }
  };

  const confirmWave = async () => {
    if (!state) return;
    const ids =
      preview?.confirmable?.map((candidate) => candidate.hostId) ??
      state.confirmable;
    if (ids.length === 0) return;
    setError(null);
    try {
      const next = await confirmPlan({
        hostIds: ids,
        expectedDigests: digestsFrom(state),
        dryRun: false,
      });
      setResult(next);
      setPreview(null);
      await loadState();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The confirmation failed");
    }
  };

  const confirmHost = async (host: HostState) => {
    if (!state || !host.planDigest) return;
    setError(null);
    try {
      const next = await confirmPlan({
        hostIds: [host.hostId],
        expectedDigests: { [host.hostId]: host.planDigest },
        dryRun: false,
      });
      setResult(next);
      setPreview(null);
      await loadState();
    } catch (err) {
      setError(err instanceof Error ? err.message : "The confirmation failed");
    }
  };

  const expiresAt = status?.expiresAt ?? state?.lease?.expiresAt;

  return (
    <div className="demo-page">
      <SiteHeader />
      <main className="demo-main">
        <section className="demo-hero">
          <div>
            <p className="eyebrow">Live demo</p>
            <h1>A release across the fleet.</h1>
            <p className="lede">
              A SQL Server baseline on twelve hosts. One host is still
              collecting its engine version, and the plan waits for your P14
              confirmation. You are the operator: review the digest, confirm
              the canary, and follow the waves. The Engine is real; the fleet
              is simulated.
            </p>
          </div>
          <div className="hero-meta">
            <span className={`session-pill session-${phase}`}>
              {phase === "ready"
                ? "Session active"
                : phase === "starting"
                  ? "Starting"
                  : phase === "busy"
                    ? "In use"
                    : phase === "expired"
                      ? "Ended"
                      : phase === "error"
                        ? "Unavailable"
                        : "Ready"}
            </span>
            {phase === "ready" && expiresAt ? (
              <span className="countdown" aria-live="polite">
                {remaining(expiresAt, now)} left
              </span>
            ) : null}
            <span className="hero-note">
              Real Engine · simulated fleet · free-tier sandbox
            </span>
          </div>
        </section>

        {phase === "ready" && state ? (
          <Console
            state={state}
            selected={selected}
            detail={detail}
            preview={preview}
            result={result}
            error={error}
            expiresAt={expiresAt}
            now={now}
            onSelect={setSelected}
            onReview={reviewWave}
            onConfirm={confirmWave}
            onConfirmHost={confirmHost}
            onReset={reset}
            onEnd={end}
          />
        ) : (
          <SessionGate
            phase={phase}
            status={status}
            error={error}
            startingAt={startingAt}
            now={now}
            onStart={start}
            onRetry={refreshStatus}
          />
        )}

        <section className="demo-how">
          <h2>What is happening</h2>
          <ol>
            <li>
              <strong>Publish and release.</strong> The Engine holds one
              immutable entry revision per session and opens a release with a
              canary and a blast-radius cap.
            </li>
            <li>
              <strong>Collect.</strong> A host without{" "}
              <code>db.engine.version</code> enters the read-only collection
              phase; the simulated Agent reports the probe value.
            </li>
            <li>
              <strong>Plan and confirm.</strong> The plan is gated. The
              operator confirms the exact <code>planDigest</code> (P14); a
              changed plan is skipped as <code>plan-changed</code>.
            </li>
            <li>
              <strong>Apply and report.</strong> The simulated Agent applies one
              step at a time, reports evidence, and the fleet converges. The
              failed host stays visible with its diagnosis.
            </li>
          </ol>
          <p className="how-note">
            The demo sandbox is free-tier: after fifteen minutes of inactivity
            it can take about a minute to wake. The fleet resets when your
            session ends. <a href={DOCS_URL}>Read the docs</a> to run the real
            product locally.
          </p>
        </section>
      </main>
      <SiteFooter />
    </div>
  );
}

function SiteHeader() {
  return (
    <header className="site-header">
      <a className="wordmark" href="/">
        relando
      </a>
      <nav>
        <a href={DOCS_URL}>Docs</a>
        <a className="active" href="/demo/">
          Demo
        </a>
        <a href="https://marketplace.relando.fatter.dev">Marketplace</a>
        <a href="https://github.com/fatterdev/relando">GitHub</a>
      </nav>
    </header>
  );
}

function SiteFooter() {
  return (
    <footer className="site-footer">
      <span>
        Relando ·{" "}
        <a href="https://github.com/fatterdev/relando/blob/main/LICENSE">
          License
        </a>{" "}
        · <a href="https://github.com/fatterdev/relando">GitHub</a>
      </span>
      <span>Desire the state.</span>
    </footer>
  );
}

function SessionGate(props: {
  phase: Phase;
  status: SessionStatus | null;
  error: string | null;
  startingAt: number | null;
  now: number;
  onStart: () => void;
  onRetry: () => void;
}) {
  const { phase, status, error, startingAt, now, onStart, onRetry } = props;
  if (phase === "loading") {
    return (
      <section className="gate">
        <p className="gate-kicker">Connecting</p>
        <h2>Checking the sandbox…</h2>
      </section>
    );
  }
  if (phase === "free") {
    return (
      <section className="gate">
        <p className="gate-kicker">Free-tier sandbox</p>
        <h2>Start a fresh release</h2>
        <p>
          One visitor at a time, ten minutes, a new release and a new fleet per
          session. The first request may wake the sandbox.
        </p>
        <button className="button primary" onClick={onStart}>
          Start the live demo
        </button>
        <p className="gate-note">
          Real Engine · simulated Agents · no customer data
        </p>
      </section>
    );
  }
  if (phase === "starting") {
    const elapsed = startingAt ? Math.max(0, Math.floor((now - startingAt) / 1000)) : 0;
    return (
      <section className="gate">
        <p className="gate-kicker">Waking the sandbox</p>
        <h2>Preparing the Engine and the fleet…</h2>
        <p>
          The free tier spins down after inactivity. A cold start takes about a
          minute; the lease begins when the fleet is ready.
        </p>
        <div className="progress">
          <span style={{ width: `${Math.min(95, 12 + elapsed * 2)}%` }} />
        </div>
        <p className="gate-note">{elapsed}s elapsed · this page will continue automatically</p>
      </section>
    );
  }
  if (phase === "busy") {
    return (
      <section className="gate">
        <p className="gate-kicker">Demo in use</p>
        <h2>Another visitor is running the release</h2>
        <p>
          The sandbox is exclusive. It frees up automatically when the current
          session ends.
        </p>
        {status?.expiresAt ? (
          <p className="countdown big">{remaining(status.expiresAt, now)} remaining</p>
        ) : null}
        <button className="button" onClick={onRetry}>
          Check again
        </button>
      </section>
    );
  }
  if (phase === "expired") {
    return (
      <section className="gate">
        <p className="gate-kicker">Session ended</p>
        <h2>Start a new release</h2>
        <p>The previous fleet is closed. A new session gets a fresh build.</p>
        <button className="button primary" onClick={onStart}>
          Start a new session
        </button>
      </section>
    );
  }
  return (
    <section className="gate">
      <p className="gate-kicker">Unavailable</p>
      <h2>The sandbox did not start</h2>
      <p>{error ?? "The demo API is unreachable. Try again in a moment."}</p>
      <button className="button" onClick={onRetry}>
        Try again
      </button>
      <p className="gate-note">
        You can always run the real product locally with{" "}
        <a href={DOCS_URL}>the quickstart</a>.
      </p>
    </section>
  );
}

function Console(props: {
  state: DemoState;
  selected: string | null;
  detail: HostDetail | null;
  preview: BatchConfirmResponse | null;
  result: BatchConfirmResponse | null;
  error: string | null;
  expiresAt?: string;
  now: number;
  onSelect: (hostId: string) => void;
  onReview: () => void;
  onConfirm: () => void;
  onConfirmHost: (host: HostState) => void;
  onReset: () => void;
  onEnd: () => void;
}) {
  const {
    state,
    selected,
    detail,
    preview,
    result,
    error,
    expiresAt,
    now,
    onSelect,
    onReview,
    onConfirm,
    onConfirmHost,
    onReset,
    onEnd,
  } = props;
  const selectedHost = state.hosts.find((host) => host.hostId === selected) ?? null;
  return (
    <section className="console">
      <div className="console-bar">
        <div className="console-title">
          <span className="console-label">Release</span>
          <strong>{state.label}</strong>
          <span className="console-sub">
            entry {state.scenario.entryId}@{state.entryRev} · build{" "}
            {state.build}
          </span>
        </div>
        <div className="console-actions">
          {expiresAt ? (
            <span className="countdown">{remaining(expiresAt, now)} left</span>
          ) : null}
          <button className="button small" onClick={onReset}>
            Restart scenario
          </button>
          <button className="button small ghost" onClick={onEnd}>
            End session
          </button>
        </div>
      </div>

      {error ? <p className="inline-error">{error}</p> : null}

      <CountsStrip counts={state.counts} />

      <div className="console-grid">
        <div className="console-left">
          <ScenarioCard scenario={state.scenario} />
          <ConfirmPanel
            state={state}
            preview={preview}
            result={result}
            onReview={onReview}
            onConfirm={onConfirm}
          />
        </div>

        <div className="console-center">
          <FleetTable
            hosts={state.hosts}
            selected={selected}
            onSelect={onSelect}
          />
          {selectedHost ? (
            <HostPanel
              host={selectedHost}
              detail={detail}
              result={result}
              onConfirmHost={onConfirmHost}
            />
          ) : null}
        </div>

        <div className="console-right">
          <TracePanel trace={state.trace} />
        </div>
      </div>
    </section>
  );
}

function CountsStrip({ counts }: { counts: Record<string, number> }) {
  const order = [
    "satisfied",
    "pending-confirm",
    "queued",
    "installing",
    "collecting",
    "failed",
    "ineligible",
    "missing",
  ];
  return (
    <div className="counts" role="status" aria-live="polite">
      {order
        .filter((key) => (counts[key] ?? 0) > 0)
        .map((key) => (
          <span key={key} className={`count state-${key}`}>
            <b>{counts[key]}</b> {STATE_LABEL[key] ?? key}
          </span>
        ))}
      {Object.keys(counts).length === 0 ? <span className="count">No hosts</span> : null}
    </div>
  );
}

function ScenarioCard({ scenario }: { scenario: Scenario }) {
  return (
    <article className="panel scenario-card">
      <h2>The scenario</h2>
      <dl>
        <div>
          <dt>Entry</dt>
          <dd>
            <code>{scenario.entryId}</code>@{scenario.entryRev}
          </dd>
        </div>
        <div>
          <dt>Target build</dt>
          <dd>
            <code>{scenario.build}</code>
          </dd>
        </div>
        <div>
          <dt>Policy</dt>
          <dd>
            canary {String(scenario.policy.canaryPercent ?? "?")}% · fleet cap{" "}
            {String(scenario.policy.fleetCap ?? "?")}
          </dd>
        </div>
        <div>
          <dt>Artifact</dt>
          <dd className="mono small">
            baseline.sql · {shortHash(scenario.artifact.contentHash)}
          </dd>
        </div>
        <div>
          <dt>Expected</dt>
          <dd>
            {scenario.expected.eligible} eligible ·{" "}
            {scenario.expected.ineligible} ineligible ·{" "}
            {scenario.expected.collecting} collecting
          </dd>
        </div>
      </dl>
      <p className="panel-note">
        Two SQL Server 2019 hosts stay visible as ineligible. One 2022 host is
        collecting, one reports late, and one fails its precheck.
      </p>
    </article>
  );
}

function ConfirmPanel(props: {
  state: DemoState;
  preview: BatchConfirmResponse | null;
  result: BatchConfirmResponse | null;
  onReview: () => void;
  onConfirm: () => void;
}) {
  const { state, preview, result, onReview, onConfirm } = props;
  const wave = state.confirmable;
  const active = (state.counts.queued ?? 0) + (state.counts.installing ?? 0);
  const confirmed = result?.confirmedHosts?.length ?? 0;
  return (
    <article className="panel confirm-panel">
      <h2>Confirmation gate</h2>
      {wave.length > 0 ? (
        <>
          <p>
            {state.counts.satisfied ? "Next wave" : "Canary"}:{" "}
            <strong>{wave.length}</strong>{" "}
            {wave.length === 1 ? "host" : "hosts"} ready. Review the exact plan
            digests before confirming.
          </p>
          <div className="confirm-actions">
            <button className="button" onClick={onReview}>
              Review next wave
            </button>
            <button className="button primary" onClick={onConfirm}>
              Confirm {preview?.confirmable?.length ?? wave.length}{" "}
              {(preview?.confirmable?.length ?? wave.length) === 1
                ? "host"
                : "hosts"}
            </button>
          </div>
        </>
      ) : active > 0 ? (
        <p className="panel-note">
          A wave is applying. The next plan appears when the Agents report.
        </p>
      ) : (
        <p className="panel-note">
          Nothing to confirm right now. The collecting and late hosts join the
          plan as their reports arrive.
        </p>
      )}

      {preview ? (
        <div className="confirm-preview">
          <p className="confirm-kicker">Dry run · no writes</p>
          <ul>
            {(preview.confirmable ?? []).map((candidate) => (
              <li key={candidate.hostId}>
                <code>{hostName(state, candidate.hostId)}</code> · digest{" "}
                <code>{shortHash(candidate.planDigest)}</code>
              </li>
            ))}
            {(preview.skipped ?? []).map((skip) => (
              <li key={skip.hostId} className="skip">
                <code>{hostName(state, skip.hostId)}</code> skipped:{" "}
                {skip.reason}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {result ? (
        <div className="confirm-result" role="status">
          <p className="confirm-kicker">Confirmed</p>
          <p>
            {confirmed} {confirmed === 1 ? "host" : "hosts"} ·{" "}
            {result.jobsQueued ?? 0} jobs queued
            {(result.skipped?.length ?? 0) > 0
              ? ` · ${result.skipped?.length} skipped`
              : ""}
          </p>
        </div>
      ) : null}

      <p className="panel-note">
        P14 binds the confirmation to the digest you saw. If the plan changes,
        the Engine returns <code>plan-changed</code> and nothing is applied.
      </p>
    </article>
  );
}

function FleetTable(props: {
  hosts: HostState[];
  selected: string | null;
  onSelect: (hostId: string) => void;
}) {
  const { hosts, selected, onSelect } = props;
  return (
    <div className="panel fleet-panel">
      <div className="panel-head">
        <h2>Fleet</h2>
        <span className="panel-note">{hosts.length} hosts</span>
      </div>
      <div className="table-scroll">
        <table className="fleet-table">
          <thead>
            <tr>
              <th scope="col">Host</th>
              <th scope="col">State</th>
              <th scope="col">Plan</th>
              <th scope="col">Next</th>
              <th scope="col">Version</th>
            </tr>
          </thead>
          <tbody>
            {hosts.map((host) => (
              <tr
                key={host.hostId}
                className={host.hostId === selected ? "selected" : ""}
                onClick={() => onSelect(host.hostId)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    onSelect(host.hostId);
                  }
                }}
                tabIndex={0}
                aria-selected={host.hostId === selected}
              >
                <td>
                  <span className="host-name">{host.name}</span>
                  <span className="host-tags">
                    {host.ineligible ? <em>2019</em> : null}
                    {host.late ? <em>late</em> : null}
                    {host.fail ? <em className="fail">precheck fails</em> : null}
                  </span>
                </td>
                <td>
                  <StateBadge state={host.state} />
                  {host.policyReason ? (
                    <span className="policy-chip">{host.policyReason}</span>
                  ) : null}
                </td>
                <td className="mono small">
                  {host.planLen > 0 ? (
                    <>
                      {host.planLen} step{host.planLen === 1 ? "" : "s"}
                      <br />
                      <span className="digest">{shortHash(host.planDigest)}</span>
                    </>
                  ) : host.collecting ? (
                    "collecting"
                  ) : (
                    "—"
                  )}
                </td>
                <td className="small">
                  {host.nextAction && host.nextAction !== "none"
                    ? host.nextAction
                    : host.reason
                      ? host.reason
                      : "—"}
                </td>
                <td className="mono small">
                  {host.version || "—"}
                  {host.collectionRequirements ? (
                    <span className="req"> · {host.collectionRequirements} req</span>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function StateBadge({ state }: { state: string }) {
  return (
    <span className={`state-badge state-${state}`}>
      {STATE_LABEL[state] ?? state}
    </span>
  );
}

function HostPanel(props: {
  host: HostState;
  detail: HostDetail | null;
  result: BatchConfirmResponse | null;
  onConfirmHost: (host: HostState) => void;
}) {
  const { host, detail, result, onConfirmHost } = props;
  const due = detail?.due;
  const plan = due?.plan ?? [];
  const jobs = detail?.history.installJobs ?? [];
  const params = detail?.parameters.parameters ?? [];
  return (
    <article className="panel host-panel">
      <div className="panel-head">
        <h2>{host.name}</h2>
        <StateBadge state={host.state} />
      </div>
      <p className="host-meta">
        {host.version ? <code>{host.version}</code> : "no version yet"} ·{" "}
        {host.liveness ?? "liveness unknown"}
        {host.nextActionReason ? ` · ${host.nextActionReason}` : ""}
      </p>
      {host.reason ? <p className="host-reason">{host.reason}</p> : null}

      {host.planNeedsConfirm && host.planDigest ? (
        <div className="gate-card">
          <p className="confirm-kicker">Plan gated · P14</p>
          <p>
            Digest <code className="digest">{host.planDigest}</code>
          </p>
          <button
            className="button primary small"
            onClick={() => onConfirmHost(host)}
          >
            Confirm this host
          </button>
          {result?.confirmedHosts?.includes(host.hostId) ? (
            <p className="ok">Confirmed in this session.</p>
          ) : null}
        </div>
      ) : null}

      <section className="detail-block">
        <h3>Plan</h3>
        {plan.length === 0 ? (
          <p className="panel-note">
            No executable step.{" "}
            {due?.collection?.state === "collecting"
              ? "Waiting for the collection probe."
              : host.state === "satisfied"
                ? "The host already matches the release."
                : "The release policy or eligibility keeps this host out."}
          </p>
        ) : (
          <ul className="plan-list">
            {plan.map((step, index) => (
              <li key={index}>
                <code>{pretty(step)}</code>
              </li>
            ))}
          </ul>
        )}
        {due?.planDigest ? (
          <p className="mono small">planDigest {due.planDigest}</p>
        ) : null}
      </section>

      {due?.collection ? (
        <section className="detail-block">
          <h3>Collection</h3>
          <p className="small">
            state <code>{due.collection.state}</code>
            {due.collection.requirements.length > 0
              ? ` · ${due.collection.requirements.length} requirement(s)`
              : ""}
          </p>
          <ul>
            {due.collection.requirements.map((req) => (
              <li key={req.parameterId + (req.endpointId ?? "")}>
                <code>{req.parameterId}</code> via {req.providerRef} ·{" "}
                {req.reason}
                {req.detail ? ` · ${req.detail}` : ""}
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      {due?.ineligible && due.ineligible.length > 0 ? (
        <section className="detail-block">
          <h3>Ineligible</h3>
          <ul>
            {due.ineligible.map((item, index) => (
              <li key={index}>{item.reason}</li>
            ))}
          </ul>
        </section>
      ) : null}

      <section className="detail-block">
        <h3>Jobs</h3>
        {jobs.length === 0 ? (
          <p className="panel-note">No install job yet.</p>
        ) : (
          <ul className="job-list">
            {jobs.slice(0, 6).map((job) => (
              <li key={String(job.jobId)}>
                <StateBadge state={String(job.state)} />
                <span className="mono small">{shortHash(String(job.jobId))}</span>
                {job.errorMessage ? (
                  <span className="error-text">{String(job.errorMessage)}</span>
                ) : null}
                {job.exitCode !== undefined && job.exitCode !== null ? (
                  <span className="small">exit {String(job.exitCode)}</span>
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="detail-block">
        <h3>Parameter coverage</h3>
        {params.length === 0 ? (
          <p className="panel-note">No coverage yet.</p>
        ) : (
          <ul className="param-list">
            {params.map((param) => (
              <li key={`${param.parameterId}@${param.schemaVersion}:${param.endpointId ?? ""}`}>
                <code>
                  {param.parameterId}@{param.schemaVersion}
                </code>{" "}
                <span className={`param-status status-${param.status}`}>
                  {param.status}
                </span>{" "}
                <span className="mono small">
                  {param.value === undefined || param.value === null
                    ? "—"
                    : String(param.value)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {detail ? (
        <details className="raw">
          <summary>Raw Engine payloads</summary>
          <pre>{JSON.stringify(detail, null, 2)}</pre>
        </details>
      ) : null}
    </article>
  );
}

function TracePanel({ trace }: { trace: TraceEvent[] }) {
  const ordered = useMemo(() => [...trace].reverse(), [trace]);
  return (
    <article className="panel trace-panel">
      <div className="panel-head">
        <h2>Protocol trace</h2>
        <span className="panel-note">newest first</span>
      </div>
      <ol className="trace" aria-live="polite">
        {ordered.map((event, index) => (
          <li key={`${event.at}-${index}`} className={`trace-${event.actor}`}>
            <div className="trace-head">
              <span className={`actor actor-${event.actor}`}>{event.actor}</span>
              <time>{clock(event.at)}</time>
            </div>
            <strong>{event.title}</strong>
            {event.detail ? <p>{event.detail}</p> : null}
            {event.payload ? (
              <details>
                <summary>payload</summary>
                <pre>{JSON.stringify(event.payload, null, 2)}</pre>
              </details>
            ) : null}
          </li>
        ))}
      </ol>
    </article>
  );
}

function hostName(state: DemoState, hostId: string): string {
  return state.hosts.find((host) => host.hostId === hostId)?.name ?? shortHash(hostId);
}

function shortHash(value?: string): string {
  if (!value) return "—";
  const clean = value.replace(/^sha256:/, "");
  return clean.length > 14 ? `${clean.slice(0, 12)}…` : clean;
}

function remaining(expiresAt: string, now: number): string {
  const ms = new Date(expiresAt).getTime() - now;
  if (!Number.isFinite(ms) || ms <= 0) return "00:00";
  const total = Math.floor(ms / 1000);
  const minutes = Math.floor(total / 60);
  const seconds = total % 60;
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

function clock(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleTimeString("en-GB", { hour12: false });
}

function pretty(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}
