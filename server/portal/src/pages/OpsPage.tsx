import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { ArtifactDropzone } from "../components/ArtifactDropzone";
import { AsyncButton } from "../components/AsyncButton";
import { CopyIdPill } from "../components/CopyIdPill";
import { EmptyState } from "../components/EmptyState";
import { Field } from "../components/Field";
import { SignInNotice } from "../components/SignInNotice";
import {
  createOps,
  fetchArtifactText,
  getOps,
  listOps,
  type OpsCreate,
  type OpsJob,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatLocalTime } from "../lib/format";
import {
  SETTINGS_CHANGED_EVENT,
  loadSettings,
  type PortalSettings,
} from "../lib/settings";
import {
  useExecutorSuggestions,
  useHostSuggestions,
} from "../lib/useSuggestions";

const HEX64 = /^[a-f0-9]{64}$/i;

type ApplyMode = "executor" | "archive";

function opsApplyLabel(job: OpsJob): { text: string; title?: string } {
  if (job.executorRef?.id) {
    return { text: `${job.executorRef.id}@${job.executorRef.rev}` };
  }
  if (job.archiveUri || job.entrypoint) {
    return { text: job.entrypoint || "archive", title: job.archiveUri ?? undefined };
  }
  return { text: "—" };
}

export function OpsPage() {
  const { actor, authMode, authenticated } = useAuth();
  const [searchParams] = useSearchParams();
  const initialJobParam = searchParams.get("job") ?? "";

  const [settings, setSettings] = useState<PortalSettings>(() => loadSettings());
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const [hostId, setHostId] = useState("");
  const [applyMode, setApplyMode] = useState<ApplyMode>("executor");
  const [executorId, setExecutorId] = useState("exec.statement_batch");
  const [executorRev, setExecutorRev] = useState("1");
  const [paramsJson, setParamsJson] = useState("");
  const [archiveUri, setArchiveUri] = useState("");
  const [archiveHash, setArchiveHash] = useState("");
  const [entrypoint, setEntrypoint] = useState("");
  const [createErrors, setCreateErrors] = useState<Record<string, string>>({});
  const [creating, setCreating] = useState(false);

  const [jobs, setJobs] = useState<OpsJob[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [refreshedAt, setRefreshedAt] = useState<string | null>(null);

  const [selectedId, setSelectedId] = useState(initialJobParam);
  const [selected, setSelected] = useState<OpsJob | null>(null);
  const [selectedError, setSelectedError] = useState<string | null>(null);
  const [selectedLoading, setSelectedLoading] = useState(false);

  const [evidenceText, setEvidenceText] = useState<string | null>(null);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);

  const [lookupId, setLookupId] = useState("");
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [lookingUp, setLookingUp] = useState(false);

  const hosts = useHostSuggestions(settings);
  const executors = useExecutorSuggestions(settings);

  useEffect(() => {
    const refresh = () => setSettings(loadSettings());
    window.addEventListener(SETTINGS_CHANGED_EVENT, refresh);
    window.addEventListener("storage", refresh);
    return () => {
      window.removeEventListener(SETTINGS_CHANGED_EVENT, refresh);
      window.removeEventListener("storage", refresh);
    };
  }, []);

  const loadJobs = useCallback(
    async (signal?: AbortSignal) => {
      if (!authenticated) {
        setJobs([]);
        return;
      }
      const rows = await listOps(settings, 50, signal);
      setJobs(rows);
      setRefreshedAt(new Date().toISOString());
    },
    [settings, authenticated],
  );

  useEffect(() => {
    const ac = new AbortController();
    setError(null);
    void (async () => {
      try {
        await loadJobs(ac.signal);
      } catch (err) {
        if (ac.signal.aborted) return;
        setError(err instanceof Error ? err.message : String(err));
      }
    })();
    return () => ac.abort();
  }, [loadJobs]);

  const selectJob = useCallback(
    async (id: string) => {
      setSelectedId(id);
      setSelected(null);
      setSelectedError(null);
      setEvidenceText(null);
      setEvidenceError(null);
      if (!authenticated) {
        setSelectedError("Not signed in — open Sign in to continue.");
        return;
      }
      setSelectedLoading(true);
      try {
        const job = await getOps(settings, id);
        setSelected(job);
      } catch (err) {
        setSelectedError(err instanceof Error ? err.message : String(err));
      } finally {
        setSelectedLoading(false);
      }
    },
    [settings, authenticated],
  );

  useEffect(() => {
    if (initialJobParam && authenticated) {
      void selectJob(initialJobParam);
    }
  }, [initialJobParam, authenticated, selectJob]);

  useEffect(() => {
    if (!autoRefresh || !authenticated) return;
    const timer = window.setInterval(() => {
      void loadJobs().catch(() => {});
      if (selectedId) {
        void getOps(settings, selectedId)
          .then((j) => setSelected(j))
          .catch(() => {});
      }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, authenticated, settings, selectedId, loadJobs]);

  const refreshJobs = async () => {
    setError(null);
    setRefreshing(true);
    try {
      await loadJobs();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRefreshing(false);
    }
  };

  const viewEvidence = async (job: OpsJob) => {
    if (job.opsId) {
      setSelectedId(job.opsId);
      setSelected(job);
    }
    if (!job.evidenceUri) return;
    setEvidenceLoading(true);
    setEvidenceError(null);
    try {
      const txt = await fetchArtifactText(settings, job.evidenceUri);
      setEvidenceText(txt);
    } catch (err) {
      setEvidenceError(err instanceof Error ? err.message : String(err));
    } finally {
      setEvidenceLoading(false);
    }
  };

  const validateCreate = () => {
    const errors: Record<string, string> = {};
    if (!hostId.trim()) errors.hostId = "Required — pick a host or type its id.";
    if (applyMode === "executor") {
      if (!executorId.trim())
        errors.executorId = "Required — e.g. exec.statement_batch.";
      const exRev = Number(executorRev);
      if (!Number.isInteger(exRev) || exRev < 0)
        errors.executorRev = "Enter an integer ≥ 0.";
      if (paramsJson.trim()) {
        try {
          JSON.parse(paramsJson);
        } catch (err) {
          errors.paramsJson = `JSON: ${err instanceof Error ? err.message : String(err)}`;
        }
      }
    } else {
      const hash = archiveHash.trim();
      if (!archiveUri.trim())
        errors.archiveUri = "Upload a zip above or enter an archive URI.";
      if (!hash) errors.archiveHash = "Archive hash required for this mode.";
      else if (!HEX64.test(hash))
        errors.archiveHash = "Expected a sha256 hex digest (64 characters).";
      if (!entrypoint.trim())
        errors.entrypoint = "Entrypoint required for this mode.";
    }
    return errors;
  };

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNote(null);
    const errors = validateCreate();
    setCreateErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setCreating(true);
    try {
      const body: OpsCreate = {
        hostId: hostId.trim(),
      };
      if (applyMode === "archive") {
        body.archiveUri = archiveUri.trim();
        body.archiveHash = archiveHash.trim();
        body.entrypoint = entrypoint.trim();
      } else {
        body.executorRef = { id: executorId.trim(), rev: Number(executorRev) };
        if (paramsJson.trim()) {
          body.paramsDoc = JSON.parse(paramsJson) as Record<string, unknown>;
        }
      }
      const res = await createOps(settings, body);
      const created = String(res.opsId);
      setNote(`OpsJob dispatched to ${body.hostId} — listed below.`);
      await loadJobs().catch(() => {});
      await selectJob(created);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setCreating(false);
    }
  };

  const onLookup = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNote(null);
    setLookupError(null);
    const id = lookupId.trim();
    if (!id) {
      setLookupError("Enter a job id to open.");
      return;
    }
    setLookingUp(true);
    try {
      await selectJob(id);
    } finally {
      setLookingUp(false);
    }
  };

  const selectedApply = selected?.executorRef?.id ? (
    <code>
      {selected.executorRef.id}@{selected.executorRef.rev}
    </code>
  ) : selected?.archiveUri || selected?.entrypoint ? (
    <>
      <code>{selected.entrypoint || "archive"}</code>
      {selected.archiveUri ? (
        <div className="note" style={{ marginTop: 2 }}>
          {selected.archiveUri}
        </div>
      ) : null}
      {selected.archiveHash ? (
        <div style={{ marginTop: 4 }}>
          sha256 <CopyIdPill value={selected.archiveHash} head={10} tail={6} />
        </div>
      ) : null}
    </>
  ) : (
    "—"
  );

  return (
    <>
      <h1>Ops</h1>
      <div className="identity-strip">
        <span>
          Audit actor: <code>{actor}</code>
        </span>
        <span className="chip">{authMode}</span>
        <span>(OpsJobs never mutate catalog state — P10)</span>
      </div>
      {!authenticated ? <SignInNotice /> : null}
      {error ? (
        <div className="banner error" role="alert">
          {error}
        </div>
      ) : null}
      {note ? (
        <div className="banner ok" role="status">
          {note}
        </div>
      ) : null}

      <h2 className="section-title">Dispatch OpsJob</h2>
      <datalist id="ops-hosts">
        {hosts.map((h) => (
          <option key={h} value={h} />
        ))}
      </datalist>
      <datalist id="ops-executors">
        {executors.map((id) => (
          <option key={id} value={id} />
        ))}
      </datalist>
      <form
        className="settings-form form-panel"
        style={{ maxWidth: 680 }}
        onSubmit={(e) => void onCreate(e)}
      >
        <Field
          label="Target host"
          htmlFor="opsHostId"
          hint={
            hosts.length > 0
              ? "Suggestions come from the current fleet."
              : "Any host id from the fleet projection."
          }
          error={createErrors.hostId}
        >
          <input
            id="opsHostId"
            list="ops-hosts"
            value={hostId}
            onChange={(e) => setHostId(e.target.value)}
            placeholder="host-01"
          />
        </Field>
        <div className="field">
          <span className="field-label">Apply mode</span>
          <div className="mode-pick" role="radiogroup" aria-label="Apply mode">
            <label className={applyMode === "executor" ? "checked" : undefined}>
              <input
                type="radio"
                name="opsApplyMode"
                checked={applyMode === "executor"}
                onChange={() => {
                  setApplyMode("executor");
                  setCreateErrors({});
                }}
              />
              Shared executor (preferred)
            </label>
            <label className={applyMode === "archive" ? "checked" : undefined}>
              <input
                type="radio"
                name="opsApplyMode"
                checked={applyMode === "archive"}
                onChange={() => {
                  setApplyMode("archive");
                  setCreateErrors({});
                }}
              />
              Hashed zip archive + entrypoint
            </label>
          </div>
        </div>
        {applyMode === "executor" ? (
          <>
            <div className="field-pair">
              <Field
                label="Executor"
                htmlFor="opsExecutorId"
                error={createErrors.executorId}
              >
                <input
                  id="opsExecutorId"
                  list="ops-executors"
                  value={executorId}
                  onChange={(e) => setExecutorId(e.target.value)}
                />
              </Field>
              <Field
                label="Executor rev"
                htmlFor="opsExecutorRev"
                error={createErrors.executorRev}
              >
                <input
                  id="opsExecutorRev"
                  type="number"
                  min={0}
                  value={executorRev}
                  onChange={(e) => setExecutorRev(e.target.value)}
                />
              </Field>
            </div>
            <Field
              label="Executor params (optional JSON)"
              htmlFor="opsParamsJson"
              error={createErrors.paramsJson}
            >
              <textarea
                id="opsParamsJson"
                rows={2}
                value={paramsJson}
                onChange={(e) => setParamsJson(e.target.value)}
                placeholder='{"note": "recycle spooler"}'
                spellCheck={false}
              />
            </Field>
          </>
        ) : (
          <>
            <ArtifactDropzone
              settings={settings}
              kind="other"
              accept=".zip,application/zip"
              label="Ops archive (.zip)"
              hint="Upload the .zip bundle — fills Archive URI and verified SHA-256 automatically."
              onUploaded={(info) => {
                setArchiveUri(info.downloadUri);
                setArchiveHash(info.contentHash);
              }}
            />
            <div className="field-pair">
              <Field
                label="Archive URI"
                htmlFor="archiveUri"
                error={createErrors.archiveUri}
              >
                <input
                  id="archiveUri"
                  value={archiveUri}
                  onChange={(e) => setArchiveUri(e.target.value)}
                  placeholder="/api/rm/v1/artifacts/<sha256>/blob"
                />
              </Field>
              <Field
                label="Archive hash (sha256)"
                htmlFor="archiveHash"
                error={createErrors.archiveHash}
              >
                <input
                  id="archiveHash"
                  value={archiveHash}
                  onChange={(e) => setArchiveHash(e.target.value)}
                  spellCheck={false}
                />
              </Field>
            </div>
            <Field
              label="Entrypoint inside zip"
              htmlFor="entrypoint"
              hint="Relative path inside the archive, e.g. run.cmd or run.sh."
              error={createErrors.entrypoint}
            >
              <input
                id="entrypoint"
                value={entrypoint}
                onChange={(e) => setEntrypoint(e.target.value)}
                placeholder="run.cmd"
              />
            </Field>
          </>
        )}
        <p className="toolbar" style={{ marginTop: 16 }}>
          <AsyncButton type="submit" busy={creating} busyLabel="Dispatching…">
            Dispatch job
          </AsyncButton>
        </p>
      </form>

      <h2 className="section-title">Recent OpsJobs</h2>
      <div className="toolbar">
        <button
          type="button"
          className="btn secondary"
          disabled={refreshing}
          onClick={() => void refreshJobs()}
        >
          {refreshing ? "Refreshing…" : "Refresh"}
        </button>
        <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <input
            type="checkbox"
            checked={autoRefresh}
            onChange={(e) => setAutoRefresh(e.target.checked)}
          />
          Live auto-refresh (3s)
        </label>
        <span className="note">
          Newest first
          {refreshedAt ? ` · loaded ${formatLocalTime(refreshedAt)}` : ""}
        </span>
      </div>
      <table className="fleet">
        <thead>
          <tr>
            <th>Job</th>
            <th>Host</th>
            <th>Apply</th>
            <th>Dispatched</th>
            <th>State</th>
            <th>Evidence</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {jobs.length === 0 ? (
            <tr>
              <td colSpan={7}>
                <EmptyState
                  title="No OpsJobs yet"
                  hint="Dispatch one above; recent jobs appear here newest first."
                />
              </td>
            </tr>
          ) : (
            jobs.map((job, i) => {
              const opsId = String(job.opsId ?? "");
              const label = opsApplyLabel(job);
              const evidence = job.evidenceUri ?? null;
              return (
                <tr key={opsId || i}>
                  <td>
                    <CopyIdPill value={opsId} />
                  </td>
                  <td>{String(job.hostId ?? "—")}</td>
                  <td>
                    <code title={label.title}>{label.text}</code>
                  </td>
                  <td>
                    {job.createdAt ? formatLocalTime(job.createdAt) : "—"}
                  </td>
                  <td>{String(job.state ?? "—")}</td>
                  <td>
                    {evidence ? (
                      <button
                        type="button"
                        className="btn secondary"
                        onClick={() => void viewEvidence(job)}
                      >
                        View log
                      </button>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>
                    <AsyncButton
                      type="button"
                      className="btn secondary"
                      busy={selectedLoading && selectedId === opsId}
                      busyLabel="Loading…"
                      disabled={!opsId}
                      onClick={() => void selectJob(opsId)}
                    >
                      Open
                    </AsyncButton>
                  </td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>

      {selectedId ? (
        <>
          <h2 className="section-title">Job detail & evidence</h2>
          {selectedLoading ? (
            <p className="note">Loading job…</p>
          ) : selectedError ? (
            <div className="banner error" role="alert">
              {selectedError}
            </div>
          ) : selected ? (
            <div className="card kv-card" style={{ maxWidth: 740 }}>
              <dl className="kv">
                <dt>Job ID</dt>
                <dd>
                  <CopyIdPill value={selected.opsId ?? selectedId} head={8} tail={6} />
                </dd>
                <dt>State</dt>
                <dd className="big">{String(selected.state ?? "—")}</dd>
                <dt>Host</dt>
                <dd>{String(selected.hostId ?? "—")}</dd>
                <dt>Requested by</dt>
                <dd>{String(selected.requestedBy ?? "—")}</dd>
                <dt>Dispatched</dt>
                <dd>
                  {selected.createdAt
                    ? formatLocalTime(selected.createdAt)
                    : "—"}
                </dd>
                <dt>Apply</dt>
                <dd>{selectedApply}</dd>
                <dt>Evidence URI</dt>
                <dd>
                  {selected.evidenceUri ? (
                    <>
                      <code>{selected.evidenceUri}</code>{" "}
                      <AsyncButton
                        type="button"
                        className="btn secondary"
                        style={{ marginTop: 0, padding: "3px 8px", fontSize: 12 }}
                        busy={evidenceLoading}
                        busyLabel="Loading log…"
                        onClick={() => void viewEvidence(selected)}
                      >
                        Load inline log
                      </AsyncButton>
                    </>
                  ) : (
                    "—"
                  )}
                </dd>
              </dl>

              {evidenceError ? (
                <div className="banner error" style={{ marginTop: 12 }}>
                  {evidenceError}
                </div>
              ) : null}
              {evidenceText !== null ? (
                <div className="evidence-box">
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      marginBottom: 6,
                      fontSize: 12,
                    }}
                  >
                    <strong>Execution evidence output</strong>
                    <button
                      type="button"
                      className="btn secondary"
                      style={{ marginTop: 0, padding: "2px 8px", fontSize: 11 }}
                      onClick={() => setEvidenceText(null)}
                    >
                      Close log
                    </button>
                  </div>
                  <pre className="json" style={{ maxHeight: 280 }}>
                    {evidenceText || "(empty output)"}
                  </pre>
                </div>
              ) : null}
            </div>
          ) : null}
        </>
      ) : null}

      <details className="advanced">
        <summary>Track a job by full UUID</summary>
        <form className="settings-form" onSubmit={(e) => void onLookup(e)}>
          <Field label="Job id" htmlFor="opsId" error={lookupError}>
            <input
              id="opsId"
              value={lookupId}
              onChange={(e) => setLookupId(e.target.value)}
              placeholder="uuid"
            />
          </Field>
          <AsyncButton
            type="submit"
            className="btn secondary"
            busy={lookingUp}
            busyLabel="Loading…"
          >
            Open job
          </AsyncButton>
        </form>
      </details>
    </>
  );
}
