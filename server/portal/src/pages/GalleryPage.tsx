import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { ArtifactDropzone } from "../components/ArtifactDropzone";
import { AsyncButton } from "../components/AsyncButton";
import { ConfirmButton } from "../components/ConfirmButton";
import { CopyIdPill } from "../components/CopyIdPill";
import { EmptyState } from "../components/EmptyState";
import { Field } from "../components/Field";
import { PackProvidesSummary, RiskBadges } from "../components/PackProvides";
import { SignInNotice } from "../components/SignInNotice";
import {
  fetchExtensionAdmission,
  listExtensions,
  pinExtension,
  publishExecutor,
  type ExtensionAdmissionAssessment,
  type ExtensionGalleryRow,
  type ExecutorAssetPublish,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import {
  assessPin,
  knownCoreOpHandlers,
  knownPackCapabilities,
} from "../lib/packProvides";
import {
  SETTINGS_CHANGED_EVENT,
  loadSettings,
  type PortalSettings,
} from "../lib/settings";

const FORMAT_OPTIONS: ExecutorAssetPublish["format"][] = [
  "manifest",
  "wasm",
  "archive",
];

type AssessmentState = {
  status: "loading" | "ok" | "error";
  data?: ExtensionAdmissionAssessment;
  message?: string;
};

// The Gallery badges are the server's pin assessment, not a client-side guess:
// the same edge states that gate the pin drive the counts and the disabled
// action (C5/M5.3).
function AdmissionBadges({
  assessment,
}: {
  assessment?: ExtensionAdmissionAssessment;
}) {
  if (!assessment) return null;
  const edges = assessment.edges ?? [];
  const admittedEdges = assessment.admitted ?? [];
  const pending = edges.filter(
    (edge) =>
      edge.parameterState === "proposed" ||
      edge.parameterState === "in_review",
  ).length;
  const deprecated = edges.filter(
    (edge) => edge.parameterState === "deprecated",
  ).length;
  const revoked = edges.filter(
    (edge) => edge.providerState === "revoked",
  ).length;
  const missing = edges.filter(
    (edge) => edge.parameterState === "missing",
  ).length;
  const admitted = admittedEdges.length;
  if (
    admitted + pending + deprecated + revoked + missing === 0 &&
    assessment.pinAllowed
  ) {
    return null;
  }
  return (
    <div className="admission-badges" role="group" aria-label="Admission badges">
      {admitted > 0 ? (
        <span className="chip live">{admitted} admitted</span>
      ) : null}
      {pending > 0 ? (
        <span className="chip warn">{pending} awaiting admission</span>
      ) : null}
      {deprecated > 0 ? (
        <span className="chip warn">{deprecated} deprecated</span>
      ) : null}
      {revoked > 0 ? (
        <span className="chip attn">{revoked} provider revoked</span>
      ) : null}
      {missing > 0 ? (
        <span className="chip">{missing} not proposed</span>
      ) : null}
      {!assessment.pinAllowed ? (
        <span className="chip attn">no-admitted-edge</span>
      ) : null}
    </div>
  );
}

export function GalleryPage() {
  const { actor, authMode, authenticated } = useAuth();
  const [settings, setSettings] = useState<PortalSettings>(() => loadSettings());
  const [rows, setRows] = useState<ExtensionGalleryRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [revDraft, setRevDraft] = useState<Record<string, string>>({});

  const [registerOpen, setRegisterOpen] = useState(false);
  const [regPackId, setRegPackId] = useState("");
  const [regRev, setRegRev] = useState("1");
  const [regHash, setRegHash] = useState("");
  const [regFormat, setRegFormat] =
    useState<ExecutorAssetPublish["format"]>("manifest");
  const [registerErrors, setRegisterErrors] = useState<Record<string, string>>(
    {},
  );
  const [registering, setRegistering] = useState(false);
  const [busyPack, setBusyPack] = useState<{
    packId: string;
    action: "pin" | "disable";
  } | null>(null);
  const [pendingPin, setPendingPin] = useState<{
    packId: string;
    rev: number;
  } | null>(null);
  const [assessments, setAssessments] = useState<
    Record<string, AssessmentState>
  >({});
  const requestedAssessments = useRef<Set<string>>(new Set());

  useEffect(() => {
    const refresh = () => setSettings(loadSettings());
    window.addEventListener(SETTINGS_CHANGED_EVENT, refresh);
    window.addEventListener("storage", refresh);
    return () => {
      window.removeEventListener(SETTINGS_CHANGED_EVENT, refresh);
      window.removeEventListener("storage", refresh);
    };
  }, []);

  const refresh = useCallback(
    async (signal?: AbortSignal) => {
      if (!authenticated) {
        setRows([]);
        setPendingPin(null);
        return;
      }
      const list = await listExtensions(settings, signal);
      requestedAssessments.current.clear();
      setAssessments({});
      setRows(list);
      setRevDraft((prev) => {
        const next = { ...prev };
        for (const row of list) {
          if (next[row.packId] === undefined) {
            next[row.packId] = String(row.pinnedRev ?? row.latestRev);
          }
        }
        return next;
      });
    },
    [settings, authenticated],
  );

  useEffect(() => {
    const ac = new AbortController();
    setError(null);
    void (async () => {
      try {
        await refresh(ac.signal);
      } catch (err) {
        if (ac.signal.aborted) return;
        setError(err instanceof Error ? err.message : String(err));
      }
    })();
    return () => ac.abort();
  }, [refresh]);

  // Fetch the pin assessment for the rev the operator selected. The request is
  // debounced because the rev input is typed; a key already requested for this
  // list generation is skipped, and refresh() clears the cache so a decision
  // elsewhere is visible on the next load.
  useEffect(() => {
    if (!authenticated || rows.length === 0) return;
    const ac = new AbortController();
    const timer = window.setTimeout(() => {
      for (const row of rows) {
        const rev = Number(revDraft[row.packId] ?? row.latestRev);
        if (!Number.isInteger(rev) || rev < 0) continue;
        const key = `${row.packId}@${rev}`;
        if (requestedAssessments.current.has(key)) continue;
        requestedAssessments.current.add(key);
        setAssessments((prev) => ({ ...prev, [key]: { status: "loading" } }));
        void fetchExtensionAdmission(settings, row.packId, rev, ac.signal)
          .then((data) => {
            if (ac.signal.aborted) return;
            setAssessments((prev) => ({ ...prev, [key]: { status: "ok", data } }));
          })
          .catch((err) => {
            if (ac.signal.aborted) return;
            setAssessments((prev) => ({
              ...prev,
              [key]: {
                status: "error",
                message: err instanceof Error ? err.message : String(err),
              },
            }));
          });
      }
    }, 250);
    return () => {
      window.clearTimeout(timer);
      ac.abort();
    };
  }, [rows, revDraft, settings, authenticated]);

  const pinRevFor = (row: ExtensionGalleryRow): number | null => {
    const rev = Number(revDraft[row.packId] ?? row.latestRev);
    if (!Number.isInteger(rev) || rev < 0) {
      setError(`Pin rev for ${row.packId} must be an integer ≥ 0.`);
      document.getElementById(`pin-rev-${row.packId}`)?.focus();
      return null;
    }
    return rev;
  };

  const applyPin = async (packId: string, rev: number, enabled: boolean) => {
    setError(null);
    setNote(null);
    setBusyPack({ packId, action: enabled ? "pin" : "disable" });
    try {
      await pinExtension(settings, packId, {
        pinnedRev: rev,
        enabled,
      });
      setNote(
        enabled
          ? `Pinned ${packId}@${rev} — Agents resolve it lazily when a step references it.`
          : `Disabled ${packId} — Agents block ext.* references to this pack.`,
      );
      setPendingPin(null);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyPack(null);
    }
  };

  const onSetPin = (row: ExtensionGalleryRow, enabled: boolean) => {
    setError(null);
    setNote(null);
    setPendingPin(null);
    const rev = pinRevFor(row);
    if (rev === null) return;
    if (enabled) {
      const serverAssessment = assessments[`${row.packId}@${rev}`];
      if (serverAssessment?.data && !serverAssessment.data.pinAllowed) {
        const proposed = (serverAssessment.data.proposed ?? [])
          .map((edge) => `${edge.parameterId}@${edge.schemaVersion} (${edge.state})`)
          .join(", ");
        setError(
          `${row.packId}@${rev} cannot be pinned: no admitted parameter edge (no-admitted-edge).` +
            (proposed ? ` Proposed/inert: ${proposed}.` : ""),
        );
        return;
      }
      const pinAssessment = assessPin(row, rev);
      if (pinAssessment.requiresConfirm) {
        setPendingPin({ packId: row.packId, rev });
        return;
      }
    }
    void applyPin(row.packId, rev, enabled);
  };

  const onRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNote(null);
    const errors: Record<string, string> = {};
    const id = regPackId.trim();
    if (!id) errors.regPackId = "Required — e.g. ext.example.pack.";
    else if (!id.startsWith("ext."))
      errors.regPackId = "Pack ids use the ext.* namespace.";
    const rev = Number(regRev);
    if (!Number.isInteger(rev) || rev < 0)
      errors.regRev = "Enter an integer ≥ 0.";
    const hash = regHash.trim();
    if (!hash) errors.regHash = "Upload the pack blob above or enter its SHA-256.";
    else if (!/^[a-f0-9]{64}$/i.test(hash))
      errors.regHash = "Expected a sha256 hex digest (64 characters).";
    setRegisterErrors(errors);
    if (Object.keys(errors).length > 0) return;

    setRegistering(true);
    try {
      await publishExecutor(settings, {
        id,
        rev,
        contentHash: hash,
        format: regFormat,
      });
      setNote(`Registered immutable ${id}@${rev} — pin + enable it below.`);
      setRegisterOpen(false);
      setRegPackId("");
      setRegHash("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRegistering(false);
    }
  };

  const pendingRow = pendingPin
    ? rows.find((row) => row.packId === pendingPin.packId) ?? null
    : null;
  const pendingAssessment =
    pendingRow && pendingPin ? assessPin(pendingRow, pendingPin.rev) : null;
  const pendingAdmission =
    pendingPin != null
      ? assessments[`${pendingPin.packId}@${pendingPin.rev}`]?.data
      : undefined;
  const pendingCoreOps = pendingAssessment
    ? [...new Set(pendingAssessment.coreHandlers.map((handler) => handler.op))]
    : [];

  const assessmentFor = (row: ExtensionGalleryRow): AssessmentState | undefined => {
    const rev = Number(revDraft[row.packId] ?? row.latestRev);
    if (!Number.isInteger(rev) || rev < 0) return undefined;
    return assessments[`${row.packId}@${rev}`];
  };

  const cancelPendingPin = () => {
    const packId = pendingPin?.packId;
    setPendingPin(null);
    if (packId) {
      document.getElementById(`pin-action-${packId}`)?.focus();
    }
  };

  return (
    <>
      <h1>Gallery</h1>
      <div className="identity-strip">
        <span>
          Audit actor: <code>{actor}</code>
        </span>
        <span className="chip">{authMode}</span>
        <span>
          (Control-plane index of immutable ext.* packs — ADR-0007, handler
          bindings ADR-0010)
        </span>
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

      {pendingPin && pendingRow && pendingAssessment ? (
        <div
          id="pin-confirm-panel"
          key={`${pendingPin.packId}@${pendingPin.rev}`}
          className="banner warn pin-confirm"
          role="group"
          aria-labelledby="pin-confirm-title"
          onKeyDown={(event) => {
            if (event.key === "Escape") cancelPendingPin();
          }}
        >
          <strong id="pin-confirm-title">
            Confirm pin {pendingPin.packId}@{pendingPin.rev}
          </strong>
          <div id="pin-confirm-details">
            <p className="note" style={{ marginTop: 6 }}>
              Review the pack before enabling it fleet-wide. Only enabled
              pinned packs reach Agents, and each host must still grant the
              capabilities its handlers declare.
            </p>
            <ul className="plain-list">
              {pendingAssessment.highRisk.map((risk) => (
                <li key={risk.name}>
                  <span
                    className={`chip ${
                      risk.level === "very-high" ? "attn" : "warn"
                    }`.trim()}
                    style={{ marginLeft: 0 }}
                  >
                    {risk.level === "very-high"
                      ? "very high risk"
                      : "high risk"}
                  </span>{" "}
                  <code>{risk.name}</code>
                </li>
              ))}
              {pendingAssessment.coreHandlers.map((handler) => (
                <li key={`${handler.id}:${handler.op}`}>
                  Handler <code>{handler.id}</code> supplies core op{" "}
                  <code>{handler.op}</code>.
                </li>
              ))}
              {pendingAssessment.unindexed ? (
                <li>
                  Provides are unknown for @{pendingPin.rev} in the Gallery; the
                  Agent resolves them from the enabled bundle. Confirm only if
                  you trust this rev.
                </li>
              ) : null}
            </ul>
            {pendingAdmission ? (
              <div>
                <p>
                  <strong>
                    Admitted parameters (what this pack may resolve):
                  </strong>{" "}
                  {pendingAdmission.admitted?.length > 0 ? (
                    pendingAdmission.admitted.map((id, index) => (
                      <span key={id}>
                        {index > 0 ? ", " : null}
                        <code>{id}</code>
                      </span>
                    ))
                  ) : (
                    <span className="field-error">
                      None — the pin would be refused (no-admitted-edge).
                    </span>
                  )}
                </p>
                {pendingAdmission.proposed?.length > 0 ? (
                  <p className="note">
                    Proposed/inert edges:{" "}
                    {pendingAdmission.proposed
                      .map(
                        (edge) =>
                          `${edge.parameterId}@${edge.schemaVersion} (${edge.state})`,
                      )
                      .join(", ")}
                  </p>
                ) : null}
              </div>
            ) : null}
            {pendingCoreOps.length > 0 ? (
              <p>
                <strong>Fleet-wide effect:</strong> enabling this pack makes
                every Agent that has it enabled and grants the handler&apos;s
                capabilities resolve <code>{pendingCoreOps.join(", ")}</code>{" "}
                to this pack. If another enabled pack also matches, applies fail
                closed as ambiguous.
              </p>
            ) : null}
            {pendingAssessment.highRisk.length > 0 ? (
              <p>
                <strong>Host grants still apply:</strong> pinning does not grant
                capabilities; each host profile must grant{" "}
                <code>
                  {pendingAssessment.highRisk
                    .map((risk) => risk.name)
                    .join(", ")}
                </code>
                .
              </p>
            ) : null}
          </div>
          <div className="toolbar" style={{ marginBottom: 0 }}>
            <AsyncButton
              type="button"
              busy={
                busyPack?.packId === pendingPin.packId &&
                busyPack.action === "pin"
              }
              busyLabel="Pinning…"
              autoFocus
              aria-describedby="pin-confirm-details"
              onClick={() =>
                void applyPin(pendingPin.packId, pendingPin.rev, true)
              }
            >
              Confirm pin + enable
            </AsyncButton>
            <button
              type="button"
              className="btn secondary"
              onClick={cancelPendingPin}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : null}

      {registerOpen ? (
        <>
          <h2 className="section-title">Upload & register pack asset</h2>
          <form
            className="settings-form form-panel"
            style={{ maxWidth: 640 }}
            onSubmit={(e) => void onRegister(e)}
          >
            <ArtifactDropzone
              settings={settings}
              kind="pack"
              label="Pack binary / manifest blob"
              hint="Upload the .json manifest, .wasm module, or .zip archive first — Engine rejects registration if the blob is missing (422)."
              onUploaded={(info) => {
                setRegHash(info.contentHash);
                const lower = info.fileName.toLowerCase();
                if (lower.endsWith(".wasm")) setRegFormat("wasm");
                else if (lower.endsWith(".zip")) setRegFormat("archive");
                else setRegFormat("manifest");
              }}
            />
            <div className="field-pair">
              <Field
                label="Pack id (ext.*)"
                htmlFor="regPackId"
                hint="Immutable (id, rev) pair; republishing different bytes returns 409."
                error={registerErrors.regPackId}
              >
                <input
                  id="regPackId"
                  value={regPackId}
                  onChange={(e) => setRegPackId(e.target.value)}
                  placeholder="ext.example.pack"
                />
              </Field>
              <Field label="Revision" htmlFor="regRev" error={registerErrors.regRev}>
                <input
                  id="regRev"
                  type="number"
                  min={0}
                  value={regRev}
                  onChange={(e) => setRegRev(e.target.value)}
                />
              </Field>
            </div>
            <Field
              label="Content hash (sha256)"
              htmlFor="regHash"
              error={registerErrors.regHash}
            >
              <input
                id="regHash"
                value={regHash}
                onChange={(e) => setRegHash(e.target.value)}
                spellCheck={false}
              />
            </Field>
            <Field label="Format" htmlFor="regFormat">
              <select
                id="regFormat"
                value={regFormat}
                onChange={(e) =>
                  setRegFormat(e.target.value as ExecutorAssetPublish["format"])
                }
              >
                {FORMAT_OPTIONS.map((format) => (
                  <option key={format} value={format}>
                    {format}
                  </option>
                ))}
              </select>
            </Field>
            <p className="toolbar" style={{ marginTop: 16 }}>
              <AsyncButton type="submit" busy={registering} busyLabel="Registering…">
                Register pack
              </AsyncButton>
              <button
                type="button"
                className="btn secondary"
                onClick={() => {
                  setRegisterOpen(false);
                  setRegisterErrors({});
                }}
              >
                Cancel
              </button>
            </p>
          </form>
        </>
      ) : (
        <div className="toolbar">
          <button
            type="button"
            className="btn"
            onClick={() => setRegisterOpen(true)}
          >
            Register pack asset
          </button>
          <span className="note">
            Upload a pack blob, register its immutable <code>id@rev</code>, then
            pin + enable it.
          </span>
        </div>
      )}

      <h2 className="section-title">Indexed packs</h2>
      <p className="note" style={{ marginTop: -4, marginBottom: 10 }}>
        Provides shows the handlers, extension ops, and executor engines
        declared by the latest and pinned revs. High-risk capabilities and
        core-op handler bindings require confirmation before pinning.
      </p>
      {rows.length === 0 ? (
        <EmptyState
          title="No packs indexed yet"
          hint="Register an ext.* pack above; only enabled pinned packs are allowed on Agents."
          action={
            <button
              type="button"
              className="btn"
              onClick={() => setRegisterOpen(true)}
            >
              Register the first pack
            </button>
          }
        />
      ) : (
        <div className="table-scroll">
          <table className="fleet">
            <thead>
              <tr>
                <th>Pack</th>
                <th>Provides</th>
                <th>Latest</th>
                <th>Pin rev</th>
                <th>Ships to Agents</th>
                <th>Updated by</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => {
                const capabilities = knownPackCapabilities(row);
                const coreHandlers = knownCoreOpHandlers(row);
                const coreOps = [
                  ...new Set(coreHandlers.map((handler) => handler.op)),
                ];
                const latestProvides =
                  row.latestProvides ??
                  (row.pinnedRev === row.latestRev
                    ? row.pinnedProvides
                    : undefined);
                const showPinned =
                  row.pinnedRev != null && row.pinnedRev !== row.latestRev;
                const rowAssessment = assessmentFor(row);
                const pinBlocked = rowAssessment?.data?.pinAllowed === false;
                return (
                  <tr key={row.packId}>
                    <td>
                      <code>{row.packId}</code>
                      <div className="note" style={{ marginTop: 4 }}>
                        <CopyIdPill value={row.contentHash} head={8} tail={6} />{" "}
                        · {row.format}
                      </div>
                    </td>
                    <td className="provides-cell">
                      <AdmissionBadges assessment={rowAssessment?.data} />
                      {rowAssessment?.status === "loading" ? (
                        <div className="note">Checking admission…</div>
                      ) : null}
                      {rowAssessment?.status === "error" ? (
                        <div className="note" title={rowAssessment.message}>
                          Admission assessment unavailable — the server still
                          enforces the pin gate.
                        </div>
                      ) : null}
                      <RiskBadges capabilities={capabilities} />
                      <PackProvidesSummary
                        provides={latestProvides}
                        rev={row.latestRev}
                        label="Latest"
                        format={row.format}
                      />
                      {showPinned ? (
                        <PackProvidesSummary
                          provides={row.pinnedProvides}
                          rev={row.pinnedRev ?? row.latestRev}
                          label={
                            row.enabled
                              ? "Pinned (ships to Agents)"
                              : "Pinned (disabled)"
                          }
                          format={row.format}
                        />
                      ) : null}
                      {coreOps.length > 0 ? (
                        <div className="banner warn provides-fleet-warn">
                          <strong>Fleet-wide:</strong> supplies{" "}
                          {coreHandlers.length === 1
                            ? "a handler for core op"
                            : "handlers for core ops"}{" "}
                          <code>{coreOps.join(", ")}</code>. Enabling this pack
                          affects every host that grants the handler&apos;s
                          capabilities.
                        </div>
                      ) : null}
                    </td>
                    <td>{row.latestRev}</td>
                    <td>
                      <input
                        id={`pin-rev-${row.packId}`}
                        type="number"
                        min={0}
                        value={revDraft[row.packId] ?? String(row.latestRev)}
                        onChange={(e) =>
                          setRevDraft((d) => ({
                            ...d,
                            [row.packId]: e.target.value,
                          }))
                        }
                        style={{ width: 76 }}
                        aria-label={`pin rev for ${row.packId}`}
                      />
                    </td>
                    <td>
                      {row.pinnedRev != null ? (
                        <span
                          className={`chip ${row.enabled ? "live" : ""}`.trim()}
                          style={{ marginLeft: 0 }}
                        >
                          @{row.pinnedRev} {row.enabled ? "enabled" : "disabled"}
                        </span>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>{row.updatedBy || "—"}</td>
                    <td>
                      <AsyncButton
                        id={`pin-action-${row.packId}`}
                        type="button"
                        className="btn secondary"
                        aria-expanded={pendingPin?.packId === row.packId}
                        aria-controls={
                          pendingPin?.packId === row.packId
                            ? "pin-confirm-panel"
                            : undefined
                        }
                        busy={
                          busyPack?.packId === row.packId &&
                          busyPack.action === "pin"
                        }
                        busyLabel="Pinning…"
                        disabled={
                          pinBlocked ||
                          (busyPack?.packId === row.packId &&
                            busyPack.action !== "pin")
                        }
                        title={
                          pinBlocked
                            ? "No admitted parameter edge — the pin would be refused (no-admitted-edge)."
                            : undefined
                        }
                        onClick={() => onSetPin(row, true)}
                      >
                        Pin + enable
                      </AsyncButton>{" "}
                      {row.enabled ? (
                        <ConfirmButton
                          className="btn secondary"
                          confirmLabel="Confirm disable?"
                          busy={
                            busyPack?.packId === row.packId &&
                            busyPack.action === "disable"
                          }
                          busyLabel="Disabling…"
                          disabled={
                            busyPack?.packId === row.packId &&
                            busyPack.action !== "disable"
                          }
                          onConfirm={() => onSetPin(row, false)}
                        >
                          Disable
                        </ConfirmButton>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
