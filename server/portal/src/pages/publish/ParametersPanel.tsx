import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { LifecycleChip } from "../../components/AdmissionChips";
import { AdmissionDetail } from "../../components/AdmissionDetail";
import { AdmissionQueue } from "../../components/AdmissionQueue";
import {
  ContractSemantics,
  ContractVersionChip,
  contractConstraintCount,
} from "../../components/ContractSemantics";
import { EmptyState } from "../../components/EmptyState";
import { ProposeParameterForm } from "../../components/ProposeParameterForm";
import { SignInNotice } from "../../components/SignInNotice";
import {
  fetchParameters,
  getAdmission,
  listAdmissions,
  transitionAdmission,
  transitionProvider,
  type AdmissionDetail as AdmissionDetailData,
  type AdmissionTransitionRequest,
  type ParameterAdmission,
  type ParameterCatalog,
} from "../../lib/api";
import {
  ADMISSION_STATES,
  admissionKey,
  admissionStateOrder,
} from "../../lib/admission";
import { useAuth } from "../../lib/auth";
import type { PortalSettings } from "../../lib/settings";

type TransitionOptions = Partial<
  Pick<AdmissionTransitionRequest, "replacedBy" | "force" | "impactDigest">
>;

function actionLabel(action: AdmissionTransitionRequest["action"]): string {
  switch (action) {
    case "review":
      return "Sent to review";
    case "request_changes":
      return "Requested changes on";
    case "admit":
      return "Admitted";
    case "reject":
      return "Rejected";
    case "withdraw":
      return "Withdrew";
    case "deprecate":
      return "Deprecated";
    case "retire":
      return "Retired";
    default:
      return action;
  }
}

export function ParametersPanel({ settings }: { settings: PortalSettings }) {
  const { me, authenticated } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const [rows, setRows] = useState<ParameterAdmission[]>([]);
  const [catalog, setCatalog] = useState<ParameterCatalog | null>(null);
  const [detail, setDetail] = useState<AdmissionDetailData | null>(null);
  const [stateFilter, setStateFilter] = useState<string>("all");
  const [busy, setBusy] = useState<string>("");
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [proposalOpen, setProposalOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [reloadToken, setReloadToken] = useState(0);

  const selectedParameter = searchParams.get("parameter") ?? "";
  const selectedVersion = Number(searchParams.get("schemaVersion") ?? "");
  const selectedKey =
    selectedParameter && Number.isInteger(selectedVersion) && selectedVersion > 0
      ? admissionKey(selectedParameter, selectedVersion)
      : null;

  const refresh = useCallback(
    async (signal?: AbortSignal) => {
      if (!authenticated) {
        setRows([]);
        setCatalog(null);
        setLoading(false);
        return;
      }
      const [nextRows, nextCatalog] = await Promise.all([
        listAdmissions(settings, undefined, signal),
        fetchParameters(settings, signal).catch(() => null),
      ]);
      setRows(nextRows);
      setCatalog(nextCatalog);
      setLoading(false);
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
        if (!ac.signal.aborted) {
          setError(err instanceof Error ? err.message : String(err));
          setLoading(false);
        }
      }
    })();
    return () => ac.abort();
  }, [refresh]);

  useEffect(() => {
    if (!selectedParameter || !selectedKey) {
      setDetail(null);
      return;
    }
    const ac = new AbortController();
    setDetail(null);
    void (async () => {
      try {
        const next = await getAdmission(
          settings,
          selectedParameter,
          selectedVersion,
          ac.signal,
        );
        if (!ac.signal.aborted) setDetail(next);
      } catch (err) {
        if (!ac.signal.aborted) {
          setError(err instanceof Error ? err.message : String(err));
        }
      }
    })();
    return () => ac.abort();
  }, [selectedParameter, selectedKey, selectedVersion, settings, reloadToken]);

  const select = (row: ParameterAdmission) => {
    const next = new URLSearchParams(searchParams);
    next.set("tab", "parameters");
    next.set("parameter", row.parameterId);
    next.set("schemaVersion", String(row.schemaVersion));
    setSearchParams(next);
  };

  const closeDetail = () => {
    const next = new URLSearchParams(searchParams);
    next.delete("parameter");
    next.delete("schemaVersion");
    setSearchParams(next);
  };

  const reload = async () => {
    setReloadToken((token) => token + 1);
    await refresh();
  };

  const runTransition = async (
    action: AdmissionTransitionRequest["action"],
    opts?: TransitionOptions,
  ) => {
    if (!detail) return;
    const row = detail.admission;
    const key = admissionKey(row.parameterId, row.schemaVersion);
    setBusy(action);
    setError(null);
    setNote(null);
    try {
      const result = await transitionAdmission(
        settings,
        row.parameterId,
        row.schemaVersion,
        { action, ...opts },
      );
      setNote(
        `${actionLabel(action)} ${key} → ${result.admission.state}` +
          (result.revisionChanged
            ? ` · catalog revision ${result.revision.digest.slice(0, 12)}…`
            : ""),
      );
      setReloadToken((token) => token + 1);
      await refresh();
    } finally {
      setBusy("");
    }
  };

  const quickTransition = async (
    row: ParameterAdmission,
    action: "review" | "admit",
  ) => {
    const key = admissionKey(row.parameterId, row.schemaVersion);
    setBusy(`${key}:${action}`);
    setError(null);
    setNote(null);
    try {
      const result = await transitionAdmission(
        settings,
        row.parameterId,
        row.schemaVersion,
        { action },
      );
      setNote(
        `${actionLabel(action)} ${key} → ${result.admission.state}` +
          (result.revisionChanged
            ? ` · catalog revision ${result.revision.digest.slice(0, 12)}…`
            : ""),
      );
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy("");
    }
  };

  const runProvider = async (
    packId: string,
    rev: number,
    action: "admit" | "revoke",
  ) => {
    if (!detail) return;
    const row = detail.admission;
    setBusy(`provider:${packId}@${rev}:${action}`);
    setError(null);
    setNote(null);
    try {
      const updated = await transitionProvider(
        settings,
        row.parameterId,
        row.schemaVersion,
        packId,
        rev,
        { action },
      );
      setNote(
        `${action === "admit" ? "Admitted" : "Revoked"} provider ${packId}@${rev} for ${row.parameterId}@${row.schemaVersion} → ${updated.state}`,
      );
      setReloadToken((token) => token + 1);
      await refresh();
    } finally {
      setBusy("");
    }
  };

  const filteredRows = useMemo(() => {
    return rows
      .filter((row) => stateFilter === "all" || row.state === stateFilter)
      .sort(
        (a, b) =>
          admissionStateOrder(a.state) - admissionStateOrder(b.state) ||
          a.updatedAt.localeCompare(b.updatedAt),
      );
  }, [rows, stateFilter]);

  const pendingCount = rows.filter(
    (row) => row.state === "proposed" || row.state === "in_review",
  ).length;
  const admittedCount = rows.filter((row) => row.state === "admitted").length;

  // The serving catalog carries both contract generations: the active v2
  // contracts and the deprecated v1 twins that existing locks still resolve.
  // The v1 twin does not expose replacedBy through the API, so the active
  // version of the same id is the replacement shown in the row.
  const activeContractVersions = useMemo(() => {
    const versions = new Map<string, number>();
    for (const parameter of catalog?.parameters ?? []) {
      if (parameter.lifecycle === "active") {
        versions.set(parameter.id, parameter.schemaVersion);
      }
    }
    return versions;
  }, [catalog]);
  const activeContractCount =
    catalog?.parameters.filter((parameter) => parameter.lifecycle === "active")
      .length ?? 0;
  const deprecatedContractCount =
    catalog?.parameters.filter(
      (parameter) => parameter.lifecycle === "deprecated",
    ).length ?? 0;

  if (!authenticated) {
    return <SignInNotice />;
  }

  return (
    <>
      <div className="toolbar" style={{ marginBottom: 10 }}>
        <button
          type="button"
          className="btn"
          onClick={() => setProposalOpen((open) => !open)}
          aria-expanded={proposalOpen}
        >
          {proposalOpen ? "Close proposal form" : "Propose parameter"}
        </button>
        <label htmlFor="admission-state-filter">State</label>
        <select
          id="admission-state-filter"
          value={stateFilter}
          onChange={(event) => setStateFilter(event.target.value)}
        >
          <option value="all">All</option>
          {ADMISSION_STATES.map((state) => (
            <option key={state} value={state}>
              {state}
            </option>
          ))}
        </select>
        <span className="note">
          {pendingCount} awaiting decision · {admittedCount} admitted
        </span>
        <button type="button" className="btn secondary" onClick={() => void reload()}>
          Refresh
        </button>
      </div>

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

      {proposalOpen ? (
        <ProposeParameterForm
          settings={settings}
          onCancel={() => setProposalOpen(false)}
          onProposed={(row) => {
            setProposalOpen(false);
            setNote(
              `Proposed ${row.parameterId}@${row.schemaVersion} — the owner can now review it.`,
            );
            select(row);
            void refresh();
          }}
        />
      ) : null}

      {detail ? (
        <AdmissionDetail
          detail={detail}
          me={me}
          busy={busy}
          onTransition={runTransition}
          onProviderTransition={runProvider}
          onClose={closeDetail}
          onRefresh={() => void reload()}
        />
      ) : null}

      <h2 className="section-title">Admission queue</h2>
      <p className="note" style={{ marginTop: -4, marginBottom: 10 }}>
        Packs propose; the catalog owner admits. Every decision is audited with
        the authenticated actor, and a refusal names the owner. Execution stays
        gated by <code>planDigest</code> + <code>supplyLockDigest</code> (P14):
        admission only decides which contracts may be resolved.
      </p>
      {loading ? (
        <p className="note">Loading admission queue…</p>
      ) : (
        <AdmissionQueue
          rows={filteredRows}
          selectedKey={selectedKey}
          me={me}
          busyKey={busy}
          onSelect={select}
          onQuickTransition={(row, action) =>
            void quickTransition(row, action)
          }
        />
      )}

      <details className="advanced" style={{ marginTop: 18 }}>
        <summary>
          Serving catalog — revision {catalog?.revision.slice(0, 12) ?? "…"}
        </summary>
        {catalog ? (
          <>
            <div className="identity-strip" style={{ marginTop: 8 }}>
              <span className="chip">vocabulary {catalog.vocabularyVersion.slice(0, 12)}</span>
              <span className="chip">revision {catalog.revision.slice(0, 12)}</span>
              <span className={`chip ${catalog.source === "control-plane" ? "live" : ""}`.trim()}>
                {catalog.source}
              </span>
              <span className="chip">floor {catalog.floorVersion.slice(0, 12)}</span>
            </div>
            {catalog.parameters.length === 0 ? (
              <EmptyState title="No catalogued parameters" />
            ) : (
              <>
                <p className="note" style={{ marginTop: -4, marginBottom: 10 }}>
                  {catalog.parameters.length} contracts: {activeContractCount}{" "}
                  active, {deprecatedContractCount} deprecated. The deprecated
                  v1 twins stay resolvable for locks that pin them; expand a
                  contract for its unit, constraints, concept refs and examples.
                  A v2 unit is a UCUM code; a v1 free-text unit is legacy and is
                  never read as UCUM.
                </p>
                <div className="table-scroll">
                  <table className="fleet contract-table">
                    <thead>
                      <tr>
                        <th>Parameter</th>
                        <th>Type</th>
                        <th>Scope</th>
                        <th>Lifecycle</th>
                        <th>Contract</th>
                      </tr>
                    </thead>
                    <tbody>
                      {catalog.parameters.map((parameter) => {
                        const key = `${parameter.id}@${parameter.schemaVersion}`;
                        const replacedBy =
                          parameter.lifecycle === "deprecated"
                            ? activeContractVersions.get(parameter.id)
                            : undefined;
                        const constraintCount = contractConstraintCount(
                          parameter.constraints,
                        );
                        return (
                          <tr key={key}>
                            <td>
                              <code>{parameter.id}</code>@{parameter.schemaVersion}
                              <div className="note" style={{ marginTop: 2 }}>
                                {parameter.displayName}
                              </div>
                            </td>
                            <td>{parameter.type}</td>
                            <td>
                              {parameter.scope}
                              {parameter.endpointKinds?.length ? (
                                <div className="note">
                                  {parameter.endpointKinds.join(", ")}
                                </div>
                              ) : null}
                            </td>
                            <td>
                              <LifecycleChip lifecycle={parameter.lifecycle} />
                              {replacedBy ? (
                                <div className="note" style={{ marginTop: 2 }}>
                                  replaced by v{replacedBy}
                                </div>
                              ) : null}
                            </td>
                            <td>
                              <div
                                className="admission-chips"
                                style={{ marginTop: 0 }}
                              >
                                <ContractVersionChip contract={parameter} />
                              </div>
                              <details className="contract-details">
                                <summary>
                                  Contract semantics
                                  {constraintCount > 0
                                    ? ` · ${constraintCount} constraint${
                                        constraintCount === 1 ? "" : "s"
                                      }`
                                    : ""}
                                </summary>
                                <ContractSemantics
                                  contract={parameter}
                                  replacedBy={replacedBy}
                                  showGovernance
                                />
                              </details>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </>
            )}
            <h3 className="section-title">Legacy compatibility dims</h3>
            <p className="note">
              These dims remain accepted during the D10 bridge window. New
              authoring must use catalogued parameters.
            </p>
            <p>
              {catalog.legacyDims.map((dim) => (
                <code key={dim} className="chip" style={{ marginRight: 6 }}>
                  {dim}
                </code>
              ))}
            </p>
          </>
        ) : (
          <p className="note">Catalog unavailable.</p>
        )}
      </details>
    </>
  );
}
