import { useCallback, useEffect, useMemo, useState } from "react";
import { AdmissionStateChip } from "../../components/AdmissionChips";
import { EmptyState } from "../../components/EmptyState";
import { ImpactConfirmPanel } from "../../components/ImpactConfirmPanel";
import { SignInNotice } from "../../components/SignInNotice";
import {
  getAdmission,
  listAdmissions,
  transitionProvider,
  type ProviderAdmission,
} from "../../lib/api";
import { canDecideAdmission } from "../../lib/admission";
import { useAuth } from "../../lib/auth";
import type { PortalSettings } from "../../lib/settings";

type ProviderRow = ProviderAdmission & {
  owner: string;
  parameterState: string;
  displayName: string;
};

const PROVIDER_STATES = ["proposed", "admitted", "revoked"] as const;

export function ProvidersPanel({ settings }: { settings: PortalSettings }) {
  const { me, authenticated } = useAuth();
  const [rows, setRows] = useState<ProviderRow[]>([]);
  const [stateFilter, setStateFilter] = useState<string>("all");
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [busy, setBusy] = useState<string>("");
  const [revoke, setRevoke] = useState<ProviderRow | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(
    async (signal?: AbortSignal) => {
      if (!authenticated) {
        setRows([]);
        setLoading(false);
        return;
      }
      const admissions = await listAdmissions(settings, undefined, signal);
      const details = await Promise.all(
        admissions.map((row) =>
          getAdmission(
            settings,
            row.parameterId,
            row.schemaVersion,
            signal,
          ).catch(() => null),
        ),
      );
      const flat: ProviderRow[] = [];
      for (const detail of details) {
        if (!detail) continue;
        for (const provider of detail.providers) {
          flat.push({
            ...provider,
            owner: detail.admission.owner,
            parameterState: detail.admission.state,
            displayName: detail.admission.contract.displayName,
          });
        }
      }
      flat.sort(
        (a, b) =>
          a.parameterId.localeCompare(b.parameterId) ||
          a.schemaVersion - b.schemaVersion ||
          a.packId.localeCompare(b.packId) ||
          a.rev - b.rev,
      );
      setRows(flat);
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

  const runTransition = async (
    row: ProviderRow,
    action: "admit" | "revoke",
  ) => {
    const key = `${row.parameterId}@${row.schemaVersion}:${row.packId}@${row.rev}:${action}`;
    setBusy(key);
    setError(null);
    setNote(null);
    try {
      const updated = await transitionProvider(
        settings,
        row.parameterId,
        row.schemaVersion,
        row.packId,
        row.rev,
        { action },
      );
      setNote(
        `${action === "admit" ? "Admitted" : "Revoked"} ${row.packId}@${row.rev} for ${row.parameterId}@${row.schemaVersion} → ${updated.state}`,
      );
      setRevoke(null);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy("");
    }
  };

  const filtered = useMemo(
    () =>
      rows.filter(
        (row) => stateFilter === "all" || row.state === stateFilter,
      ),
    [rows, stateFilter],
  );

  if (!authenticated) {
    return <SignInNotice />;
  }

  return (
    <>
      <div className="toolbar" style={{ marginBottom: 10 }}>
        <label htmlFor="provider-state-filter">State</label>
        <select
          id="provider-state-filter"
          value={stateFilter}
          onChange={(event) => setStateFilter(event.target.value)}
        >
          <option value="all">All</option>
          {PROVIDER_STATES.map((state) => (
            <option key={state} value={state}>
              {state}
            </option>
          ))}
        </select>
        <span className="note">
          Every provider edge starts proposed; only an admitted edge is
          selectable, and a revoked edge is terminal.
        </span>
        <button
          type="button"
          className="btn secondary"
          onClick={() => void refresh()}
        >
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

      {loading ? (
        <p className="note">Loading provider edges…</p>
      ) : filtered.length === 0 ? (
        <EmptyState
          title="No provider edges"
          hint="A probe pack proposes a provider edge when it publishes a provides contract; the owner admits it here."
        />
      ) : (
        <div className="table-scroll">
          <table className="fleet">
            <thead>
              <tr>
                <th>Parameter</th>
                <th>Pack</th>
                <th>State</th>
                <th>Risk</th>
                <th>Capabilities</th>
                <th>Owner</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((row) => {
                const key = `${row.parameterId}@${row.schemaVersion}:${row.packId}@${row.rev}`;
                const gate = canDecideAdmission(me, row.owner);
                const rowBusy = busy.startsWith(
                  `${row.parameterId}@${row.schemaVersion}:${row.packId}@${row.rev}:`,
                );
                return (
                  <tr key={key}>
                    <td>
                      <code>{row.parameterId}</code>@{row.schemaVersion}
                      <div className="note" style={{ marginTop: 2 }}>
                        {row.displayName} · contract {row.parameterState}
                      </div>
                    </td>
                    <td>
                      <code>{row.packId}</code>@{row.rev}
                    </td>
                    <td>
                      <AdmissionStateChip state={row.state} />
                    </td>
                    <td>{row.riskClass || "—"}</td>
                    <td>
                      {row.capabilities?.length
                        ? row.capabilities.join(", ")
                        : "—"}
                    </td>
                    <td>
                      <code>{row.owner}</code>
                    </td>
                    <td>
                      {row.state === "proposed" ? (
                        <button
                          type="button"
                          className="btn secondary"
                          disabled={!gate.allowed || rowBusy}
                          title={gate.reason || undefined}
                          onClick={() => void runTransition(row, "admit")}
                        >
                          Admit provider
                        </button>
                      ) : row.state === "admitted" ? (
                        <button
                          id={`provider-tab-revoke-${row.parameterId}-${row.schemaVersion}-${row.packId}-${row.rev}`}
                          type="button"
                          className="btn secondary"
                          disabled={!gate.allowed || rowBusy}
                          title={gate.reason || undefined}
                          onClick={() => setRevoke(row)}
                        >
                          Revoke provider
                        </button>
                      ) : (
                        <span className="note">{row.revokeReason || "revoked"}</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {revoke ? (
        <ImpactConfirmPanel
          title={`Revoke ${revoke.packId}@${revoke.rev}`}
          confirmLabel="Confirm revoke"
          busy={busy.endsWith(":revoke")}
          busyLabel="Revoking…"
          tone="error"
          returnFocusId={`provider-tab-revoke-${revoke.parameterId}-${revoke.schemaVersion}-${revoke.packId}-${revoke.rev}`}
          onConfirm={() => void runTransition(revoke, "revoke")}
          onCancel={() => setRevoke(null)}
        >
          <p style={{ marginTop: 6 }}>
            Revocation is fail-closed and terminal: new observations through{" "}
            <code>{revoke.packId}@${revoke.rev}</code> are rejected, and
            re-pinning cannot resurrect the edge. Existing locks keep their
            digest and remain valid (P14).
          </p>
        </ImpactConfirmPanel>
      ) : null}
    </>
  );
}
