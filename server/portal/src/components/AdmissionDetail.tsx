import { useState } from "react";
import {
  ApiError,
  type AdmissionDetail as AdmissionDetailData,
  type AdmissionTransitionRequest,
  type MeResponse,
  type ProviderAdmission,
} from "../lib/api";
import {
  admissionActions,
  ageLabel,
  canDecideAdmission,
} from "../lib/admission";
import { formatLocalTime } from "../lib/format";
import { AdmissionStateChip } from "./AdmissionChips";
import {
  ContractSemantics,
  ContractVersionChip,
} from "./ContractSemantics";
import { CopyIdPill } from "./CopyIdPill";
import { ImpactConfirmPanel } from "./ImpactConfirmPanel";

type TransitionOptions = Partial<
  Pick<AdmissionTransitionRequest, "replacedBy" | "force" | "impactDigest">
>;

type Props = {
  detail: AdmissionDetailData;
  me: MeResponse | null;
  busy: string;
  onTransition: (
    action: AdmissionTransitionRequest["action"],
    opts?: TransitionOptions,
  ) => Promise<void>;
  onProviderTransition: (
    packId: string,
    rev: number,
    action: "admit" | "revoke",
  ) => Promise<void>;
  onClose: () => void;
  onRefresh: () => void;
};

function refList(items: string[] | undefined): string {
  return items && items.length > 0 ? items.join(", ") : "—";
}

function auditOutcome(payload: Record<string, unknown> | undefined): string {
  if (!payload) return "";
  const outcome = typeof payload.outcome === "string" ? payload.outcome : "";
  const reason = typeof payload.reason === "string" ? payload.reason : "";
  return [outcome, reason].filter(Boolean).join(" · ");
}

// The detail is where every transition except the queue's quick Admit lives:
// the contract, its provider edges, the used-by set, and the audit trail. A
// decision button is disabled with the owner reason, never hidden; the server
// re-checks the gate on every call (C5/M5.2, M5.4).
export function AdmissionDetail({
  detail,
  me,
  busy,
  onTransition,
  onProviderTransition,
  onClose,
  onRefresh,
}: Props) {
  const row = detail.admission;
  const actions = admissionActions(row.state);
  const gate = canDecideAdmission(me, row.owner);
  const [replacedBy, setReplacedBy] = useState("");
  const [impact, setImpact] = useState<{
    impact: { entries: string[]; releases: string[]; hosts: string[] };
    digest: string;
  } | null>(null);
  const [revoke, setRevoke] = useState<ProviderAdmission | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fail = (err: unknown) => {
    if (err instanceof ApiError) {
      const code = err.payload?.code ? `${err.payload.code}: ` : "";
      setError(`${code}${err.message}`);
    } else {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const transition = async (
    action: AdmissionTransitionRequest["action"],
    opts?: TransitionOptions,
  ) => {
    setError(null);
    try {
      await onTransition(action, opts);
    } catch (err) {
      fail(err);
    }
  };

  const openRetire = () => {
    setError(null);
    setImpact({
      impact: {
        entries: detail.usedBy.entries ?? [],
        releases: detail.usedBy.releases ?? [],
        hosts: detail.usedBy.hosts ?? [],
      },
      digest: detail.impactDigest,
    });
  };

  const confirmRetire = async () => {
    if (!impact) return;
    setError(null);
    try {
      await onTransition("retire", {
        force: true,
        impactDigest: impact.digest,
      });
      setImpact(null);
    } catch (err) {
      if (err instanceof ApiError && err.payload?.code === "impact-stale") {
        setError(
          "The retirement impact changed since this panel was opened. The detail was refreshed; review the new set and confirm again.",
        );
        setImpact(null);
        onRefresh();
        return;
      }
      fail(err);
    }
  };

  const confirmRevoke = async () => {
    if (!revoke) return;
    setError(null);
    try {
      await onProviderTransition(revoke.packId, revoke.rev, "revoke");
      setRevoke(null);
    } catch (err) {
      fail(err);
    }
  };

  const disabledTitle = gate.allowed ? undefined : gate.reason;
  const actionButton = (
    action: AdmissionTransitionRequest["action"],
    label: string,
    opts?: TransitionOptions,
    id?: string,
  ) => (
    <button
      id={id}
      type="button"
      className="btn secondary"
      disabled={!gate.allowed || busy === action}
      title={disabledTitle}
      onClick={() => void transition(action, opts)}
    >
      {busy === action ? `${label}…` : label}
    </button>
  );

  return (
    <section className="card kv-card admission-detail" aria-label="Admission detail">
      <div className="admission-detail-head">
        <h2 className="section-title" style={{ margin: 0 }}>
          <code>{row.parameterId}</code>@{row.schemaVersion}{" "}
          <AdmissionStateChip state={row.state} />{" "}
          <ContractVersionChip contract={row.contract} />
        </h2>
        <button type="button" className="btn secondary" onClick={onClose}>
          Close
        </button>
      </div>
      <p className="note" style={{ marginTop: 4 }}>
        Owner <code>{row.owner}</code>
        {row.decisionBy ? (
          <>
            {" "}
            · decided by <code>{row.decisionBy}</code>
          </>
        ) : null}{" "}
        · updated {ageLabel(row.updatedAt)} ago
        {gate.reason ? <> · {gate.reason}</> : null}
      </p>
      {error ? (
        <div className="banner error" role="alert">
          {error}
        </div>
      ) : null}

      <dl className="kv">
        <dt>Contract</dt>
        <dd>
          <strong>{row.contract.displayName}</strong>
          {row.contract.description ? (
            <div className="note">{row.contract.description}</div>
          ) : null}
        </dd>
        <dt>Shape</dt>
        <dd>
          <code>{row.contract.type}</code> · {row.contract.scope} ·{" "}
          {row.contract.cardinality} · {row.contract.kind} ·{" "}
          {row.contract.sensitivity} · {row.contract.writeAuthority}
          {row.contract.freshness ? <> · freshness {row.contract.freshness}</> : null}
          {row.contract.endpointKinds?.length ? (
            <> · endpoints {row.contract.endpointKinds.join(", ")}</>
          ) : null}
        </dd>
        <dt>Contract digest</dt>
        <dd>
          <CopyIdPill value={row.contractDigest} head={12} tail={6} />
        </dd>
        {row.proposer ? (
          <>
            <dt>Proposed by</dt>
            <dd>
              {row.proposer}
              {row.proposerKind ? ` (${row.proposerKind})` : ""}
              {row.packId ? ` · pack ${row.packId}@${row.packRev ?? "?"}` : ""}
            </dd>
          </>
        ) : null}
        {row.justification ? (
          <>
            <dt>Justification</dt>
            <dd>{row.justification}</dd>
          </>
        ) : null}
        {row.replacedBy ? (
          <>
            <dt>Replaced by</dt>
            <dd>schemaVersion {row.replacedBy}</dd>
          </>
        ) : null}
        <dt>Used by</dt>
        <dd>
          <div className="admission-usedby">
            <span>
              <strong>entries</strong> {refList(detail.usedBy.entries)}
            </span>
            <span>
              <strong>releases</strong> {refList(detail.usedBy.releases)}
            </span>
            <span>
              <strong>hosts</strong> {refList(detail.usedBy.hosts)}
            </span>
            <span>
              <strong>packs</strong> {refList(detail.usedBy.packs)}
            </span>
          </div>
        </dd>
      </dl>

      <h3 className="section-title">Contract semantics</h3>
      <p className="note" style={{ marginTop: -6 }}>
        The semantic identity the shared validator checks. A v2 unit is a UCUM
        code; a v1 free-text unit is legacy and is never read as UCUM.
      </p>
      <ContractSemantics contract={row.contract} />

      <div className="toolbar admission-actions">
        {actions.review ? actionButton("review", "Send to review") : null}
        {actions.admit ? actionButton("admit", "Admit parameter") : null}
        {actions.requestChanges
          ? actionButton("request_changes", "Request changes")
          : null}
        {actions.reject ? actionButton("reject", "Reject") : null}
        {actions.withdraw ? actionButton("withdraw", "Withdraw") : null}
        {actions.deprecate ? (
          <>
            <input
              type="number"
              min={1}
              value={replacedBy}
              onChange={(event) => setReplacedBy(event.target.value)}
              placeholder="replacement v"
              aria-label="replacement schemaVersion"
              style={{ width: 130 }}
            />
            {actionButton("deprecate", "Deprecate", {
              replacedBy: Number(replacedBy) || undefined,
            })}
          </>
        ) : null}
        {actions.retire ? (
          <button
            id="admission-retire"
            type="button"
            className="btn secondary"
            disabled={!gate.allowed || busy === "retire"}
            title={disabledTitle}
            onClick={openRetire}
          >
            {busy === "retire" ? "Retiring…" : "Retire"}
          </button>
        ) : null}
        {!Object.values(actions).some(Boolean) ? (
          <span className="note">
            No transitions from <code>{row.state}</code>.
          </span>
        ) : null}
        <button type="button" className="btn secondary" onClick={onRefresh}>
          Refresh
        </button>
      </div>

      {impact ? (
        <ImpactConfirmPanel
          title={`Retire ${row.parameterId}@${row.schemaVersion}`}
          confirmLabel="Confirm retire"
          busy={busy === "retire"}
          busyLabel="Retiring…"
          tone="error"
          returnFocusId="admission-retire"
          onConfirm={() => void confirmRetire()}
          onCancel={() => setImpact(null)}
        >
          <p style={{ marginTop: 6 }}>
            Retirement is <strong>forward-only</strong> and fail-closed: the
            contract is removed from the serving document, new plans and probes
            refuse it, and the only recovery is a new{" "}
            <code>schemaVersion</code>. The Engine computed this impact set;
            confirming acknowledges exactly it.
          </p>
          <ul className="plain-list">
            <li>
              <strong>Entries:</strong>{" "}
              {impact.impact.entries.length > 0
                ? impact.impact.entries.join(", ")
                : "none"}
            </li>
            <li>
              <strong>Releases:</strong>{" "}
              {impact.impact.releases.length > 0
                ? impact.impact.releases.join(", ")
                : "none"}
            </li>
            <li>
              <strong>Hosts:</strong>{" "}
              {impact.impact.hosts.length > 0
                ? impact.impact.hosts.join(", ")
                : "none"}
            </li>
            <li>
              <strong>Impact digest:</strong>{" "}
              <code>{impact.digest.slice(0, 16)}…</code>
            </li>
          </ul>
        </ImpactConfirmPanel>
      ) : null}

      <h3 className="section-title">Provider edges</h3>
      {detail.providers.length === 0 ? (
        <p className="note">
          No provider edge has been proposed for this contract. A probe pack
          proposes one when it publishes an unknown <code>provides</code> edge;
          pinning never admits an edge.
        </p>
      ) : (
        <div className="table-scroll">
          <table className="fleet">
            <thead>
              <tr>
                <th>Pack</th>
                <th>State</th>
                <th>Risk</th>
                <th>Capabilities</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {detail.providers.map((provider) => {
                const key = `${provider.packId}@${provider.rev}`;
                const providerBusy = busy.startsWith(`provider:${key}:`);
                return (
                  <tr key={key}>
                    <td>
                      <code>{provider.packId}</code>@{provider.rev}
                      {provider.decisionBy ? (
                        <div className="note">
                          decided by {provider.decisionBy}
                        </div>
                      ) : null}
                    </td>
                    <td>
                      <AdmissionStateChip state={provider.state} />
                    </td>
                    <td>{provider.riskClass || "—"}</td>
                    <td>
                      {provider.capabilities?.length
                        ? provider.capabilities.join(", ")
                        : "—"}
                    </td>
                    <td>
                      {provider.state === "proposed" ? (
                        <button
                          type="button"
                          className="btn secondary"
                          disabled={!gate.allowed || providerBusy}
                          title={disabledTitle}
                          onClick={() =>
                            void onProviderTransition(
                              provider.packId,
                              provider.rev,
                              "admit",
                            ).catch(fail)
                          }
                        >
                          Admit provider
                        </button>
                      ) : provider.state === "admitted" ? (
                        <button
                          id={`provider-revoke-${provider.packId}-${provider.rev}`}
                          type="button"
                          className="btn secondary"
                          disabled={!gate.allowed || providerBusy}
                          title={disabledTitle}
                          onClick={() => setRevoke(provider)}
                        >
                          Revoke provider
                        </button>
                      ) : (
                        <span className="note">
                          {provider.revokeReason || "revoked"}
                        </span>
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
          busy={busy.startsWith(`provider:${revoke.packId}@${revoke.rev}:`)}
          busyLabel="Revoking…"
          tone="error"
          returnFocusId={`provider-revoke-${revoke.packId}-${revoke.rev}`}
          onConfirm={() => void confirmRevoke()}
          onCancel={() => setRevoke(null)}
        >
          <p style={{ marginTop: 6 }}>
            Revocation is a fail-closed security action: the edge is terminal,
            new observations through this provider are rejected, and re-pinning
            cannot resurrect it. An existing lock keeps its digest and remains
            valid (P14); the only way back is a new provider edge or contract
            version.
          </p>
        </ImpactConfirmPanel>
      ) : null}

      <h3 className="section-title">Audit trail</h3>
      {detail.audit.length === 0 ? (
        <p className="note">No audit events yet.</p>
      ) : (
        <div className="table-scroll">
          <table className="fleet">
            <thead>
              <tr>
                <th>At</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {detail.audit.map((event) => (
                <tr key={event.eventId}>
                  <td>{formatLocalTime(event.at)}</td>
                  <td>
                    <code>{event.actor}</code>
                  </td>
                  <td>
                    <code>{event.action}</code>
                  </td>
                  <td>{auditOutcome(event.payload) || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
