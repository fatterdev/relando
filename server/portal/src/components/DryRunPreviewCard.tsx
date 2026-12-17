import { useState } from "react";
import type { DryRunPreview } from "../lib/api";

export function DryRunPreviewCard({
  preview,
  title = "Dry-run fleet impact preview",
  onDismiss,
}: {
  preview: DryRunPreview;
  title?: string;
  onDismiss?: () => void;
}) {
  const [showHosts, setShowHosts] = useState(true);
  const outcomes = preview.sampleHosts ?? [];
  const warnings = preview.warnings ?? [];

  return (
    <div className="preview-card" role="region" aria-label={title}>
      <div className="preview-header">
        <strong>{title}</strong>
        {onDismiss ? (
          <button
            type="button"
            className="btn secondary"
            style={{ marginTop: 0, padding: "3px 9px", fontSize: 12 }}
            onClick={onDismiss}
          >
            Dismiss
          </button>
        ) : null}
      </div>

      {warnings.map((w, i) => (
        <div key={i} className="banner warn" style={{ marginBottom: 10 }}>
          {w}
        </div>
      ))}

      <div className="row" style={{ marginBottom: 10 }}>
        <div className="card">
          <div className="n">{preview.totalHosts}</div>
          <div className="l">Total hosts</div>
        </div>
        <div className="card">
          <div className="n">{preview.matchingNow}</div>
          <div className="l">Would plan now</div>
        </div>
        <div className="card">
          <div className="n">{preview.needsConfirm}</div>
          <div className="l">Require confirm (P14)</div>
        </div>
        <div className="card">
          <div className="n">{preview.alreadySatisfied}</div>
          <div className="l">Already satisfied</div>
        </div>
        <div className="card">
          <div className="n">{preview.blockedByRequires}</div>
          <div className="l">Blocked by requires</div>
        </div>
        <div className="card">
          <div className="n">{preview.policyExcluded}</div>
          <div className="l">Policy fenced</div>
        </div>
      </div>

      {outcomes.length > 0 ? (
        <>
          <button
            type="button"
            className="btn secondary"
            style={{ marginTop: 0, marginBottom: 8, padding: "4px 10px", fontSize: 12 }}
            onClick={() => setShowHosts((v) => !v)}
          >
            {showHosts ? "Hide host sample" : `Show ${outcomes.length} sample host outcomes`}
          </button>
          {showHosts ? (
            <table className="fleet">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Projected outcome</th>
                  <th>Plan steps</th>
                  <th>Confirm</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {outcomes.map((h) => (
                  <tr key={h.hostId}>
                    <td>
                      <code>{h.hostId}</code>
                    </td>
                    <td>
                      <span
                        className={`chip ${
                          h.outcome === "matching" || h.outcome === "satisfied"
                            ? "live"
                            : h.outcome === "blocked" || h.outcome === "policy-excluded"
                              ? "warn"
                              : ""
                        }`.trim()}
                        style={{ marginLeft: 0 }}
                      >
                        {h.outcome}
                      </span>
                    </td>
                    <td>
                      {h.planSteps && h.planSteps.length > 0 ? (
                        <code>{h.planSteps.join(" → ")}</code>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>{h.needsConfirm ? "yes" : "—"}</td>
                    <td>{h.reason || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : null}
        </>
      ) : (
        <p className="note" style={{ marginTop: 4 }}>
          No hosts have reported ObservedState yet — fleet simulation has 0 hosts to evaluate.
        </p>
      )}
    </div>
  );
}
