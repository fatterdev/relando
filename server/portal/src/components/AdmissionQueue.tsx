import type { MeResponse, ParameterAdmission } from "../lib/api";
import {
  admissionKey,
  ageLabel,
  canDecideAdmission,
} from "../lib/admission";
import { AdmissionStateChip } from "./AdmissionChips";
import { EmptyState } from "./EmptyState";

type Props = {
  rows: ParameterAdmission[];
  selectedKey: string | null;
  me: MeResponse | null;
  busyKey: string;
  onSelect: (row: ParameterAdmission) => void;
  onQuickTransition: (
    row: ParameterAdmission,
    action: "review" | "admit",
  ) => void;
};

// The admission queue is the operator's inbox: one row per contract, oldest
// pending first. A proposed contract can start review; an in_review contract
// can be admitted. Every other transition lives in the detail panel where the
// impact and the audit trail are visible. A disabled action always carries the
// owner reason (C5/M5.2).
export function AdmissionQueue({
  rows,
  selectedKey,
  me,
  busyKey,
  onSelect,
  onQuickTransition,
}: Props) {
  if (rows.length === 0) {
    return (
      <EmptyState
        title="No admission records"
        hint="Propose a parameter contract to start the queue. Packs propose their unknown provides edges automatically."
      />
    );
  }
  return (
    <div className="table-scroll">
      <table className="fleet admission-queue">
        <thead>
          <tr>
            <th>Parameter</th>
            <th>State</th>
            <th>Owner</th>
            <th>Proposer</th>
            <th>Updated</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const key = admissionKey(row.parameterId, row.schemaVersion);
            const selected = selectedKey === key;
            const gate = canDecideAdmission(me, row.owner);
            const quickAction =
              row.state === "proposed"
                ? ("review" as const)
                : row.state === "in_review"
                  ? ("admit" as const)
                  : null;
            return (
              <tr key={key} className={selected ? "selected" : undefined}>
                <td>
                  <code>{row.parameterId}</code>@{row.schemaVersion}
                  <div className="note" style={{ marginTop: 2 }}>
                    {row.contract?.displayName || "—"}
                  </div>
                </td>
                <td>
                  <AdmissionStateChip state={row.state} />
                </td>
                <td>
                  <code>{row.owner}</code>
                </td>
                <td>
                  {row.proposer || "—"}
                  {row.proposerKind ? (
                    <div className="note">{row.proposerKind}</div>
                  ) : null}
                </td>
                <td title={row.updatedAt}>{ageLabel(row.updatedAt)}</td>
                <td>
                  <button
                    type="button"
                    className="btn secondary"
                    aria-pressed={selected}
                    onClick={() => onSelect(row)}
                  >
                    Review
                  </button>{" "}
                  {quickAction ? (
                    <button
                      type="button"
                      className="btn secondary"
                      disabled={
                        !gate.allowed ||
                        busyKey === `${key}:${quickAction}`
                      }
                      title={gate.reason || undefined}
                      onClick={() => onQuickTransition(row, quickAction)}
                    >
                      {busyKey === `${key}:${quickAction}`
                        ? quickAction === "review"
                          ? "Starting…"
                          : "Admitting…"
                        : quickAction === "review"
                          ? "Start review"
                          : "Admit"}
                    </button>
                  ) : null}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
