import type { MeResponse } from "./api";

// Admission state is a closed set (C5/M3). The Portal never invents a state or
// a transition: it renders the server's state and disables an action with the
// server's owner reason.
export const ADMISSION_STATES = [
  "proposed",
  "in_review",
  "admitted",
  "deprecated",
  "retired",
  "rejected",
  "withdrawn",
] as const;

export type AdmissionState = (typeof ADMISSION_STATES)[number];

export function admissionStateOrder(state: string): number {
  const index = ADMISSION_STATES.indexOf(state as AdmissionState);
  return index < 0 ? ADMISSION_STATES.length : index;
}

export function admissionChipClass(state?: string): string {
  switch (state) {
    case "admitted":
      return "chip live";
    case "proposed":
    case "in_review":
    case "deprecated":
      return "chip warn";
    case "retired":
    case "rejected":
    case "withdrawn":
      return "chip attn";
    default:
      return "chip";
  }
}

export function lifecycleChipClass(lifecycle?: string): string {
  switch (lifecycle) {
    case "active":
      return "chip live";
    case "deprecated":
      return "chip warn";
    case "retired":
      return "chip attn";
    default:
      return "chip";
  }
}

export type DecisionGate = { allowed: boolean; reason: string };

// The client-side half of the admission owner gate. The server remains the
// authority: it re-checks the owner and the role on every transition. A seat
// other than catalog-owner is not resolved in v1 (C5 decision 4), so only an
// admin can act on it.
export function canDecideAdmission(
  me: MeResponse | null,
  owner: string,
): DecisionGate {
  if (!me) {
    return { allowed: false, reason: "Sign in to decide" };
  }
  if (me.roles.includes("admin") || me.catalogOwner) {
    return { allowed: true, reason: "" };
  }
  if (owner.startsWith("user:")) {
    const subject = owner.slice("user:".length);
    if (me.subject === subject) {
      return { allowed: true, reason: "" };
    }
    return { allowed: false, reason: `Owner: ${owner}` };
  }
  if (owner.startsWith("seat:")) {
    if (owner !== "seat:catalog-owner") {
      return {
        allowed: false,
        reason: `Seat ${owner} is not resolved in v1 (admin only)`,
      };
    }
    return {
      allowed: false,
      reason: "Owner: seat:catalog-owner (requires the catalog-owner seat or admin)",
    };
  }
  return { allowed: false, reason: `Owner: ${owner || "unset"}` };
}

export type AdmissionActionAvailability = {
  review: boolean;
  admit: boolean;
  reject: boolean;
  requestChanges: boolean;
  withdraw: boolean;
  deprecate: boolean;
  retire: boolean;
};

// Allowed transitions by current state, mirroring internal/admission. A
// proposed contract first moves to in_review; only an in_review contract can be
// admitted. Terminal states have no actions; a retired contract is
// forward-only.
export function admissionActions(state: string): AdmissionActionAvailability {
  switch (state) {
    case "proposed":
      return {
        review: true,
        admit: false,
        reject: true,
        requestChanges: false,
        withdraw: true,
        deprecate: false,
        retire: false,
      };
    case "in_review":
      return {
        review: false,
        admit: true,
        reject: true,
        requestChanges: true,
        withdraw: true,
        deprecate: false,
        retire: false,
      };
    case "admitted":
      return {
        review: false,
        admit: false,
        reject: false,
        requestChanges: false,
        withdraw: false,
        deprecate: true,
        retire: true,
      };
    case "deprecated":
      return {
        review: false,
        admit: false,
        reject: false,
        requestChanges: false,
        withdraw: false,
        deprecate: false,
        retire: true,
      };
    default:
      return {
        review: false,
        admit: false,
        reject: false,
        requestChanges: false,
        withdraw: false,
        deprecate: false,
        retire: false,
      };
  }
}

export function admissionKey(id: string, schemaVersion: number): string {
  return `${id}@${schemaVersion}`;
}

export function ageLabel(iso?: string | null): string {
  if (!iso) return "—";
  const ms = Date.now() - new Date(iso).getTime();
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return `${hours}h`;
  return `${Math.floor(hours / 24)}d`;
}

export function parameterDetailUrl(id: string, schemaVersion?: number): string {
  const qs = new URLSearchParams({ tab: "parameters", parameter: id });
  if (schemaVersion != null) {
    qs.set("schemaVersion", String(schemaVersion));
  }
  return `/publish?${qs.toString()}`;
}

export type ProposedEdge = {
  parameterId: string;
  schemaVersion: number;
  state: string;
};

export function proposedEdgeLabel(edge: ProposedEdge): string {
  return `${edge.parameterId}@${edge.schemaVersion} (${edge.state})`;
}
