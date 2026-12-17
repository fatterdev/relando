import type { components } from "./api.gen";

// O2 nextaction-v1 presentation. The Engine owns the codes, priorities and
// attention set (spec §5); the Portal only maps the closed enums to human
// labels and tones. An unknown value from a newer Engine falls back to the raw
// string and a neutral chip: the Portal never invents a code or an action.
export type FleetRow = components["schemas"]["FleetRow"];
export type NextActionCode = NonNullable<FleetRow["nextAction"]>;
export type AttentionReason = NonNullable<FleetRow["attentionReasons"]>[number];

type Tone = "" | "warn" | "attn" | "live";

type NextActionSpec = {
  label: string;
  tone: Tone;
  hint: string;
};

const NEXT_ACTIONS: Record<NextActionCode, NextActionSpec> = {
  "review-failure": {
    label: "Review failure",
    tone: "attn",
    hint: "The latest terminal job failed for a step still in the plan.",
  },
  "investigate-stale": {
    label: "Investigate stale",
    tone: "attn",
    hint: "The host is stale or its Agent is not reporting.",
  },
  "confirm-plan": {
    label: "Confirm plan",
    tone: "warn",
    hint: "The plan is gated by P14 and needs an operator confirmation.",
  },
  "collect-inputs": {
    label: "Collect inputs",
    tone: "",
    hint: "The read-only collection phase is waiting for fresh observations.",
  },
  "fix-eligibility": {
    label: "Fix eligibility",
    tone: "attn",
    hint: "A blocking eligibility reason prevents the host from planning.",
  },
  "review-policy": {
    label: "Review policy",
    tone: "warn",
    hint: "The release policy limits this host's progress.",
  },
  "wait-agent": {
    label: "Wait for agent",
    tone: "live",
    hint: "An active job or a confirmed plan is waiting on the Agent.",
  },
  none: {
    label: "No action",
    tone: "",
    hint: "The Engine projects no operator action for this host.",
  },
};

const ATTENTION: Record<AttentionReason, { label: string; tone: Tone; hint: string }> = {
  stale: { label: "stale", tone: "attn", hint: "The last report is older than the staleness threshold." },
  jobStuck: { label: "job stuck", tone: "warn", hint: "The oldest non-terminal job outlived its window." },
  progressStuck: { label: "progress stuck", tone: "warn", hint: "A job has not reported step progress in time." },
  actionStuck: { label: "action stuck", tone: "attn", hint: "An operator intent is past its ack/completion window." },
  failed: { label: "failed", tone: "attn", hint: "The latest terminal job failed." },
  ineligible: { label: "ineligible", tone: "attn", hint: "A blocking eligibility reason." },
  collecting: { label: "collecting", tone: "", hint: "The read-only collection phase is active." },
  policy: { label: "policy", tone: "warn", hint: "A release policy limit applies." },
  openAction: { label: "open action", tone: "live", hint: "An operator intent is open or acknowledged." },
  unknown: { label: "unknown", tone: "warn", hint: "A decision fact is missing or unrecognized (fail-closed)." },
};

export function nextActionLabel(code: string | undefined): string {
  if (!code) return "No action";
  return NEXT_ACTIONS[code as NextActionCode]?.label ?? code;
}

export function nextActionTone(code: string | undefined): Tone {
  if (!code) return "";
  return NEXT_ACTIONS[code as NextActionCode]?.tone ?? "";
}

export function nextActionHint(code: string | undefined): string {
  if (!code) return NEXT_ACTIONS.none.hint;
  return NEXT_ACTIONS[code as NextActionCode]?.hint ?? "";
}

export function attentionLabel(reason: string): string {
  return ATTENTION[reason as AttentionReason]?.label ?? reason;
}

export function attentionTone(reason: string): Tone {
  return ATTENTION[reason as AttentionReason]?.tone ?? "";
}

export function attentionHint(reason: string): string {
  return ATTENTION[reason as AttentionReason]?.hint ?? reason;
}

// isQueueHost is the Queue membership predicate: a host with an Engine-projected
// action. An old Engine row omits nextAction and is not queued (additive).
export function isQueueHost(host: FleetRow): boolean {
  return (host.nextAction ?? "none") !== "none";
}

function timeValue(iso: string | undefined): number {
  if (!iso) return 0;
  const at = Date.parse(iso);
  return Number.isFinite(at) ? at : 0;
}

// compareQueueHosts is the binding Queue order: priority desc, then the time the
// action was entered asc (older first), then hostId for determinism.
export function compareQueueHosts(a: FleetRow, b: FleetRow): number {
  const priority = (b.nextActionPriority ?? 0) - (a.nextActionPriority ?? 0);
  if (priority !== 0) return priority;
  const since = timeValue(a.nextActionSince) - timeValue(b.nextActionSince);
  if (since !== 0) return since;
  return a.hostId.localeCompare(b.hostId);
}
