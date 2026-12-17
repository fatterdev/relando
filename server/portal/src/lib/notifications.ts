import type { Notification } from "./api";
import { formatAgeSeconds, shortId } from "./format";

// O7 notification presentation. The Engine owns the closed kind/severity/
// subject vocabulary (spec §2.8, §10.1); the Portal only maps it to human
// labels, tones and links. An unknown kind from a newer Engine falls back to
// the raw string and a neutral chip: the Portal never invents a notification.
export type NotificationKind = NonNullable<Notification["kind"]>;
export type NotificationSubjectKind = NonNullable<Notification["subjectKind"]>;

type Tone = "" | "warn" | "attn" | "live";

type KindSpec = { label: string; hint: string };

const KINDS: Record<string, KindSpec> = {
  "host.failed": {
    label: "Host failed",
    hint: "A host entered a failed state; review the diagnosis before retrying.",
  },
  "host.stale": {
    label: "Host stale",
    hint: "The last report is older than the staleness threshold.",
  },
  "host.job-stuck": {
    label: "Job stuck",
    hint: "An install job outlived its progress window.",
  },
  "host.progress-stuck": {
    label: "Progress stuck",
    hint: "A running step stopped reporting progress.",
  },
  "host.action-stuck": {
    label: "Action stuck",
    hint: "An operator intent passed its ack or completion window.",
  },
  "host.regressed": {
    label: "Host regressed",
    hint: "A satisfied host moved away from its desired state.",
  },
  "host.retry-exhausted": {
    label: "Retry exhausted",
    hint: "The host used every retry attempt; review the failure first.",
  },
  "agent.silent": {
    label: "Agent silent",
    hint: "The Agent stopped reporting and polling within the expected window.",
  },
  "agent.rolled-back": {
    label: "Self-update rolled back",
    hint: "An Agent self-update reverted to the previous version.",
  },
};

export function notificationKindLabel(kind: string | undefined): string {
  if (!kind) return "Notification";
  return KINDS[kind]?.label ?? kind;
}

export function notificationHint(kind: string | undefined): string {
  if (!kind) return "";
  return KINDS[kind]?.hint ?? "";
}

// notificationTone maps severity to the existing chip tones. Critical is the
// attention tone (red), warning is the warn tone (amber); info stays neutral.
export function notificationTone(severity: string | undefined): Tone {
  switch (severity) {
    case "critical":
      return "attn";
    case "warning":
      return "warn";
    default:
      return "";
  }
}

// notificationSubjectLink is the drill-down the operator expects: a host or an
// Agent points at that host's Diagnosis, a release at the Fleet release filter.
export function notificationSubjectLink(
  subjectKind: string | undefined,
  subjectId: string,
): string {
  if (subjectKind === "release") {
    return `/?releaseId=${encodeURIComponent(subjectId)}`;
  }
  return `/diagnosis?host=${encodeURIComponent(subjectId)}`;
}

export function notificationSubjectLabel(
  subjectKind: string | undefined,
  subjectId: string,
): string {
  switch (subjectKind) {
    case "release":
      return `release ${shortId(subjectId)}`;
    case "agent":
      return `agent on ${shortId(subjectId)}`;
    default:
      return `host ${shortId(subjectId)}`;
  }
}

// notificationAge renders the row time as a compact age. The absolute time is
// kept in the title attribute by the caller.
export function notificationAge(iso: string | undefined): string {
  if (!iso) return "—";
  const at = Date.parse(iso);
  if (!Number.isFinite(at)) return iso ?? "—";
  const seconds = Math.max(0, Math.floor((Date.now() - at) / 1000));
  if (seconds < 60) return "just now";
  return `${formatAgeSeconds(seconds)} ago`;
}
