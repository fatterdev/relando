import {
  Fragment,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ArtifactDropzone } from "../components/ArtifactDropzone";
import { AsyncButton } from "../components/AsyncButton";
import { ConfirmButton } from "../components/ConfirmButton";
import { CopyIdPill } from "../components/CopyIdPill";
import { DryRunPreviewCard } from "../components/DryRunPreviewCard";
import { EmptyState } from "../components/EmptyState";
import { Field } from "../components/Field";
import { SignInNotice } from "../components/SignInNotice";
import {
  WhenDocBuilder,
  docToTree,
  newPredicateTree,
  parseScalarValue,
  treeIsEmpty,
  treeToDoc,
  treeValidationError,
  type PredicateNode,
  type WhenMode,
} from "../components/WhenDocBuilder";
import {
  closeRelease,
  createRelease,
  disableCatalogEntry,
  fetchReleaseDetail,
  fetchReleasePacing,
  listCatalog,
  listReleases,
  patchReleasePolicy,
  previewCatalogEntry,
  previewRelease,
  publishCatalog,
  type CatalogEntry,
  type CatalogEntryPublish,
  type DryRunPreview,
  type ReleaseCreate,
  type ReleaseDetail,
  type ReleasePacingGauge,
  type ReleaseSummary,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatLocalTime } from "../lib/format";
import {
  SETTINGS_CHANGED_EVENT,
  loadSettings,
  type PortalSettings,
} from "../lib/settings";
import { useExecutorSuggestions, useParameterSuggestions } from "../lib/useSuggestions";
import { ParametersPanel } from "./publish/ParametersPanel";
import { ProvidersPanel } from "./publish/ProvidersPanel";

type StartMode = NonNullable<CatalogEntry["startMode"]>;
type OfferMode = NonNullable<CatalogEntry["offerMode"]>;
type AdvanceRow = { dim: string; value: string };

const START_MODE_OPTIONS: { value: StartMode; label: string }[] = [
  { value: "unattended", label: "Apply automatically (unattended)" },
  { value: "unattended_after_confirm", label: "Confirm plan once, then automatic (P14)" },
  { value: "interactive", label: "Confirm plan & interactive host session (P14)" },
];

const OFFER_MODE_OPTIONS: { value: OfferMode; label: string }[] = [
  { value: "always", label: "Always offer to eligible hosts (always)" },
  { value: "when_required", label: "Only when required by Release or requires (when_required)" },
  { value: "campaign_only", label: "Campaign only alias (campaign_only)" },
];

const START_MODE_SHORT: Record<StartMode, string> = {
  interactive: "Confirm + interactive",
  unattended: "Automatic",
  unattended_after_confirm: "Confirm once",
};

type CatalogRow = CatalogEntry & { publishedBy?: string | null };

function isDocEmpty(doc: unknown, root = true): boolean {
  if (doc == null) return true;
  if (typeof doc !== "object" || Array.isArray(doc)) return false;
  const obj = doc as Record<string, unknown>;
  const keys = Object.keys(obj);
  if (keys.length === 0) return true;
  if (keys.length === 1 && "not" in obj) return false;
  if (!keys.every((k) => k === "all" || k === "any")) return false;
  // A nested empty ANY is an unconditional false, not an empty constraint.
  if (!root && keys.length === 1 && Array.isArray(obj.any) && obj.any.length === 0) {
    return false;
  }
  const all = Array.isArray(obj.all) ? obj.all : [];
  const any = Array.isArray(obj.any) ? obj.any : [];
  return (
    all.every((child) => isDocEmpty(child, false)) &&
    any.every((child) => isDocEmpty(child, false))
  );
}

function policyLines(policy: unknown): string[] | null {
  if (!policy || typeof policy !== "object") return null;
  const p = policy as {
    canaryPercent?: unknown;
    fleetCap?: unknown;
    maxStartsPerDay?: unknown;
    maxStartsPerHour?: unknown;
    cooldownSeconds?: unknown;
    retryBackoffSeconds?: unknown;
    maxAttempts?: unknown;
  };
  const lines: string[] = [];
  if (typeof p.canaryPercent === "number") {
    lines.push(`Canary ${p.canaryPercent}% of eligible hosts`);
  }
  if (typeof p.fleetCap === "number") {
    lines.push(
      p.fleetCap > 0
        ? `Wave cap ${p.fleetCap} concurrent host(s) (deterministic sha256 order)`
        : "Wave cap unlimited (0)",
    );
  }
  if (typeof p.maxStartsPerDay === "number") {
    lines.push(
      p.maxStartsPerDay > 0
        ? `Start budget ${p.maxStartsPerDay} first start(s) per UTC day`
        : "Start budget unlimited per day (0)",
    );
  }
  if (typeof p.maxStartsPerHour === "number") {
    lines.push(
      p.maxStartsPerHour > 0
        ? `${p.maxStartsPerHour} first start(s) per trailing 60 minutes`
        : "Hourly start budget unlimited (0)",
    );
  }
  if (typeof p.retryBackoffSeconds === "number") {
    lines.push(
      p.retryBackoffSeconds > 0
        ? `Retry backoff ${p.retryBackoffSeconds}s after a failed attempt`
        : "Retry backoff immediate (0s)",
    );
  }
  if (typeof p.maxAttempts === "number") {
    lines.push(`Retry attempts ${p.maxAttempts} before retry-exhausted`);
  }
  if (typeof p.cooldownSeconds === "number" && p.cooldownSeconds > 0) {
    lines.push(`Cooldown ${p.cooldownSeconds}s (validated; v1 uses retry backoff)`);
  }
  return lines.length > 0 ? lines : null;
}

type PolicyDraft = {
  canaryPercent: string;
  fleetCap: string;
  maxStartsPerDay: string;
  maxStartsPerHour: string;
  cooldownSeconds: string;
  retryBackoffSeconds: string;
  maxAttempts: string;
  busy?: boolean;
};

type PolicyFieldErrors = Record<string, string>;

// parsePolicyDraft validates the O4 fields with the same ranges as
// internal/policy. Returns the numeric policyDoc plus per-field messages so the
// editor can point at the offending input instead of a generic banner.
function parsePolicyDraft(draft: PolicyDraft): {
  policy?: {
    canaryPercent: number;
    fleetCap: number;
    maxStartsPerDay: number;
    maxStartsPerHour: number;
    cooldownSeconds: number;
    retryBackoffSeconds: number;
    maxAttempts: number;
  };
  errors: PolicyFieldErrors;
} {
  const errors: PolicyFieldErrors = {};
  const int = (key: keyof PolicyDraft, min: number, max: number, label: string) => {
    const raw = draft[key];
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min || n > max) {
      errors[key] = `${label} must be an integer between ${min} and ${max}.`;
      return 0;
    }
    return n;
  };
  const canaryPercent = int("canaryPercent", 1, 100, "Canary %");
  const fleetCap = int("fleetCap", 0, 1000000, "Wave cap");
  const maxStartsPerDay = int("maxStartsPerDay", 0, 100000, "Daily start cap");
  const maxStartsPerHour = int("maxStartsPerHour", 0, 100000, "Hourly start cap");
  const cooldownSeconds = int("cooldownSeconds", 0, 86400, "Cooldown");
  const retryBackoffSeconds = int("retryBackoffSeconds", 0, 86400, "Retry backoff");
  const maxAttempts = int("maxAttempts", 1, 20, "Max attempts");
  if (Object.keys(errors).length > 0) return { errors };
  return {
    policy: {
      canaryPercent,
      fleetCap,
      maxStartsPerDay,
      maxStartsPerHour,
      cooldownSeconds,
      retryBackoffSeconds,
      maxAttempts,
    },
    errors,
  };
}

function advanceRowsToDoc(
  rows: AdvanceRow[],
  rebootPending: boolean,
): Record<string, unknown> | undefined {
  const out: Record<string, unknown> = {};
  for (const r of rows) {
    const dim = r.dim.trim();
    const val = r.value.trim();
    if (!dim || !val) continue;
    out[dim] = parseScalarValue(val);
  }
  if (rebootPending) {
    out.rebootPending = true;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function parseAdvanceDocToRows(doc: unknown): {
  rows: AdvanceRow[];
  rebootPending: boolean;
} {
  if (!doc || typeof doc !== "object") {
    return { rows: [{ dim: "", value: "" }], rebootPending: false };
  }
  const rows: AdvanceRow[] = [];
  let rebootPending = false;
  for (const [k, v] of Object.entries(doc as Record<string, unknown>)) {
    if (k === "rebootPending") {
      rebootPending = v === true || v === "true";
      continue;
    }
    rows.push({
      dim: k,
      value:
        typeof v === "string" || typeof v === "number" || typeof v === "boolean"
          ? String(v)
          : JSON.stringify(v),
    });
  }
  if (rows.length === 0) {
    rows.push({ dim: "", value: "" });
  }
  return { rows, rebootPending };
}

export function PublishPage() {
  const { actor, authMode, authenticated } = useAuth();
  const [searchParams] = useSearchParams();
  const rawTab = searchParams.get("tab");
  const tab =
    rawTab === "releases"
      ? "releases"
      : rawTab === "parameters"
        ? "parameters"
        : rawTab === "providers"
          ? "providers"
          : "catalog";
  const entryParam = searchParams.get("entry");

  const [settings, setSettings] = useState<PortalSettings>(() => loadSettings());
  const [entries, setEntries] = useState<CatalogRow[]>([]);
  const [includeDisabled, setIncludeDisabled] = useState(false);
  const [releases, setReleases] = useState<ReleaseSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [expandedEntry, setExpandedEntry] = useState<string | null>(null);
  const [expandedGroupHistory, setExpandedGroupHistory] = useState<Record<string, boolean>>({});
  const appliedEntryParamRef = useRef<string | null>(null);

  // Catalog form state
  const [entryFormOpen, setEntryFormOpen] = useState(false);
  const [entryId, setEntryId] = useState("");
  const [rev, setRev] = useState("1");
  const [family, setFamily] = useState("");
  const [offerMode, setOfferMode] = useState<OfferMode>("always");
  const [startMode, setStartMode] = useState<StartMode>("unattended");
  const [priority, setPriority] = useState("10");
  const [executorId, setExecutorId] = useState("exec.statement_batch");
  const [executorRev, setExecutorRev] = useState("1");
  const [artifactUri, setArtifactUri] = useState("");
  const [contentHash, setContentHash] = useState("");

  const [whenMode, setWhenMode] = useState<WhenMode>("builder");
  const [whenTree, setWhenTree] = useState<PredicateNode>(() => newPredicateTree());
  const [whenJsonText, setWhenJsonText] = useState('{\n  "all": []\n}');
  const [confirmUnconditionalWhen, setConfirmUnconditionalWhen] = useState(false);

  const [advMode, setAdvMode] = useState<"builder" | "json">("builder");
  const [advRows, setAdvRows] = useState<AdvanceRow[]>([{ dim: "", value: "" }]);
  const [advReboot, setAdvReboot] = useState(false);
  const [advJsonText, setAdvJsonText] = useState("{}");

  const [requiresJsonText, setRequiresJsonText] = useState("");
  const [replacesCsv, setReplacesCsv] = useState("");
  const [paramsJsonText, setParamsJsonText] = useState("");

  const [publishErrors, setPublishErrors] = useState<Record<string, string>>({});
  const [publishing, setPublishing] = useState(false);
  const [previewingEntry, setPreviewingEntry] = useState(false);
  const [entryPreview, setEntryPreview] = useState<DryRunPreview | null>(null);
  const [disablingKey, setDisablingKey] = useState<string>("");

  // Release form state
  const [releaseFormOpen, setReleaseFormOpen] = useState(false);
  const [releaseLabel, setReleaseLabel] = useState("");
  const [selectedEntryIds, setSelectedEntryIds] = useState<string[]>([]);
  const [usePredicateReq, setUsePredicateReq] = useState(false);
  const [relPredMode, setRelPredMode] = useState<WhenMode>("builder");
  const [relPredTree, setRelPredTree] = useState<PredicateNode>(() =>
    newPredicateTree("gte"),
  );
  const [relPredJsonText, setRelPredJsonText] = useState('{\n  "all": []\n}');
  const [canaryPercent, setCanaryPercent] = useState("100");
  const [fleetCap, setFleetCap] = useState("0");
  const [maxStartsPerDay, setMaxStartsPerDay] = useState("0");
  const [maxStartsPerHour, setMaxStartsPerHour] = useState("0");
  const [cooldownSeconds, setCooldownSeconds] = useState("0");
  const [retryBackoffSeconds, setRetryBackoffSeconds] = useState("900");
  const [maxAttempts, setMaxAttempts] = useState("5");
  const [releaseErrors, setReleaseErrors] = useState<Record<string, string>>({});
  const [opening, setOpening] = useState(false);
  const [previewingRel, setPreviewingRel] = useState(false);
  const [relPreview, setRelPreview] = useState<DryRunPreview | null>(null);

  const [closingId, setClosingId] = useState("");
  const [expandedRelease, setExpandedRelease] = useState<string | null>(null);
  const [releaseDetails, setReleaseDetails] = useState<
    Record<
      string,
      { status: "loading" | "ok" | "error"; detail?: ReleaseDetail; message?: string }
    >
  >({});
  const [policyEditDrafts, setPolicyEditDrafts] = useState<
    Record<string, PolicyDraft>
  >({});
  const [releasePacing, setReleasePacing] = useState<
    Record<
      string,
      { status: "loading" | "ok" | "error"; gauge?: ReleasePacingGauge; message?: string }
    >
  >({});

  const executors = useExecutorSuggestions(settings);
  const dimSuggestions = useParameterSuggestions(settings);

  useEffect(() => {
    const refresh = () => setSettings(loadSettings());
    window.addEventListener(SETTINGS_CHANGED_EVENT, refresh);
    window.addEventListener("storage", refresh);
    return () => {
      window.removeEventListener(SETTINGS_CHANGED_EVENT, refresh);
      window.removeEventListener("storage", refresh);
    };
  }, []);

  const refreshCatalog = useCallback(
    async (signal?: AbortSignal) => {
      if (!authenticated) {
        setEntries([]);
        return;
      }
      const rows = await listCatalog(settings, signal, { includeDisabled });
      setEntries(rows);
    },
    [settings, includeDisabled, authenticated],
  );

  const refreshReleases = useCallback(
    async (signal?: AbortSignal) => {
      if (!authenticated) {
        setReleases([]);
        return;
      }
      const rows = await listReleases(settings, signal);
      setReleases(rows);
    },
    [settings, authenticated],
  );

  useEffect(() => {
    const ac = new AbortController();
    setError(null);
    void (async () => {
      try {
        await Promise.all([refreshCatalog(ac.signal), refreshReleases(ac.signal)]);
      } catch (err) {
        if (ac.signal.aborted) return;
        setError(err instanceof Error ? err.message : String(err));
      }
    })();
    return () => ac.abort();
  }, [refreshCatalog, refreshReleases]);

  useEffect(() => {
    if (!entryParam) {
      appliedEntryParamRef.current = null;
      return;
    }
    if (tab !== "releases") return;
    if (appliedEntryParamRef.current === entryParam) return;
    if (!entries.some((row) => row.entryId === entryParam && !row.isDisabled)) return;
    appliedEntryParamRef.current = entryParam;
    setReleaseFormOpen(true);
    setSelectedEntryIds((prev) =>
      prev.includes(entryParam) ? prev : [...prev, entryParam],
    );
  }, [entryParam, tab, entries]);

  // Group revisions by entryId (latest rev first)
  const groupedEntries = useMemo(() => {
    const byId = new Map<string, CatalogRow[]>();
    for (const row of entries) {
      const list = byId.get(row.entryId) ?? [];
      list.push(row);
      byId.set(row.entryId, list);
    }
    const groups: { entryId: string; latest: CatalogRow; older: CatalogRow[] }[] = [];
    for (const [id, list] of byId.entries()) {
      list.sort((a, b) => b.rev - a.rev);
      groups.push({ entryId: id, latest: list[0], older: list.slice(1) });
    }
    groups.sort((a, b) => a.entryId.localeCompare(b.entryId));
    return groups;
  }, [entries]);

  const activeRequirementChoices = useMemo(() => {
    const map = new Map<string, CatalogRow>();
    for (const row of entries) {
      if (row.isDisabled) continue;
      const prev = map.get(row.entryId);
      if (!prev || row.rev > prev.rev) map.set(row.entryId, row);
    }
    return [...map.values()].sort((a, b) => a.entryId.localeCompare(b.entryId));
  }, [entries]);

  // Non-destructive New revision: preserves EVERY field from source revision!
  const onRevise = (row: CatalogRow) => {
    const revs = entries
      .filter((e) => e.entryId === row.entryId)
      .map((e) => e.rev);
    setError(null);
    setNote(null);
    setEntryPreview(null);
    setEntryId(row.entryId);
    setRev(String(Math.max(...revs, row.rev) + 1));
    setFamily(row.family);
    setOfferMode((row.offerMode as OfferMode) ?? "always");
    setStartMode((row.startMode as StartMode) ?? "unattended");
    setPriority(String(row.priority ?? 10));
    setExecutorId(row.executorRef?.id ?? "exec.statement_batch");
    setExecutorRev(String(row.executorRef?.rev ?? 1));
    setArtifactUri(row.artifactUri ?? "");
    setContentHash(row.contentHash ?? "");

    const parsedWhen = docToTree(row.whenDoc);
    if (parsedWhen) {
      setWhenTree(parsedWhen);
      setWhenMode("builder");
      setConfirmUnconditionalWhen(treeIsEmpty(parsedWhen));
    } else {
      setWhenJsonText(JSON.stringify(row.whenDoc ?? { all: [] }, null, 2));
      setWhenMode("json");
      setConfirmUnconditionalWhen(isDocEmpty(row.whenDoc));
    }

    const parsedAdv = parseAdvanceDocToRows(row.advancesDoc);
    setAdvRows(parsedAdv.rows);
    setAdvReboot(parsedAdv.rebootPending);
    setAdvJsonText(
      row.advancesDoc ? JSON.stringify(row.advancesDoc, null, 2) : "{}",
    );
    setAdvMode("builder");

    setRequiresJsonText(
      !isDocEmpty(row.requiresDoc)
        ? JSON.stringify(row.requiresDoc, null, 2)
        : "",
    );
    setReplacesCsv((row.replaces ?? []).join(", "));
    setParamsJsonText(
      !isDocEmpty(row.paramsDoc)
        ? JSON.stringify(row.paramsDoc, null, 2)
        : "",
    );

    setPublishErrors({});
    setEntryFormOpen(true);
    window.setTimeout(() => {
      document
        .getElementById("new-entry-form")
        ?.scrollIntoView({ behavior: "smooth", block: "start" });
    }, 0);
  };

  const switchWhenMode = (mode: WhenMode) => {
    if (mode === "json") {
      setWhenJsonText(JSON.stringify(treeToDoc(whenTree), null, 2));
      setWhenMode("json");
      return;
    }
    try {
      const parsed = docToTree(JSON.parse(whenJsonText));
      if (parsed) setWhenTree(parsed);
    } catch {
      // keep existing builder tree
    }
    setWhenMode("builder");
  };

  const switchRelPredMode = (mode: WhenMode) => {
    if (mode === "json") {
      setRelPredJsonText(JSON.stringify(treeToDoc(relPredTree), null, 2));
      setRelPredMode("json");
      return;
    }
    try {
      const parsed = docToTree(JSON.parse(relPredJsonText));
      if (parsed) setRelPredTree(parsed);
    } catch {
      // keep existing builder tree
    }
    setRelPredMode("builder");
  };

  const currentWhenDocIsEmpty = useMemo(() => {
    if (whenMode === "builder") {
      return treeIsEmpty(whenTree);
    }
    try {
      return isDocEmpty(JSON.parse(whenJsonText));
    } catch {
      return false;
    }
  }, [whenMode, whenTree, whenJsonText]);

  const buildCatalogPayload = (): {
    payload?: CatalogEntryPublish;
    errors: Record<string, string>;
  } => {
    const errors: Record<string, string> = {};
    if (!entryId.trim()) errors.entryId = "Required — e.g. net.core.12.";
    const revNum = Number(rev);
    if (!Number.isInteger(revNum) || revNum < 1)
      errors.rev = "Enter an integer ≥ 1.";
    if (!family.trim()) errors.family = "Required — e.g. net or sql.";
    if (!executorId.trim())
      errors.executorId = "Required — e.g. exec.statement_batch.";
    const exRev = Number(executorRev);
    if (!Number.isInteger(exRev) || exRev < 0)
      errors.executorRev = "Enter an integer ≥ 0.";
    const prioNum = Number(priority || "0");
    if (!Number.isInteger(prioNum)) {
      errors.priority = "Priority must be an integer.";
    }
    if (contentHash.trim() && !/^[a-f0-9]{64}$/i.test(contentHash.trim())) {
      errors.contentHash = "Content hash must be 64 hex characters (SHA-256).";
    }

    let whenDoc: Record<string, unknown> = { all: [] };
    if (whenMode === "builder") {
      const treeError = treeValidationError(whenTree);
      if (treeError) {
        errors.when = treeError;
      } else {
        whenDoc = treeToDoc(whenTree);
      }
    } else {
      try {
        whenDoc = JSON.parse(whenJsonText) as Record<string, unknown>;
      } catch (err) {
        errors.when = `whenDoc JSON: ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    if (!errors.when && isDocEmpty(whenDoc) && !confirmUnconditionalWhen) {
      errors.when =
        "Empty eligibility conditions match EVERY host — check the confirmation box below or add a condition.";
    }

    let advancesDoc: Record<string, unknown> | undefined;
    if (advMode === "builder") {
      for (const [i, r] of advRows.entries()) {
        if (Boolean(r.dim.trim()) !== Boolean(r.value.trim())) {
          errors.advances = `Advance ${i + 1}: dimension and new value must both be set.`;
          break;
        }
      }
      advancesDoc = advanceRowsToDoc(advRows, advReboot);
    } else if (advJsonText.trim() && advJsonText.trim() !== "{}") {
      try {
        advancesDoc = JSON.parse(advJsonText) as Record<string, unknown>;
      } catch (err) {
        errors.advances = `advancesDoc JSON: ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    let requiresDoc: Record<string, unknown> | undefined;
    if (requiresJsonText.trim()) {
      try {
        requiresDoc = JSON.parse(requiresJsonText) as Record<string, unknown>;
      } catch (err) {
        errors.requires = `requiresDoc JSON: ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    let paramsDoc: Record<string, unknown> | undefined;
    if (paramsJsonText.trim()) {
      try {
        paramsDoc = JSON.parse(paramsJsonText) as Record<string, unknown>;
      } catch (err) {
        errors.params = `paramsDoc JSON: ${err instanceof Error ? err.message : String(err)}`;
      }
    }

    if (Object.keys(errors).length > 0) {
      return { errors };
    }

    const replaces = replacesCsv
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const payload: CatalogEntryPublish = {
      entryId: entryId.trim(),
      rev: revNum,
      family: family.trim(),
      whenDoc,
      requiresDoc: requiresDoc ?? null,
      advancesDoc: advancesDoc ?? null,
      offerMode,
      startMode,
      priority: prioNum,
      executorRef: {
        id: executorId.trim(),
        rev: exRev,
      },
      paramsDoc: paramsDoc ?? null,
      replaces: replaces.length > 0 ? replaces : undefined,
      artifactUri: artifactUri.trim() || null,
      contentHash: contentHash.trim() || null,
    };

    return { payload, errors: {} };
  };

  const onPreviewCatalog = async () => {
    setError(null);
    const { payload, errors } = buildCatalogPayload();
    setPublishErrors(errors);
    if (!payload) return;
    setPreviewingEntry(true);
    try {
      const res = await previewCatalogEntry(settings, payload);
      setEntryPreview(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setPreviewingEntry(false);
    }
  };

  const onPublish = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNote(null);
    const { payload, errors } = buildCatalogPayload();
    setPublishErrors(errors);
    if (!payload) return;

    setPublishing(true);
    try {
      const created = await publishCatalog(settings, payload);
      setNote(
        `Published ${created.entryId}@${created.rev} (${created.offerMode ?? "always"}).`,
      );
      setEntryFormOpen(false);
      setEntryPreview(null);
      setExpandedEntry(null);
      setEntryId("");
      await refreshCatalog();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setPublishing(false);
    }
  };

  const onDisableEntry = async (row: CatalogRow) => {
    const key = `${row.entryId}@${row.rev}`;
    setDisablingKey(key);
    setError(null);
    setNote(null);
    try {
      await disableCatalogEntry(settings, row.entryId, row.rev);
      setNote(
        `Disabled ${row.entryId}@${row.rev} — excluded from new plans while preserving history (P4).`,
      );
      await refreshCatalog();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setDisablingKey("");
    }
  };

  const buildReleasePayload = (): {
    payload?: ReleaseCreate;
    errors: Record<string, string>;
  } => {
    const errors: Record<string, string> = {};
    if (!releaseLabel.trim())
      errors.releaseLabel = "Required — e.g. wave-1-q4.";

    const requirements: ReleaseCreate["requirements"] = selectedEntryIds.map(
      (catalogEntryId) => ({ catalogEntryId }),
    );

    if (usePredicateReq) {
      let predDoc: Record<string, unknown> = { all: [] };
      if (relPredMode === "builder") {
        const treeError = treeValidationError(relPredTree);
        if (treeError) {
          errors.relPredicate = treeError;
        } else {
          predDoc = treeToDoc(relPredTree);
        }
      } else {
        try {
          predDoc = JSON.parse(relPredJsonText) as Record<string, unknown>;
        } catch (err) {
          errors.relPredicate = `Predicate JSON: ${err instanceof Error ? err.message : String(err)}`;
        }
      }
      if (!errors.relPredicate && isDocEmpty(predDoc)) {
        errors.relPredicate = "Add at least one predicate condition or uncheck predicate requirement.";
      } else if (!errors.relPredicate) {
        requirements.push({ predicateDoc: predDoc, label: "target-state" });
      }
    }

    if (requirements.length === 0) {
      errors.releaseEntries =
        "Select at least one CatalogEntry or add a target-state predicate requirement.";
    }

    const policyResult = parsePolicyDraft({
      canaryPercent,
      fleetCap,
      maxStartsPerDay,
      maxStartsPerHour,
      cooldownSeconds,
      retryBackoffSeconds,
      maxAttempts,
    });
    Object.assign(errors, policyResult.errors);

    if (Object.keys(errors).length > 0) {
      return { errors };
    }

    return {
      payload: {
        label: releaseLabel.trim(),
        requirements,
        policyDoc: policyResult.policy,
      },
      errors: {},
    };
  };

  const onPreviewRelease = async () => {
    setError(null);
    const { payload, errors } = buildReleasePayload();
    setReleaseErrors(errors);
    if (!payload) return;
    setPreviewingRel(true);
    try {
      const res = await previewRelease(settings, payload);
      setRelPreview(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setPreviewingRel(false);
    }
  };

  const onOpenRelease = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setNote(null);
    const { payload, errors } = buildReleasePayload();
    setReleaseErrors(errors);
    if (!payload) return;

    setOpening(true);
    try {
      await createRelease(settings, payload);
      setNote(
        `Release "${payload.label}" opened — eligible hosts in the canary/wave cohort pull on check-in.`,
      );
      setReleaseFormOpen(false);
      setRelPreview(null);
      setReleaseLabel("");
      setSelectedEntryIds([]);
      setUsePredicateReq(false);
      await refreshReleases();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setOpening(false);
    }
  };

  const onCloseRelease = async (row: ReleaseSummary) => {
    setError(null);
    setNote(null);
    setClosingId(row.releaseId);
    try {
      await closeRelease(settings, row.releaseId);
      setNote(`Release "${row.label}" closed.`);
      await refreshReleases();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setClosingId("");
    }
  };

  const toggleRelease = async (row: ReleaseSummary) => {
    const id = row.releaseId;
    if (expandedRelease === id) {
      setExpandedRelease(null);
      return;
    }
    setExpandedRelease(id);
    setReleaseDetails((prev) => ({ ...prev, [id]: { status: "loading" } }));
    if (!row.closedAt) {
      setReleasePacing((prev) => ({ ...prev, [id]: { status: "loading" } }));
      void fetchReleasePacing(settings, id)
        .then((gauge) => setReleasePacing((prev) => ({ ...prev, [id]: { status: "ok", gauge } })))
        .catch((err) =>
          setReleasePacing((prev) => ({
            ...prev,
            [id]: { status: "error", message: err instanceof Error ? err.message : String(err) },
          })),
        );
    }
    try {
      const detail = await fetchReleaseDetail(settings, id);
      setReleaseDetails((prev) => ({ ...prev, [id]: { status: "ok", detail } }));
      const pol = (detail.policyDoc ?? {}) as {
        canaryPercent?: number;
        fleetCap?: number;
        maxStartsPerDay?: number;
        maxStartsPerHour?: number;
        cooldownSeconds?: number;
        retryBackoffSeconds?: number;
        maxAttempts?: number;
      };
      setPolicyEditDrafts((prev) => ({
        ...prev,
        [id]: {
          canaryPercent: String(pol.canaryPercent ?? 100),
          fleetCap: String(pol.fleetCap ?? 0),
          maxStartsPerDay: String(pol.maxStartsPerDay ?? 0),
          maxStartsPerHour: String(pol.maxStartsPerHour ?? 0),
          cooldownSeconds: String(pol.cooldownSeconds ?? 0),
          retryBackoffSeconds: String(pol.retryBackoffSeconds ?? 900),
          maxAttempts: String(pol.maxAttempts ?? 5),
        },
      }));
    } catch (err) {
      setReleaseDetails((prev) => ({
        ...prev,
        [id]: {
          status: "error",
          message: err instanceof Error ? err.message : String(err),
        },
      }));
    }
  };

  const onUpdatePolicy = async (releaseId: string) => {
    const draft = policyEditDrafts[releaseId];
    if (!draft) return;
    const { policy, errors } = parsePolicyDraft(draft);
    const firstError = Object.values(errors)[0];
    if (!policy || firstError) {
      setError(firstError ?? "Fix the policy fields before updating.");
      return;
    }
    setError(null);
    setNote(null);
    setPolicyEditDrafts((prev) => ({
      ...prev,
      [releaseId]: { ...draft, busy: true },
    }));
    try {
      const updated = await patchReleasePolicy(settings, releaseId, policy);
      setReleaseDetails((prev) => ({
        ...prev,
        [releaseId]: { status: "ok", detail: updated },
      }));
      const gauge = await fetchReleasePacing(settings, releaseId).catch(() => null);
      if (gauge) {
        setReleasePacing((prev) => ({ ...prev, [releaseId]: { status: "ok", gauge } }));
      }
      setNote(
        `Updated rollout policy for "${updated.label}" - canary ${policy.canaryPercent}%, wave cap ${policy.fleetCap}, starts ${policy.maxStartsPerDay}/day ${policy.maxStartsPerHour}/h, retry ${policy.retryBackoffSeconds}s x${policy.maxAttempts}.`,
      );
      await refreshReleases();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setPolicyEditDrafts((prev) => ({
        ...prev,
        [releaseId]: { ...draft, busy: false },
      }));
    }
  };

  const entryMeta = new Map(
    activeRequirementChoices.map((row) => [row.entryId, row]),
  );
  const openCount = releases.filter((r) => !r.closedAt).length;

  const renderEntryRow = (row: CatalogRow, revCountBadge?: number) => {
    const key = `${row.entryId}:${row.rev}`;
    const expanded = expandedEntry === key;
    return (
      <Fragment key={key}>
        <tr style={row.isDisabled ? { opacity: 0.65 } : undefined}>
          <td>
            <code>{row.entryId}</code>
            {revCountBadge && revCountBadge > 1 ? (
              <button
                type="button"
                className="chip"
                style={{ cursor: "pointer", background: "transparent" }}
                onClick={() =>
                  setExpandedGroupHistory((prev) => ({
                    ...prev,
                    [row.entryId]: !prev[row.entryId],
                  }))
                }
                title="Toggle older revisions"
              >
                {expandedGroupHistory[row.entryId]
                  ? "hide older"
                  : `${revCountBadge} revs`}
              </button>
            ) : null}
            {row.isDisabled ? (
              <span className="chip attn">disabled</span>
            ) : null}
          </td>
          <td>{row.rev}</td>
          <td>{row.family}</td>
          <td>{row.offerMode ?? "always"}</td>
          <td>
            {row.startMode
              ? START_MODE_SHORT[row.startMode as StartMode] ?? row.startMode
              : "—"}
          </td>
          <td>
            <code>
              {row.executorRef
                ? `${row.executorRef.id}@${row.executorRef.rev}`
                : "—"}
            </code>
          </td>
          <td>
            <button
              type="button"
              className="btn secondary"
              aria-expanded={expanded}
              onClick={() => setExpandedEntry(expanded ? null : key)}
            >
              {expanded ? "Hide" : "Details"}
            </button>{" "}
            <button
              type="button"
              className="btn secondary"
              onClick={() => onRevise(row)}
            >
              New revision
            </button>{" "}
            {!row.isDisabled ? (
              <ConfirmButton
                className="btn secondary"
                confirmLabel="Confirm disable?"
                busy={disablingKey === `${row.entryId}@${row.rev}`}
                busyLabel="Disabling…"
                onConfirm={() => void onDisableEntry(row)}
              >
                Disable
              </ConfirmButton>
            ) : null}
          </td>
        </tr>
        {expanded ? (
          <tr className="detail-row">
            <td colSpan={7}>
              <dl className="kv entry-detail">
                <dt>Eligibility (whenDoc)</dt>
                <dd>
                  <pre className="json">
                    {JSON.stringify(row.whenDoc, null, 2)}
                  </pre>
                </dd>
                <dt>Offer / Priority</dt>
                <dd>
                  <code>{row.offerMode ?? "always"}</code> · priority{" "}
                  <code>{row.priority ?? 0}</code>
                </dd>
                {!isDocEmpty(row.advancesDoc) ? (
                  <>
                    <dt>Advances</dt>
                    <dd>
                      <pre className="json">
                        {JSON.stringify(row.advancesDoc, null, 2)}
                      </pre>
                    </dd>
                  </>
                ) : null}
                {!isDocEmpty(row.requiresDoc) ? (
                  <>
                    <dt>Requires</dt>
                    <dd>
                      <pre className="json">
                        {JSON.stringify(row.requiresDoc, null, 2)}
                      </pre>
                    </dd>
                  </>
                ) : null}
                {row.replaces && row.replaces.length > 0 ? (
                  <>
                    <dt>Replaces</dt>
                    <dd>
                      <code>{row.replaces.join(", ")}</code>
                    </dd>
                  </>
                ) : null}
                {!isDocEmpty(row.paramsDoc) ? (
                  <>
                    <dt>Params</dt>
                    <dd>
                      <pre className="json">
                        {JSON.stringify(row.paramsDoc, null, 2)}
                      </pre>
                    </dd>
                  </>
                ) : null}
                {row.artifactUri || row.contentHash ? (
                  <>
                    <dt>Artifact</dt>
                    <dd>
                      {row.artifactUri ? <code>{row.artifactUri}</code> : null}
                      {row.contentHash ? (
                        <div style={{ marginTop: 4 }}>
                          sha256{" "}
                          <CopyIdPill value={row.contentHash} head={10} tail={6} />
                        </div>
                      ) : null}
                    </dd>
                  </>
                ) : null}
                {row.publishedBy ? (
                  <>
                    <dt>Published by</dt>
                    <dd>{row.publishedBy}</dd>
                  </>
                ) : null}
              </dl>
              <p className="detail-actions">
                <button
                  type="button"
                  className="btn secondary"
                  onClick={() => onRevise(row)}
                >
                  New revision (clones all fields)
                </button>
                {!row.isDisabled ? (
                  <Link
                    className="btn secondary"
                    to={`/publish?tab=releases&entry=${encodeURIComponent(row.entryId)}`}
                  >
                    Require in release
                  </Link>
                ) : null}
              </p>
            </td>
          </tr>
        ) : null}
      </Fragment>
    );
  };

  return (
    <>
      <h1>Publish</h1>
      <div className="identity-strip">
        <span>
          Audit actor: <code>{actor}</code>
        </span>
        <span className="chip">{authMode}</span>
        <span>(derived server-side from authenticated identity)</span>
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

      <nav className="tabs" aria-label="Publish sections">
        <Link to="/publish" className={tab === "catalog" ? "active" : undefined}>
          Catalog
        </Link>
        <Link
          to="/publish?tab=releases"
          className={tab === "releases" ? "active" : undefined}
        >
          Releases
        </Link>
        <Link
          to="/publish?tab=parameters"
          className={tab === "parameters" ? "active" : undefined}
        >
          Parameters
        </Link>
        <Link
          to="/publish?tab=providers"
          className={tab === "providers" ? "active" : undefined}
        >
          Providers
        </Link>
      </nav>

      <datalist id="publish-executors">
        {executors.map((id) => (
          <option key={id} value={id} />
        ))}
      </datalist>
      <datalist id="publish-dims">
        {dimSuggestions.map((dim) => (
          <option key={dim} value={dim} />
        ))}
      </datalist>

      {tab === "parameters" ? (
        <ParametersPanel settings={settings} />
      ) : tab === "providers" ? (
        <ProvidersPanel settings={settings} />
      ) : tab === "catalog" ? (
        <>
          {entryFormOpen ? (
            <>
              <h2 className="section-title">Author CatalogEntry</h2>
              <form
                id="new-entry-form"
                className="settings-form form-panel"
                style={{ maxWidth: 740 }}
                onSubmit={(e) => void onPublish(e)}
              >
                <div className="field-pair">
                  <Field
                    label="Entry id"
                    htmlFor="entryId"
                    hint="Immutable identifier (revisions increment rev)."
                    error={publishErrors.entryId}
                  >
                    <input
                      id="entryId"
                      value={entryId}
                      onChange={(e) => setEntryId(e.target.value)}
                      placeholder="sql.shared.52"
                    />
                  </Field>
                  <Field label="Revision" htmlFor="rev" error={publishErrors.rev}>
                    <input
                      id="rev"
                      type="number"
                      min={1}
                      value={rev}
                      onChange={(e) => setRev(e.target.value)}
                    />
                  </Field>
                </div>

                <div className="field-pair">
                  <Field
                    label="Family"
                    htmlFor="family"
                    hint="Logical product family."
                    error={publishErrors.family}
                  >
                    <input
                      id="family"
                      value={family}
                      onChange={(e) => setFamily(e.target.value)}
                      placeholder="sql"
                    />
                  </Field>
                  <Field
                    label="Priority"
                    htmlFor="priority"
                    hint="Higher runs first when multiple steps are eligible."
                    error={publishErrors.priority}
                  >
                    <input
                      id="priority"
                      type="number"
                      value={priority}
                      onChange={(e) => setPriority(e.target.value)}
                    />
                  </Field>
                </div>

                <div className="field-pair">
                  <Field label="Offer mode" htmlFor="offerMode">
                    <select
                      id="offerMode"
                      value={offerMode}
                      onChange={(e) => setOfferMode(e.target.value as OfferMode)}
                    >
                      {OFFER_MODE_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="Start mode (P14)" htmlFor="startMode">
                    <select
                      id="startMode"
                      value={startMode}
                      onChange={(e) => setStartMode(e.target.value as StartMode)}
                    >
                      {START_MODE_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </Field>
                </div>

                <div className="field-pair">
                  <Field
                    label="Executor id"
                    htmlFor="executorId"
                    error={publishErrors.executorId}
                  >
                    <input
                      id="executorId"
                      list="publish-executors"
                      value={executorId}
                      onChange={(e) => setExecutorId(e.target.value)}
                    />
                  </Field>
                  <Field
                    label="Executor rev"
                    htmlFor="executorRev"
                    error={publishErrors.executorRev}
                  >
                    <input
                      id="executorRev"
                      type="number"
                      min={0}
                      value={executorRev}
                      onChange={(e) => setExecutorRev(e.target.value)}
                    />
                  </Field>
                </div>

                <ArtifactDropzone
                  settings={settings}
                  kind="delivery"
                  label="Delivery artifact (optional)"
                  onUploaded={(info) => {
                    setContentHash(info.contentHash);
                    setArtifactUri(info.downloadUri);
                  }}
                />
                <div className="field-pair">
                  <Field label="Artifact URI" htmlFor="artifactUri">
                    <input
                      id="artifactUri"
                      value={artifactUri}
                      onChange={(e) => setArtifactUri(e.target.value)}
                      placeholder="/api/rm/v1/artifacts/<sha256>/blob"
                    />
                  </Field>
                  <Field
                    label="Artifact SHA-256"
                    htmlFor="contentHash"
                    error={publishErrors.contentHash}
                  >
                    <input
                      id="contentHash"
                      value={contentHash}
                      onChange={(e) => setContentHash(e.target.value)}
                      placeholder="64 hex chars"
                      spellCheck={false}
                    />
                  </Field>
                </div>

                <WhenDocBuilder
                  label="Eligibility conditions (whenDoc)"
                  mode={whenMode}
                  onModeChange={switchWhenMode}
                  tree={whenTree}
                  onTreeChange={setWhenTree}
                  jsonText={whenJsonText}
                  onJsonTextChange={setWhenJsonText}
                  jsonError={whenMode === "json" ? publishErrors.when : undefined}
                  dimSuggestionsId="publish-dims"
                />
                {currentWhenDocIsEmpty ? (
                  <label className="guard-check">
                    <input
                      type="checkbox"
                      checked={confirmUnconditionalWhen}
                      onChange={(e) => setConfirmUnconditionalWhen(e.target.checked)}
                    />
                    <span>
                      <strong>Unconditional eligibility guard:</strong> I intend for
                      this entry to match <em>all</em> hosts regardless of their
                      reported dimensions.
                    </span>
                  </label>
                ) : null}
                {whenMode === "builder" && publishErrors.when ? (
                  <p className="field-error" role="alert">
                    {publishErrors.when}
                  </p>
                ) : null}

                <div className="field">
                  <div className="when-header-row">
                    <span className="field-label" style={{ margin: 0 }}>
                      State advances after apply (advancesDoc)
                    </span>
                    <div className="combinator-toggle">
                      <button
                        type="button"
                        className={`mini-tab${advMode === "builder" ? " active" : ""}`}
                        onClick={() => setAdvMode("builder")}
                      >
                        Key-value
                      </button>
                      <button
                        type="button"
                        className={`mini-tab${advMode === "json" ? " active" : ""}`}
                        onClick={() => {
                          if (advMode === "builder") {
                            setAdvJsonText(
                              JSON.stringify(
                                advanceRowsToDoc(advRows, advReboot) ?? {},
                                null,
                                2,
                              ),
                            );
                          }
                          setAdvMode("json");
                        }}
                      >
                        JSON
                      </button>
                    </div>
                  </div>
                  {advMode === "builder" ? (
                    <>
                      {advRows.map((r, i) => (
                        <div
                          className="when-row"
                          style={{ gridTemplateColumns: "1fr 1fr auto" }}
                          key={i}
                        >
                          <input
                            value={r.dim}
                            onChange={(e) =>
                              setAdvRows((prev) =>
                                prev.map((item, j) =>
                                  j === i ? { ...item, dim: e.target.value } : item,
                                ),
                              )
                            }
                            placeholder="dimension, e.g. sql.shared"
                            aria-label={`advance ${i + 1} dimension`}
                          />
                          <input
                            value={r.value}
                            onChange={(e) =>
                              setAdvRows((prev) =>
                                prev.map((item, j) =>
                                  j === i ? { ...item, value: e.target.value } : item,
                                ),
                              )
                            }
                            placeholder="new value, e.g. 52"
                            aria-label={`advance ${i + 1} value`}
                          />
                          <button
                            type="button"
                            className="btn secondary"
                            onClick={() =>
                              setAdvRows((prev) => prev.filter((_, j) => j !== i))
                            }
                          >
                            ×
                          </button>
                        </div>
                      ))}
                      <p className="when-actions">
                        <button
                          type="button"
                          className="btn secondary"
                          onClick={() =>
                            setAdvRows((prev) => [...prev, { dim: "", value: "" }])
                          }
                        >
                          + Add advance
                        </button>
                        <label
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 6,
                            margin: 0,
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={advReboot}
                            onChange={(e) => setAdvReboot(e.target.checked)}
                            style={{ width: "auto" }}
                          />
                          Arm reboot checkpoint (<code>rebootPending</code>)
                        </label>
                      </p>
                    </>
                  ) : (
                    <textarea
                      rows={3}
                      value={advJsonText}
                      onChange={(e) => setAdvJsonText(e.target.value)}
                      spellCheck={false}
                    />
                  )}
                  {publishErrors.advances ? (
                    <p className="field-error" role="alert">
                      {publishErrors.advances}
                    </p>
                  ) : (
                    <p className="field-hint">
                      Every applied step is also recorded in{" "}
                      <code>entryApplied</code> even when no dimension advances.
                    </p>
                  )}
                </div>

                <details className="advanced">
                  <summary>
                    Dependencies & executor parameters (requiresDoc, replaces, paramsDoc)
                  </summary>
                  <Field
                    label="Prerequisite predicate (requiresDoc JSON)"
                    htmlFor="requiresDoc"
                    hint='Pulled transitively by the planner when needed, e.g. {"all":[{"dim":"os.ready","op":"eq","value":true}]}'
                    error={publishErrors.requires}
                  >
                    <textarea
                      id="requiresDoc"
                      rows={3}
                      value={requiresJsonText}
                      onChange={(e) => setRequiresJsonText(e.target.value)}
                      placeholder='{"all": []}'
                      spellCheck={false}
                    />
                  </Field>
                  <Field
                    label="Supersedes / replaces entry IDs (comma-separated)"
                    htmlFor="replacesCsv"
                    hint="Suppresses older superseded steps from the same plan."
                  >
                    <input
                      id="replacesCsv"
                      value={replacesCsv}
                      onChange={(e) => setReplacesCsv(e.target.value)}
                      placeholder="sql.shared.51_hotfix"
                    />
                  </Field>
                  <Field
                    label="Non-secret executor params (paramsDoc JSON)"
                    htmlFor="paramsDoc"
                    hint='Use {"secretRef":"NAME"} for Agent-resolved secrets.'
                    error={publishErrors.params}
                  >
                    <textarea
                      id="paramsDoc"
                      rows={3}
                      value={paramsJsonText}
                      onChange={(e) => setParamsJsonText(e.target.value)}
                      placeholder='{"destDir": "C:/App"}'
                      spellCheck={false}
                    />
                  </Field>
                </details>

                {entryPreview ? (
                  <DryRunPreviewCard
                    preview={entryPreview}
                    title="Dry-run CatalogEntry impact across current fleet"
                    onDismiss={() => setEntryPreview(null)}
                  />
                ) : null}

                <p className="toolbar" style={{ marginTop: 16 }}>
                  <AsyncButton type="submit" busy={publishing} busyLabel="Publishing…">
                    Publish entry
                  </AsyncButton>
                  <AsyncButton
                    type="button"
                    className="btn secondary"
                    busy={previewingEntry}
                    busyLabel="Simulating…"
                    onClick={() => void onPreviewCatalog()}
                  >
                    Preview fleet impact
                  </AsyncButton>
                  <button
                    type="button"
                    className="btn secondary"
                    onClick={() => {
                      setEntryFormOpen(false);
                      setEntryPreview(null);
                      setPublishErrors({});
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
                onClick={() => {
                  setEntryPreview(null);
                  setEntryFormOpen(true);
                }}
              >
                New entry
              </button>
              <label style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <input
                  type="checkbox"
                  checked={includeDisabled}
                  onChange={(e) => setIncludeDisabled(e.target.checked)}
                />
                Show disabled revisions
              </label>
            </div>
          )}

          <table className="fleet">
            <thead>
              <tr>
                <th>Entry</th>
                <th>Rev</th>
                <th>Family</th>
                <th>Offer</th>
                <th>Start</th>
                <th>Executor</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {groupedEntries.length === 0 ? (
                <tr>
                  <td colSpan={7}>
                    <EmptyState
                      title="No catalog entries yet"
                      hint="Publish an entry with eligibility, advances and an executor; releases then coordinate rollouts."
                      action={
                        <button
                          type="button"
                          className="btn"
                          onClick={() => setEntryFormOpen(true)}
                        >
                          Publish the first entry
                        </button>
                      }
                    />
                  </td>
                </tr>
              ) : (
                groupedEntries.map((g) => (
                  <Fragment key={g.entryId}>
                    {renderEntryRow(g.latest, 1 + g.older.length)}
                    {expandedGroupHistory[g.entryId]
                      ? g.older.map((oldRow) => renderEntryRow(oldRow))
                      : null}
                  </Fragment>
                ))
              )}
            </tbody>
          </table>
        </>
      ) : (
        <>
          {releaseFormOpen ? (
            <>
              <h2 className="section-title">Open Release campaign</h2>
              <form
                className="settings-form form-panel"
                style={{ maxWidth: 740 }}
                onSubmit={(e) => void onOpenRelease(e)}
              >
                <Field
                  label="Campaign label"
                  htmlFor="releaseLabel"
                  hint="Shown across Fleet and Diagnosis."
                  error={releaseErrors.releaseLabel}
                >
                  <input
                    id="releaseLabel"
                    value={releaseLabel}
                    onChange={(e) => setReleaseLabel(e.target.value)}
                    placeholder="sql-line-52-rollout"
                  />
                </Field>

                <div className="field">
                  <span className="field-label">Required CatalogEntries</span>
                  <div id="releaseEntries" className="req-list" tabIndex={-1}>
                    {activeRequirementChoices.length === 0 ? (
                      <p className="field-hint" style={{ padding: "10px 11px" }}>
                        No active catalog entries yet —{" "}
                        <Link to="/publish">publish one first</Link> or use a
                        target-state predicate below.
                      </p>
                    ) : (
                      activeRequirementChoices.map((row) => (
                        <label key={row.entryId} className="req-item">
                          <input
                            type="checkbox"
                            checked={selectedEntryIds.includes(row.entryId)}
                            onChange={(e) =>
                              setSelectedEntryIds((prev) =>
                                e.target.checked
                                  ? [...prev, row.entryId]
                                  : prev.filter((x) => x !== row.entryId),
                              )
                            }
                          />
                          <span>
                            <code>{row.entryId}</code>@{row.rev}{" "}
                            <span className="fam">
                              · {row.family} · {row.offerMode ?? "always"} ·{" "}
                              {row.startMode
                                ? START_MODE_SHORT[row.startMode as StartMode] ??
                                  row.startMode
                                : "unattended"}
                            </span>
                          </span>
                        </label>
                      ))
                    )}
                  </div>
                  {releaseErrors.releaseEntries ? (
                    <p className="field-error" role="alert">
                      {releaseErrors.releaseEntries}
                    </p>
                  ) : null}
                </div>

                <label
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 8,
                    marginTop: 10,
                  }}
                >
                  <input
                    type="checkbox"
                    checked={usePredicateReq}
                    onChange={(e) => setUsePredicateReq(e.target.checked)}
                    style={{ width: "auto" }}
                  />
                  Also require a target-state predicate (<code>predicateDoc</code>)
                </label>

                {usePredicateReq ? (
                  <>
                    <WhenDocBuilder
                      label="Desired host target predicate"
                      mode={relPredMode}
                      onModeChange={switchRelPredMode}
                      tree={relPredTree}
                      onTreeChange={setRelPredTree}
                      jsonText={relPredJsonText}
                      onJsonTextChange={setRelPredJsonText}
                      jsonError={releaseErrors.relPredicate}
                      dimSuggestionsId="publish-dims"
                    />
                    {relPredMode === "builder" && releaseErrors.relPredicate ? (
                      <p className="field-error" role="alert">
                        {releaseErrors.relPredicate}
                      </p>
                    ) : null}
                  </>
                ) : null}

                <div className="field-pair">
                  <Field
                    label="Canary % (1-100)"
                    htmlFor="canaryPercent"
                    hint="Deterministic sha256(releaseId|hostId) cohort."
                    error={releaseErrors.canaryPercent}
                  >
                    <input
                      id="canaryPercent"
                      type="number"
                      min={1}
                      max={100}
                      value={canaryPercent}
                      onChange={(e) => setCanaryPercent(e.target.value)}
                    />
                  </Field>
                  <Field
                    label="Wave cap (0 = unlimited)"
                    htmlFor="fleetCap"
                    hint="Max non-satisfied hosts offered the campaign concurrently."
                    error={releaseErrors.fleetCap}
                  >
                    <input
                      id="fleetCap"
                      type="number"
                      min={0}
                      value={fleetCap}
                      onChange={(e) => setFleetCap(e.target.value)}
                    />
                  </Field>
                </div>

                <div className="field-pair">
                  <Field
                    label="Max starts / UTC day (0 = unlimited)"
                    htmlFor="maxStartsPerDay"
                    hint="First installing transition per (host, release). Retries do not consume it."
                    error={releaseErrors.maxStartsPerDay}
                  >
                    <input
                      id="maxStartsPerDay"
                      type="number"
                      min={0}
                      max={100000}
                      value={maxStartsPerDay}
                      onChange={(e) => setMaxStartsPerDay(e.target.value)}
                    />
                  </Field>
                  <Field
                    label="Max starts / trailing hour (0 = unlimited)"
                    htmlFor="maxStartsPerHour"
                    hint="Trailing 60 minutes, not a clock hour."
                    error={releaseErrors.maxStartsPerHour}
                  >
                    <input
                      id="maxStartsPerHour"
                      type="number"
                      min={0}
                      max={100000}
                      value={maxStartsPerHour}
                      onChange={(e) => setMaxStartsPerHour(e.target.value)}
                    />
                  </Field>
                </div>

                <div className="field-pair">
                  <Field
                    label="Retry backoff seconds (0 = immediate)"
                    htmlFor="retryBackoffSeconds"
                    hint="Fixed delay after a failed attempt; default 900."
                    error={releaseErrors.retryBackoffSeconds}
                  >
                    <input
                      id="retryBackoffSeconds"
                      type="number"
                      min={0}
                      max={86400}
                      value={retryBackoffSeconds}
                      onChange={(e) => setRetryBackoffSeconds(e.target.value)}
                    />
                  </Field>
                  <Field
                    label="Max attempts (1-20)"
                    htmlFor="maxAttempts"
                    hint="After this many failures admission is retry-exhausted until an override or manual retry."
                    error={releaseErrors.maxAttempts}
                  >
                    <input
                      id="maxAttempts"
                      type="number"
                      min={1}
                      max={20}
                      value={maxAttempts}
                      onChange={(e) => setMaxAttempts(e.target.value)}
                    />
                  </Field>
                </div>

                <div className="field-pair">
                  <Field
                    label="Cooldown seconds (0-86400)"
                    htmlFor="cooldownSeconds"
                    hint="Validated for operators; v1 admission uses retry backoff."
                    error={releaseErrors.cooldownSeconds}
                  >
                    <input
                      id="cooldownSeconds"
                      type="number"
                      min={0}
                      max={86400}
                      value={cooldownSeconds}
                      onChange={(e) => setCooldownSeconds(e.target.value)}
                    />
                  </Field>
                  <div />
                </div>

                {relPreview ? (
                  <DryRunPreviewCard
                    preview={relPreview}
                    title="Dry-run Release campaign impact"
                    onDismiss={() => setRelPreview(null)}
                  />
                ) : null}

                <p className="toolbar" style={{ marginTop: 16 }}>
                  <AsyncButton type="submit" busy={opening} busyLabel="Opening…">
                    Open release
                  </AsyncButton>
                  <AsyncButton
                    type="button"
                    className="btn secondary"
                    busy={previewingRel}
                    busyLabel="Simulating…"
                    onClick={() => void onPreviewRelease()}
                  >
                    Preview campaign impact
                  </AsyncButton>
                  <button
                    type="button"
                    className="btn secondary"
                    onClick={() => {
                      setReleaseFormOpen(false);
                      setRelPreview(null);
                      setReleaseErrors({});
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
                onClick={() => {
                  setRelPreview(null);
                  setReleaseFormOpen(true);
                }}
              >
                Open release
              </button>
              <span className="note">
                {openCount > 0
                  ? `${openCount} active campaign(s) — expand Details to step up canary % or wave cap live.`
                  : "Open a release to coordinate canary and wave-capped rollouts."}
              </span>
            </div>
          )}

          <table className="fleet">
            <thead>
              <tr>
                <th>Label</th>
                <th>State</th>
                <th>Opened</th>
                <th>Closed</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {releases.length === 0 ? (
                <tr>
                  <td colSpan={5}>
                    <EmptyState
                      title="No releases yet"
                      hint="Open a release to require catalog entries or target-state predicates across the fleet."
                      action={
                        <button
                          type="button"
                          className="btn"
                          onClick={() => setReleaseFormOpen(true)}
                        >
                          Open the first release
                        </button>
                      }
                    />
                  </td>
                </tr>
              ) : (
                releases.map((row) => {
                  const expanded = expandedRelease === row.releaseId;
                  const detailState = releaseDetails[row.releaseId];
                  const policy = detailState?.detail
                    ? policyLines(detailState.detail.policyDoc)
                    : null;
                  const polDraft = policyEditDrafts[row.releaseId];
                  return (
                    <Fragment key={row.releaseId}>
                      <tr>
                        <td>
                          <strong>{row.label}</strong>{" "}
                          <CopyIdPill value={row.releaseId} />
                        </td>
                        <td>
                          <span
                            className={`chip ${row.closedAt ? "" : "live"}`.trim()}
                            style={{ marginLeft: 0 }}
                          >
                            {row.closedAt ? "closed" : "open"}
                          </span>
                        </td>
                        <td>{formatLocalTime(row.openedAt)}</td>
                        <td>
                          {row.closedAt ? formatLocalTime(row.closedAt) : "—"}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn secondary"
                            aria-expanded={expanded}
                            onClick={() => void toggleRelease(row)}
                          >
                            {expanded ? "Hide" : "Details & Policy"}
                          </button>{" "}
                          {row.closedAt ? null : (
                            <ConfirmButton
                              className="btn secondary"
                              confirmLabel="Confirm close?"
                              busy={closingId === row.releaseId}
                              busyLabel="Closing…"
                              disabled={
                                closingId !== "" && closingId !== row.releaseId
                              }
                              onConfirm={() => void onCloseRelease(row)}
                            >
                              Close
                            </ConfirmButton>
                          )}
                        </td>
                      </tr>
                      {expanded ? (
                        <tr className="detail-row">
                          <td colSpan={5}>
                            {detailState?.status === "loading" ? (
                              <p className="note" style={{ margin: 0 }}>
                                Loading release…
                              </p>
                            ) : detailState?.status === "error" ? (
                              <p className="field-error" role="alert">
                                {detailState.message}
                              </p>
                            ) : detailState?.detail ? (
                              <div className="entry-detail">
                                <dl className="kv">
                                  <dt>Entry requirements</dt>
                                  <dd>
                                    {detailState.detail.entryIds.length === 0 ? (
                                      "None (predicate-only campaign)."
                                    ) : (
                                      <ul className="cond-list">
                                        {detailState.detail.entryIds.map((id) => {
                                          const meta = entryMeta.get(id);
                                          return (
                                            <li key={id}>
                                              <code>{id}</code>
                                              {meta ? (
                                                <span className="fam">
                                                  {" "}
                                                  · {meta.family}
                                                </span>
                                              ) : null}
                                            </li>
                                          );
                                        })}
                                      </ul>
                                    )}
                                  </dd>
                                  <dt>Active policy</dt>
                                  <dd>
                                    {policy ? (
                                      <ul className="cond-list">
                                        {policy.map((line, i) => (
                                          <li key={i}>{line}</li>
                                        ))}
                                      </ul>
                                    ) : (
                                      "100% canary, unlimited wave cap."
                                    )}
                                  </dd>
                                  <dt>Pacing gauge</dt>
                                  <dd>
                                    {(() => {
                                      const state = releasePacing[row.releaseId];
                                      if (!state || state.status === "loading") {
                                        return <span className="note">Loading pacing…</span>;
                                      }
                                      if (state.status === "error" || !state.gauge) {
                                        return (
                                          <span className="note">
                                            {state.message ?? "Pacing gauge unavailable."}
                                          </span>
                                        );
                                      }
                                      const g = state.gauge;
                                      return (
                                        <ul className="cond-list">
                                          <li>
                                            Today {g.startsToday}
                                            {g.maxStartsPerDay > 0
                                              ? ` / ${g.maxStartsPerDay}`
                                              : " / unlimited"}
                                          </li>
                                          <li>
                                            This hour {g.startsThisHour}
                                            {g.maxStartsPerHour > 0
                                              ? ` / ${g.maxStartsPerHour}`
                                              : " / unlimited"}
                                          </li>
                                          <li>Deferred by pacing {g.deferredHosts}</li>
                                          <li>Backoff {g.backoffHosts}</li>
                                          <li>
                                            Next window{" "}
                                            {g.nextWindowAt
                                              ? formatLocalTime(g.nextWindowAt)
                                              : "not capped"}
                                          </li>
                                        </ul>
                                      );
                                    })()}
                                  </dd>
                                  <dt>Created by</dt>
                                  <dd>{detailState.detail.createdBy || "—"}</dd>
                                </dl>

                                {!row.closedAt && polDraft ? (
                                  <div
                                    style={{
                                      marginTop: 12,
                                      paddingTop: 10,
                                      borderTop: "1px solid var(--line)",
                                    }}
                                  >
                                    <div
                                      style={{
                                        fontSize: 12,
                                        fontWeight: 600,
                                        marginBottom: 8,
                                      }}
                                    >
                                      Step up rollout policy in place (keeps stable{" "}
                                      <code>releaseId</code> cohort hash)
                                    </div>
                                    <div className="toolbar" style={{ marginBottom: 0 }}>
                                      <label htmlFor={`pol-canary-${row.releaseId}`}>
                                        Canary %
                                      </label>
                                      <input
                                        id={`pol-canary-${row.releaseId}`}
                                        type="number"
                                        min={1}
                                        max={100}
                                        style={{ width: 82 }}
                                        value={polDraft.canaryPercent}
                                        onChange={(e) =>
                                          setPolicyEditDrafts((prev) => ({
                                            ...prev,
                                            [row.releaseId]: {
                                              ...polDraft,
                                              canaryPercent: e.target.value,
                                            },
                                          }))
                                        }
                                      />
                                      <label htmlFor={`pol-cap-${row.releaseId}`}>
                                        Wave cap
                                      </label>
                                      <input
                                        id={`pol-cap-${row.releaseId}`}
                                        type="number"
                                        min={0}
                                        style={{ width: 92 }}
                                        value={polDraft.fleetCap}
                                        onChange={(e) =>
                                          setPolicyEditDrafts((prev) => ({
                                            ...prev,
                                            [row.releaseId]: {
                                              ...polDraft,
                                              fleetCap: e.target.value,
                                            },
                                          }))
                                        }
                                      />
                                      <label htmlFor={`pol-day-${row.releaseId}`}>
                                        Starts/day
                                      </label>
                                      <input
                                        id={`pol-day-${row.releaseId}`}
                                        type="number"
                                        min={0}
                                        max={100000}
                                        style={{ width: 92 }}
                                        value={polDraft.maxStartsPerDay}
                                        title="0 = unlimited; first starts per UTC day. Retries do not consume it."
                                        onChange={(e) =>
                                          setPolicyEditDrafts((prev) => ({
                                            ...prev,
                                            [row.releaseId]: {
                                              ...polDraft,
                                              maxStartsPerDay: e.target.value,
                                            },
                                          }))
                                        }
                                      />
                                      <label htmlFor={`pol-hour-${row.releaseId}`}>
                                        Starts/hour
                                      </label>
                                      <input
                                        id={`pol-hour-${row.releaseId}`}
                                        type="number"
                                        min={0}
                                        max={100000}
                                        style={{ width: 92 }}
                                        value={polDraft.maxStartsPerHour}
                                        title="0 = unlimited; first starts in the trailing 60 minutes."
                                        onChange={(e) =>
                                          setPolicyEditDrafts((prev) => ({
                                            ...prev,
                                            [row.releaseId]: {
                                              ...polDraft,
                                              maxStartsPerHour: e.target.value,
                                            },
                                          }))
                                        }
                                      />
                                      <label htmlFor={`pol-backoff-${row.releaseId}`}>
                                        Backoff s
                                      </label>
                                      <input
                                        id={`pol-backoff-${row.releaseId}`}
                                        type="number"
                                        min={0}
                                        max={86400}
                                        style={{ width: 92 }}
                                        value={polDraft.retryBackoffSeconds}
                                        title="Fixed delay after a failed attempt; 0 = immediate."
                                        onChange={(e) =>
                                          setPolicyEditDrafts((prev) => ({
                                            ...prev,
                                            [row.releaseId]: {
                                              ...polDraft,
                                              retryBackoffSeconds: e.target.value,
                                            },
                                          }))
                                        }
                                      />
                                      <label htmlFor={`pol-attempts-${row.releaseId}`}>
                                        Attempts
                                      </label>
                                      <input
                                        id={`pol-attempts-${row.releaseId}`}
                                        type="number"
                                        min={1}
                                        max={20}
                                        style={{ width: 78 }}
                                        value={polDraft.maxAttempts}
                                        title="Failed attempts before retry-exhausted (1-20)."
                                        onChange={(e) =>
                                          setPolicyEditDrafts((prev) => ({
                                            ...prev,
                                            [row.releaseId]: {
                                              ...polDraft,
                                              maxAttempts: e.target.value,
                                            },
                                          }))
                                        }
                                      />
                                      <label htmlFor={`pol-cooldown-${row.releaseId}`}>
                                        Cooldown s
                                      </label>
                                      <input
                                        id={`pol-cooldown-${row.releaseId}`}
                                        type="number"
                                        min={0}
                                        max={86400}
                                        style={{ width: 92 }}
                                        value={polDraft.cooldownSeconds}
                                        title="Validated for operators; v1 admission uses retry backoff."
                                        onChange={(e) =>
                                          setPolicyEditDrafts((prev) => ({
                                            ...prev,
                                            [row.releaseId]: {
                                              ...polDraft,
                                              cooldownSeconds: e.target.value,
                                            },
                                          }))
                                        }
                                      />
                                      <AsyncButton
                                        type="button"
                                        className="btn secondary"
                                        busy={Boolean(polDraft.busy)}
                                        busyLabel="Updating…"
                                        onClick={() => void onUpdatePolicy(row.releaseId)}
                                      >
                                        Update policy
                                      </AsyncButton>
                                    </div>
                                  </div>
                                ) : null}
                              </div>
                            ) : null}
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </>
      )}
    </>
  );
}
