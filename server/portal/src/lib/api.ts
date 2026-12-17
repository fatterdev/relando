import type { components } from "./api.gen";
import type { PortalSettings } from "./settings";

export type ExecutorRef = components["schemas"]["ExecutorRef"];
export type CatalogEntry = components["schemas"]["CatalogEntry"];
export type CatalogEntryPublish = components["schemas"]["CatalogEntryPublish"];
type DueBundleBase = components["schemas"]["DueBundle"];
export type DueBundle = Required<
  Pick<
    DueBundleBase,
    | "plan"
    | "planNeedsConfirm"
    | "ineligible"
    | "pendingConfirm"
    | "queuedOrSuggested"
    | "installJobs"
    | "opsJobs"
    | "enabledPacks"
  >
> & {
  planDigest: string;
  confirmedPlanDigest: string | null;
  releaseId?: string;
  campaignEntryIds: string[];
  collection: CollectionState | null;
};
export type PlanStep = components["schemas"]["PlanStep"];
export type InstallJob = components["schemas"]["InstallJobRef"];
export type OpsJob = components["schemas"]["OpsJob"];
export type OpsCreate = components["schemas"]["OpsJobCreate"];
export type ReleaseCreate = components["schemas"]["ReleaseCreate"];
export type ReleaseSummary = components["schemas"]["ReleaseSummary"];
export type ReleaseDetail = components["schemas"]["ReleaseDetail"];
export type ReleasePolicyUpdate = components["schemas"]["ReleasePolicyPatch"];
export type ReleasePolicy = components["schemas"]["ReleasePolicy"];
export type ReleasePacingGauge = components["schemas"]["ReleasePacingGauge"];
export type HostOverride = components["schemas"]["HostOverride"];
export type HostOverrideCreate = components["schemas"]["HostOverrideCreate"];
export type ExtensionGalleryRow = components["schemas"]["ExtensionGalleryRow"];
export type PackProvides = components["schemas"]["PackProvides"];
export type HandlerDecl = components["schemas"]["HandlerDecl"];
export type OpDecl = components["schemas"]["OpDecl"];
export type ExecutorDecl = components["schemas"]["ExecutorDecl"];
export type ExtensionPin = components["schemas"]["ExtensionPin"];
export type ExecutorAssetPublish = components["schemas"]["ExecutorAssetPublish"];
export type FleetTicket = components["schemas"]["FleetTicket"];
export type HostObservedState = components["schemas"]["ObservedState"];
export type HostHealth = components["schemas"]["HostHealth"];
export type ReleaseFlow = components["schemas"]["ReleaseFlow"];
export type ReleaseFlowDay = components["schemas"]["ReleaseFlowDay"];
export type ReleaseFlowRegression = components["schemas"]["ReleaseFlowRegression"];
export type HostTransitions = components["schemas"]["HostTransitions"];
export type HostTransition = components["schemas"]["HostTransition"];
export type SelfUpdateStatus = components["schemas"]["SelfUpdateStatus"];export type HostHistory = components["schemas"]["HostHistory"];
export type InstallJobRow = components["schemas"]["InstallJobRow"];
export type AuditEventRow = components["schemas"]["AuditEventRow"];
export type MeResponse = components["schemas"]["MeResponse"];
export type AuthConfig = components["schemas"]["AuthConfig"];
export type LabLoginResponse = components["schemas"]["LabLoginResponse"];
export type HostKeyInfo = components["schemas"]["HostKeyInfo"];
export type HostKeyIssued = components["schemas"]["HostKeyIssued"];
export type ArtifactUploadResponse = components["schemas"]["ArtifactUploadResponse"];
export type DryRunPreview = components["schemas"]["FleetPreviewResult"];
export type DryRunHostOutcome = components["schemas"]["FleetPreviewHostSample"];
export type FleetBatchConfirmResponse = components["schemas"]["BatchConfirmResponse"];
export type OperatorAction = components["schemas"]["OperatorAction"];
export type OperatorActionSkip = components["schemas"]["BatchConfirmSkip"];
export type OperatorActionConfirmable = components["schemas"]["BatchConfirmCandidate"];
export type Parameter = components["schemas"]["Parameter"];
export type ParameterConstraints = components["schemas"]["ParameterConstraints"];
export type ConceptRef = components["schemas"]["ConceptRef"];
export type ParameterCatalog = components["schemas"]["ParameterCatalog"];
export type ParameterCoverage = components["schemas"]["ParameterCoverage"];
export type HostParameters = components["schemas"]["HostParameters"];
export type CollectionState = components["schemas"]["CollectionState"];
export type CollectionRequirement = components["schemas"]["CollectionRequirement"];
export type CollectionEntry = components["schemas"]["CollectionEntry"];
export type ParameterAdmission = components["schemas"]["ParameterAdmission"];
export type ProviderAdmission = components["schemas"]["ProviderAdmission"];
export type AdmissionDetail = components["schemas"]["AdmissionDetail"];
export type AdmissionTransitionRequest = components["schemas"]["AdmissionTransitionRequest"];
export type AdmissionTransitionResult = components["schemas"]["AdmissionTransitionResult"];
export type AdmissionProposalRequest = components["schemas"]["AdmissionProposalRequest"];
export type ProviderTransitionRequest = components["schemas"]["ProviderTransitionRequest"];
export type ExtensionAdmissionAssessment =
  components["schemas"]["ExtensionAdmissionAssessment"];
export type ExtensionAdmissionEdge = components["schemas"]["ExtensionAdmissionEdge"];
export type Notification = components["schemas"]["Notification"];
export type NotificationCount = components["schemas"]["NotificationCount"];
export type NotificationAck = components["schemas"]["NotificationAck"];
export type NotificationAckAll = components["schemas"]["NotificationAckAll"];

export type ArtifactKind = "delivery" | "executor" | "pack" | "other";

export function joinPath(base: string, ...parts: string[]): string {
  let out = base.replace(/\/+$/, "");
  for (const p of parts) {
    const seg = p.replace(/^\/+|\/+$/g, "");
    if (seg) out = `${out}/${seg}`;
  }
  return out;
}

export type ApiErrorPayload = {
  code?: string;
  message?: string;
  owner?: string;
  parameterId?: string;
  schemaVersion?: number;
  /** Best-effort contract field named by a `contract-invalid` refusal. */
  field?: string;
  /** Full shared-validator detail for a `contract-invalid` refusal. */
  detail?: string;
  replacedBy?: number;
  impact?: { entries: string[]; releases: string[]; hosts: string[] };
  impactDigest?: string;
  proposed?: { parameterId: string; schemaVersion: number; state: string }[];
};

export class ApiError extends Error {
  status: number;
  payload?: ApiErrorPayload;

  constructor(status: number, message: string, payload?: ApiErrorPayload) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.payload = payload;
  }
}

function readCookie(name: string): string {
  for (const part of document.cookie.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) {
      return decodeURIComponent(rest.join("="));
    }
  }
  return "";
}

function isUnsafeMethod(method: string): boolean {
  return ["POST", "PUT", "PATCH", "DELETE"].includes(method.toUpperCase());
}

function notifyUnauthorized(): void {
  window.dispatchEvent(new Event("relando:unauthorized"));
}

export function requestHeaders(
  settings: PortalSettings,
  method: string,
  extra?: HeadersInit,
): HeadersInit {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (settings.role) {
    headers["X-Relando-Lab-Role"] = settings.role;
  }
  if (isUnsafeMethod(method)) {
    const csrf = readCookie("rm_csrf");
    if (csrf) {
      headers["X-Relando-CSRF"] = csrf;
    }
  }
  if (extra) {
    const e = new Headers(extra);
    e.forEach((v, k) => {
      headers[k] = v;
    });
  }
  return headers;
}

async function readError(res: Response): Promise<string> {
  const body = await res.text();
  return body.trim() || res.statusText;
}

async function requestJson<T>(
  settings: PortalSettings,
  path: string,
  init?: RequestInit,
): Promise<T> {
  const url = joinPath(settings.engineBaseUrl, path);
  const method = init?.method ?? "GET";
  const headers = requestHeaders(settings, method, init?.headers);
  const res = await fetch(url, {
    ...init,
    method,
    headers,
    credentials: "same-origin",
  });
  if (res.status === 401) {
    notifyUnauthorized();
  }
  if (!res.ok) {
    const text = await res.text();
    let payload: ApiErrorPayload | undefined;
    if (text.trim().startsWith("{")) {
      try {
        payload = JSON.parse(text) as ApiErrorPayload;
      } catch {
        payload = undefined;
      }
    }
    throw new ApiError(
      res.status,
      payload?.message?.trim() || text.trim() || res.statusText,
      payload,
    );
  }
  if (res.status === 204) {
    return undefined as T;
  }
  const text = await res.text();
  if (!text) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

export async function getMe(
  settings: PortalSettings,
  signal?: AbortSignal,
): Promise<MeResponse> {
  return requestJson<MeResponse>(settings, "me", { signal });
}

export async function getAuthConfig(
  settings: PortalSettings,
  signal?: AbortSignal,
): Promise<AuthConfig> {
  return requestJson<AuthConfig>(settings, "auth/config", { signal });
}

export async function labLogin(
  settings: PortalSettings,
  apiKey: string,
  role?: string,
): Promise<LabLoginResponse> {
  return requestJson<LabLoginResponse>(settings, "auth/lab", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ apiKey, role }),
  });
}

export async function logout(settings: PortalSettings): Promise<void> {
  await requestJson<void>(settings, "auth/logout", { method: "POST" });
}

export async function listHostKeys(
  settings: PortalSettings,
  hostId: string,
  signal?: AbortSignal,
): Promise<HostKeyInfo[]> {
  const rows = await requestJson<HostKeyInfo[]>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/keys`,
    { signal },
  );
  return Array.isArray(rows) ? rows : [];
}

export async function issueHostKey(
  settings: PortalSettings,
  hostId: string,
  label?: string,
): Promise<HostKeyIssued> {
  return requestJson<HostKeyIssued>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/keys`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label }),
    },
  );
}

export async function rotateHostKey(
  settings: PortalSettings,
  hostId: string,
  keyId?: string,
  graceSeconds = 300,
): Promise<HostKeyIssued> {
  return requestJson<HostKeyIssued>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/keys/rotate`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keyId, graceSeconds }),
    },
  );
}

export async function revokeHostKey(
  settings: PortalSettings,
  hostId: string,
  keyId: string,
): Promise<void> {
  await requestJson<void>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/keys/${encodeURIComponent(keyId)}/revoke`,
    { method: "POST" },
  );
}

export async function computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const hashBuf = await crypto.subtle.digest("SHA-256", buffer);
  const bytes = new Uint8Array(hashBuf);
  let hex = "";
  for (const b of bytes) {
    hex += b.toString(16).padStart(2, "0");
  }
  return hex;
}

export async function uploadArtifact(
  settings: PortalSettings,
  file: File | Blob,
  kind: ArtifactKind,
): Promise<ArtifactUploadResponse & { localHash: string }> {
  const buf = await file.arrayBuffer();
  const localHash = await computeSha256Hex(buf);
  const res = await fetch(
    joinPath(settings.engineBaseUrl, `artifacts?kind=${encodeURIComponent(kind)}`),
    {
      method: "POST",
      headers: requestHeaders(settings, "POST", {
        "Content-Type": file.type || "application/octet-stream",
      }),
      body: buf,
      credentials: "same-origin",
    },
  );
  if (!res.ok) {
    throw new Error(`Artifact upload failed (${res.status}): ${await readError(res)}`);
  }
  const data = (await res.json()) as ArtifactUploadResponse;
  if (
    data.contentHash &&
    data.contentHash.toLowerCase() !== localHash.toLowerCase()
  ) {
    throw new Error(
      `Artifact digest mismatch: browser computed ${localHash}, server returned ${data.contentHash}`,
    );
  }
  return { ...data, localHash };
}

export async function fetchArtifactText(
  settings: PortalSettings,
  uriOrHash: string,
  maxChars = 65536,
): Promise<string> {
  let targetUrl: string;
  const trimmed = uriOrHash.trim();
  if (/^[a-f0-9]{64}$/i.test(trimmed)) {
    targetUrl = joinPath(settings.engineBaseUrl, `artifacts/${trimmed}/blob`);
  } else if (trimmed.startsWith("/api/rm/v1/")) {
    const suffix = trimmed.slice("/api/rm/v1/".length);
    targetUrl = joinPath(settings.engineBaseUrl, suffix);
  } else if (trimmed.startsWith("s3://")) {
    const m = trimmed.match(/([a-f0-9]{64})/i);
    if (!m) {
      throw new Error(`Cannot stream raw s3:// URI without sha256 digest: ${trimmed}`);
    }
    targetUrl = joinPath(settings.engineBaseUrl, `artifacts/${m[1].toLowerCase()}/blob`);
  } else {
    targetUrl = trimmed;
  }
  const res = await fetch(targetUrl, {
    headers: requestHeaders(settings, "GET", { Accept: "text/plain, */*" }),
    credentials: "same-origin",
  });
  if (!res.ok) {
    throw new Error(`Fetch evidence (${res.status}): ${await readError(res)}`);
  }
  const text = await res.text();
  return text.length > maxChars
    ? `${text.slice(0, maxChars)}\n… [truncated at ${maxChars} chars]`
    : text;
}

export function planStepId(step: PlanStep): string {
  return step.id || "—";
}

export function ineligibleReason(item: NonNullable<DueBundle["ineligible"]>[number]): string {
  const entry = item.entryId || null;
  const reason = item.reason || "";
  return entry ? `${entry}: ${reason}` : reason || "—";
}

export async function fetchParameters(
  settings: PortalSettings,
  signal?: AbortSignal,
): Promise<ParameterCatalog> {
  return requestJson<ParameterCatalog>(settings, "parameters", { signal });
}

export async function listAdmissions(
  settings: PortalSettings,
  opts?: { state?: string; owner?: string; parameter?: string },
  signal?: AbortSignal,
): Promise<ParameterAdmission[]> {
  const qs = new URLSearchParams();
  if (opts?.state) qs.set("state", opts.state);
  if (opts?.owner) qs.set("owner", opts.owner);
  if (opts?.parameter) qs.set("parameter", opts.parameter);
  const suffix = qs.toString()
    ? `catalog/admissions?${qs}`
    : "catalog/admissions";
  const rows = await requestJson<ParameterAdmission[]>(settings, suffix, {
    signal,
  });
  return Array.isArray(rows) ? rows : [];
}

export async function getAdmission(
  settings: PortalSettings,
  parameterId: string,
  schemaVersion: number,
  signal?: AbortSignal,
): Promise<AdmissionDetail> {
  return requestJson<AdmissionDetail>(
    settings,
    `catalog/admissions/${encodeURIComponent(parameterId)}/${schemaVersion}`,
    { signal },
  );
}

export async function transitionAdmission(
  settings: PortalSettings,
  parameterId: string,
  schemaVersion: number,
  body: AdmissionTransitionRequest,
): Promise<AdmissionTransitionResult> {
  return requestJson<AdmissionTransitionResult>(
    settings,
    `catalog/admissions/${encodeURIComponent(parameterId)}/${schemaVersion}/transition`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
}

export async function proposeParameter(
  settings: PortalSettings,
  body: AdmissionProposalRequest,
): Promise<ParameterAdmission> {
  return requestJson<ParameterAdmission>(settings, "catalog/proposals", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function transitionProvider(
  settings: PortalSettings,
  parameterId: string,
  schemaVersion: number,
  packId: string,
  rev: number,
  body: ProviderTransitionRequest,
): Promise<ProviderAdmission> {
  return requestJson<ProviderAdmission>(
    settings,
    `catalog/providers/${encodeURIComponent(parameterId)}/${schemaVersion}/${encodeURIComponent(packId)}/${rev}/transition`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
}

export async function fetchHostParameters(
  settings: PortalSettings,
  hostId: string,
  signal?: AbortSignal,
): Promise<HostParameters> {
  return requestJson<HostParameters>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/parameters`,
    { signal },
  );
}

export async function fetchDue(
  settings: PortalSettings,
  hostId: string,
  signal?: AbortSignal,
): Promise<DueBundle> {
  const data = await requestJson<Partial<DueBundle>>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/due`,
    { signal },
  );
  return {
    plan: data.plan ?? [],
    planDigest: data.planDigest ?? "",
    confirmedPlanDigest: data.confirmedPlanDigest ?? null,
    planNeedsConfirm: Boolean(data.planNeedsConfirm),
    releaseId: data.releaseId ?? "",
    campaignEntryIds: data.campaignEntryIds ?? [],
    ineligible: data.ineligible ?? [],
    pendingConfirm: data.pendingConfirm ?? [],
    queuedOrSuggested: data.queuedOrSuggested ?? [],
    installJobs: data.installJobs ?? [],
    opsJobs: data.opsJobs ?? [],
    enabledPacks: data.enabledPacks ?? [],
    collection: data.collection ?? null,
  };
}

export async function fetchHostHealth(
  settings: PortalSettings,
  hostId: string,
  signal?: AbortSignal,
): Promise<HostHealth> {
  return requestJson<HostHealth>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/health`,
    { signal },
  );
}

export async function fetchHostSelfUpdate(
  settings: PortalSettings,
  hostId: string,
  signal?: AbortSignal,
): Promise<SelfUpdateStatus | null> {
  try {
    return await requestJson<SelfUpdateStatus>(
      settings,
      `hosts/${encodeURIComponent(hostId)}/self-update`,
      { signal },
    );
  } catch (err) {
    if (err instanceof Error && err.message.includes("404")) return null;
    throw err;
  }
}

export async function fetchHostState(
  settings: PortalSettings,
  hostId: string,
  signal?: AbortSignal,
): Promise<HostObservedState> {
  return requestJson<HostObservedState>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/state`,
    { signal },
  );
}

export async function fetchReleaseFlow(
  settings: PortalSettings,
  releaseId: string,
  days = 14,
  signal?: AbortSignal,
): Promise<ReleaseFlow> {
  return requestJson<ReleaseFlow>(
    settings,
    `releases/${encodeURIComponent(releaseId)}/flow?days=${days}`,
    { signal },
  );
}

export async function fetchHostTransitions(
  settings: PortalSettings,
  hostId: string,
  limit = 50,
  signal?: AbortSignal,
): Promise<HostTransitions> {
  return requestJson<HostTransitions>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/transitions?limit=${limit}`,
    { signal },
  );
}

export async function fetchHostHistory(
  settings: PortalSettings,
  hostId: string,
  signal?: AbortSignal,
): Promise<Required<Pick<HostHistory, "hostId" | "installJobs" | "opsJobs" | "events">>> {
  const data = await requestJson<Partial<HostHistory>>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/history`,
    { signal },
  );
  return {
    hostId: data.hostId ?? hostId,
    installJobs: data.installJobs ?? [],
    opsJobs: data.opsJobs ?? [],
    events: data.events ?? [],
  };
}

export async function confirmHostPlan(
  settings: PortalSettings,
  hostId: string,
  planDigest: string,
): Promise<void> {
  await requestJson(settings, `hosts/${encodeURIComponent(hostId)}/plan/confirm`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ planDigest }),
  });
}

export async function confirmFleetBatch(
  settings: PortalSettings,
  hostIds: string[],
  opts?: {
    expectedDigests?: Record<string, string>;
    dryRun?: boolean;
    idempotencyKey?: string;
  },
): Promise<FleetBatchConfirmResponse> {
  return requestJson<FleetBatchConfirmResponse>(settings, "fleet/confirm", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      hostIds,
      expectedDigests: opts?.expectedDigests,
      dryRun: opts?.dryRun,
      idempotencyKey: opts?.idempotencyKey,
    }),
  });
}

export async function listOperatorActions(
  settings: PortalSettings,
  opts?: { status?: string; hostId?: string; releaseId?: string; limit?: number },
  signal?: AbortSignal,
): Promise<OperatorAction[]> {
  const qs = new URLSearchParams();
  if (opts?.status) qs.set("status", opts.status);
  if (opts?.hostId) qs.set("hostId", opts.hostId);
  if (opts?.releaseId) qs.set("releaseId", opts.releaseId);
  if (opts?.limit) qs.set("limit", String(opts.limit));
  const suffix = qs.toString() ? `operator-actions?${qs}` : "operator-actions";
  const rows = await requestJson<OperatorAction[]>(settings, suffix, { signal });
  return Array.isArray(rows) ? rows : [];
}

export async function fetchHostOperatorActions(
  settings: PortalSettings,
  hostId: string,
  limit = 50,
  signal?: AbortSignal,
): Promise<OperatorAction[]> {
  const rows = await requestJson<OperatorAction[]>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/operator-actions?limit=${limit}`,
    { signal },
  );
  return Array.isArray(rows) ? rows : [];
}

export async function getOperatorAction(
  settings: PortalSettings,
  actionId: string,
  signal?: AbortSignal,
): Promise<OperatorAction> {
  return requestJson<OperatorAction>(
    settings,
    `operator-actions/${encodeURIComponent(actionId)}`,
    { signal },
  );
}

export async function listNotifications(
  settings: PortalSettings,
  opts?: { unacked?: boolean; limit?: number },
  signal?: AbortSignal,
): Promise<Notification[]> {
  const qs = new URLSearchParams();
  if (opts?.unacked) qs.set("unacked", "1");
  if (opts?.limit) qs.set("limit", String(opts.limit));
  const suffix = qs.toString() ? `notifications?${qs}` : "notifications";
  const rows = await requestJson<Notification[]>(settings, suffix, { signal });
  return Array.isArray(rows) ? rows : [];
}

export async function fetchUnackedNotificationCount(
  settings: PortalSettings,
  signal?: AbortSignal,
): Promise<number> {
  const body = await requestJson<NotificationCount>(
    settings,
    "notifications/unacked-count",
    { signal },
  );
  return typeof body?.count === "number" ? body.count : 0;
}

export async function ackNotification(
  settings: PortalSettings,
  id: string,
): Promise<NotificationAck> {
  return requestJson<NotificationAck>(
    settings,
    `notifications/${encodeURIComponent(id)}/ack`,
    { method: "POST" },
  );
}

export async function ackAllNotifications(
  settings: PortalSettings,
): Promise<NotificationAckAll> {
  return requestJson<NotificationAckAll>(settings, "notifications/ack-all", {
    method: "POST",
  });
}

export async function confirmJob(
  settings: PortalSettings,
  hostId: string,
  jobId: string,
): Promise<void> {
  await requestJson(settings, `hosts/${encodeURIComponent(hostId)}/jobs/${encodeURIComponent(jobId)}/confirm`, {
    method: "POST",
  });
}

export async function transitionJob(
  settings: PortalSettings,
  hostId: string,
  jobId: string,
  toState: "cancelled" | "queued",
): Promise<void> {
  await requestJson(
    settings,
    `hosts/${encodeURIComponent(hostId)}/jobs/${encodeURIComponent(jobId)}/transitions`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        toState,
        transitionId: crypto.randomUUID(),
      }),
    },
  );
}

export async function listCatalog(
  settings: PortalSettings,
  signal?: AbortSignal,
  opts?: { family?: string; includeDisabled?: boolean },
): Promise<CatalogEntry[]> {
  const qs = new URLSearchParams();
  if (opts?.family) qs.set("family", opts.family);
  if (opts?.includeDisabled) qs.set("includeDisabled", "true");
  const suffix = qs.toString() ? `catalog/entries?${qs}` : "catalog/entries";
  const data = await requestJson<CatalogEntry[]>(settings, suffix, {
    signal,
  });
  return Array.isArray(data) ? data : [];
}

export async function publishCatalog(
  settings: PortalSettings,
  body: CatalogEntryPublish,
): Promise<CatalogEntry> {
  return requestJson<CatalogEntry>(settings, "catalog/entries", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function previewCatalogEntry(
  settings: PortalSettings,
  body: CatalogEntryPublish,
): Promise<DryRunPreview> {
  return requestJson<DryRunPreview>(settings, "catalog/entries/preview", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function disableCatalogEntry(
  settings: PortalSettings,
  entryId: string,
  rev: number,
): Promise<void> {
  await requestJson(
    settings,
    `catalog/entries/${encodeURIComponent(entryId)}/revs/${rev}/disable`,
    { method: "POST" },
  );
}

export async function listReleases(
  settings: PortalSettings,
  signal?: AbortSignal,
): Promise<ReleaseSummary[]> {
  const data = await requestJson<ReleaseSummary[]>(settings, "releases", {
    signal,
  });
  return Array.isArray(data) ? data : [];
}

export async function fetchReleaseDetail(
  settings: PortalSettings,
  releaseId: string,
  signal?: AbortSignal,
): Promise<ReleaseDetail> {
  return requestJson<ReleaseDetail>(
    settings,
    `releases/${encodeURIComponent(releaseId)}`,
    { signal },
  );
}

export async function createRelease(
  settings: PortalSettings,
  body: ReleaseCreate,
): Promise<{ releaseId: string }> {
  return requestJson(settings, "releases", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function previewRelease(
  settings: PortalSettings,
  body: ReleaseCreate,
): Promise<DryRunPreview> {
  return requestJson<DryRunPreview>(settings, "releases/preview", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function patchReleasePolicy(
  settings: PortalSettings,
  releaseId: string,
  policyDoc: ReleasePolicy,
): Promise<ReleaseDetail> {
  const payload: ReleasePolicyUpdate = { policyDoc };
  return requestJson<ReleaseDetail>(
    settings,
    `releases/${encodeURIComponent(releaseId)}/policy`,
    {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    },
  );
}

export async function fetchReleasePacing(
  settings: PortalSettings,
  releaseId: string,
  signal?: AbortSignal,
): Promise<ReleasePacingGauge> {
  return requestJson<ReleasePacingGauge>(
    settings,
    `releases/${encodeURIComponent(releaseId)}/pacing`,
    { signal },
  );
}

export async function createHostOverride(
  settings: PortalSettings,
  hostId: string,
  body: HostOverrideCreate,
): Promise<HostOverride> {
  return requestJson<HostOverride>(
    settings,
    `hosts/${encodeURIComponent(hostId)}/overrides`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
}

export async function deleteHostOverride(
  settings: PortalSettings,
  hostId: string,
  kind: HostOverrideCreate["kind"],
  releaseId?: string,
): Promise<{ hostId: string; releaseId: string; kind: string; deleted: boolean }> {
  const query = releaseId ? `?release=${encodeURIComponent(releaseId)}` : "";
  return requestJson(
    settings,
    `hosts/${encodeURIComponent(hostId)}/overrides/${encodeURIComponent(kind)}${query}`,
    { method: "DELETE" },
  );
}

export async function closeRelease(
  settings: PortalSettings,
  releaseId: string,
): Promise<void> {
  await requestJson(
    settings,
    `releases/${encodeURIComponent(releaseId)}/close`,
    { method: "POST" },
  );
}

export async function createOps(
  settings: PortalSettings,
  body: OpsCreate,
): Promise<{ opsId: string }> {
  return requestJson(settings, "ops", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function listOps(
  settings: PortalSettings,
  limit = 50,
  signal?: AbortSignal,
): Promise<OpsJob[]> {
  const data = await requestJson<OpsJob[]>(settings, `ops?limit=${limit}`, {
    signal,
  });
  return Array.isArray(data) ? data : [];
}

export async function getOps(
  settings: PortalSettings,
  opsId: string,
  signal?: AbortSignal,
): Promise<OpsJob> {
  return requestJson(settings, `ops/${encodeURIComponent(opsId)}`, { signal });
}

export async function listExtensions(
  settings: PortalSettings,
  signal?: AbortSignal,
): Promise<ExtensionGalleryRow[]> {
  return requestJson(settings, "extensions", { signal });
}

export async function fetchExtensionAdmission(
  settings: PortalSettings,
  packId: string,
  rev: number,
  signal?: AbortSignal,
): Promise<ExtensionAdmissionAssessment> {
  return requestJson<ExtensionAdmissionAssessment>(
    settings,
    `extensions/${encodeURIComponent(packId)}/revs/${rev}/admission`,
    { signal },
  );
}

export async function pinExtension(
  settings: PortalSettings,
  packId: string,
  body: { pinnedRev: number; enabled: boolean; updatedBy?: string },
): Promise<ExtensionPin> {
  return requestJson(settings, `extensions/${encodeURIComponent(packId)}/pin`, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function publishExecutor(
  settings: PortalSettings,
  body: ExecutorAssetPublish,
): Promise<ExecutorAssetPublish> {
  return requestJson(settings, "executors", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}
