export type HostState = {
  hostId: string;
  name: string;
  version: string;
  state: string;
  reason?: string;
  planLen: number;
  planDigest?: string;
  planNeedsConfirm: boolean;
  lastSeenAt?: string;
  collecting?: boolean;
  collectionState?: string;
  collectionRequirements?: number;
  collectingEntries?: number;
  nextAction?: string;
  nextActionReason?: string;
  policyReason?: string;
  liveness?: string;
  stateSince?: string;
  fail?: boolean;
  late?: boolean;
  ineligible?: boolean;
};

export type Scenario = {
  entryId: string;
  entryRev: number;
  build: string;
  releaseLabel: string;
  policy: Record<string, unknown>;
  artifact: { contentHash: string; storageUri: string; size: number };
  hosts: Array<{
    name: string;
    version: string;
    collecting?: boolean;
    fail?: boolean;
    late?: boolean;
    ineligible?: boolean;
  }>;
  expected: {
    total: number;
    eligible: number;
    ineligible: number;
    collecting: number;
    late: number;
  };
};

export type TraceEvent = {
  at: string;
  actor: "engine" | "agent" | "operator" | "demo";
  kind: string;
  hostId?: string;
  title: string;
  detail?: string;
  payload?: unknown;
};

export type DemoState = {
  cycleId: string;
  releaseId: string;
  build: string;
  entryRev: number;
  label: string;
  startedAt: string;
  hosts: HostState[];
  counts: Record<string, number>;
  trace: TraceEvent[];
  scenario: Scenario;
  confirmable: string[];
  engineOk: boolean;
  lease?: { expiresAt?: string };
};

export type Due = {
  plan?: unknown[];
  planDigest?: string;
  planNeedsConfirm?: boolean;
  ineligible?: Array<{ reason: string; entryId?: string }>;
  installJobs?: Array<{
    jobId: string;
    hostId: string;
    entryId: string;
    rev: number;
    state: string;
    releaseId?: string;
  }>;
  collection?: {
    state: string;
    requirements: Array<{
      parameterId: string;
      endpointId?: string;
      providerRef: string;
      reason: string;
      detail?: string;
      blocks?: string[];
    }>;
  };
  probePlan?: {
    requests: Array<{
      parameterId: string;
      schemaVersion: number;
      providerRef: string;
      endpointId?: string;
      contractDigest?: string;
    }>;
  };
  supplyLockDigest?: string;
  releaseId?: string;
};

export type HostDetail = {
  host: HostState;
  due: Due;
  parameters: {
    parameters?: Array<{
      parameterId: string;
      schemaVersion: number;
      endpointId?: string;
      status: string;
      value?: unknown;
      providerRef?: string;
      known?: boolean;
    }>;
  };
  history: {
    installJobs?: Array<Record<string, unknown>>;
    events?: Array<Record<string, unknown>>;
  };
};

export type BatchConfirmResponse = {
  batchId?: string;
  confirmedHosts?: string[];
  jobsQueued?: number;
  skipped?: Array<{
    hostId: string;
    reason: string;
    currentDigest?: string;
    expectedDigest?: string;
    detail?: string;
  }>;
  confirmable?: Array<{
    hostId: string;
    planDigest: string;
    planLen: number;
    releaseId?: string;
  }>;
  dryRun?: boolean;
};

export type SessionStatus = {
  state: "free" | "starting" | "ready" | "busy" | "error" | "expired";
  expiresAt?: string;
  warmUntil?: string;
  busy?: boolean;
  error?: string;
};

export type StartResponse = {
  state?: string;
  expiresAt?: string;
  cycleId?: string;
  releaseId?: string;
};
