import type {
  BatchConfirmResponse,
  DemoState,
  HostDetail,
  SessionStatus,
  StartResponse,
} from "./types";

const BASE = (
  (import.meta.env.VITE_DEMO_API as string | undefined) ??
  "https://demo-api.relando.fatter.dev"
).replace(/\/$/, "");

export class ApiError extends Error {
  status: number;
  body: string;

  constructor(status: number, body: string) {
    super(body || `HTTP ${status}`);
    this.status = status;
    this.body = body;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("X-Demo-Client", "web");
  if (init?.body) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(BASE + path, {
    ...init,
    headers,
    credentials: "include",
  });
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    throw new ApiError(res.status, body);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export function sessionStatus(): Promise<SessionStatus> {
  return request<SessionStatus>("/v1/session/status");
}

export function startSession(): Promise<StartResponse> {
  return request<StartResponse>("/v1/session", { method: "POST" });
}

export function getState(): Promise<DemoState> {
  return request<DemoState>("/v1/state");
}

export function getHost(hostId: string): Promise<HostDetail> {
  return request<HostDetail>(`/v1/hosts/${encodeURIComponent(hostId)}`);
}

export function confirmPlan(body: {
  hostIds: string[];
  expectedDigests: Record<string, string>;
  dryRun: boolean;
}): Promise<BatchConfirmResponse> {
  return request<BatchConfirmResponse>("/v1/confirm", {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export function resetSession(): Promise<StartResponse> {
  return request<StartResponse>("/v1/reset", { method: "POST" });
}

export function endSession(): Promise<void> {
  return request<void>("/v1/end", { method: "POST" });
}
