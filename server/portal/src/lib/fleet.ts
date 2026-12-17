import type { components } from "./api.gen";
import { loadSettings } from "./settings";

export type FleetHost = components["schemas"]["FleetRow"];
export type FleetSnapshot = components["schemas"]["FleetSnapshot"];

export async function fetchFleet(
  url: string,
  signal?: AbortSignal,
): Promise<FleetSnapshot> {
  const current = loadSettings();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (current.role) {
    headers["X-Relando-Lab-Role"] = current.role;
  }
  const res = await fetch(url, {
    headers,
    signal,
    credentials: "same-origin",
  });
  if (res.status === 401) {
    window.dispatchEvent(new Event("relando:unauthorized"));
  }
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`Fleet ${res.status}: ${body || res.statusText}`);
  }
  const data = (await res.json()) as FleetSnapshot;
  return {
    hosts: Array.isArray(data.hosts) ? data.hosts : [],
    at: data.at,
  };
}

export function countStale(hosts: FleetHost[]): number {
  let n = 0;
  for (const h of hosts) {
    if (h.stale) n += 1;
  }
  return n;
}

// isAttention is the multi-signal watchlist predicate: hosts needing an
// operator look — stale reports, stuck jobs, failed/ineligible/missing
// alignment, or any fleet reason (P16/release policy). Collecting is the normal
// read-only phase before execution (the Agent re-reads on its next tick), so it
// is not an operator problem unless the report is stale or the job is stuck.
export function isAttention(h: FleetHost): boolean {
  if (Boolean(h.stale) || Boolean(h.jobStuck) || Boolean(h.actionStuck)) return true;
  if (h.state === "collecting") return false;
  return (
    Boolean(h.reason) ||
    h.state === "failed" ||
    h.state === "ineligible" ||
    h.state === "missing"
  );
}

export function countActionStuck(hosts: FleetHost[]): number {
  let n = 0;
  for (const h of hosts) {
    if (h.actionStuck) n += 1;
  }
  return n;
}

export function countAttention(hosts: FleetHost[]): number {
  let n = 0;
  for (const h of hosts) {
    if (isAttention(h)) n += 1;
  }
  return n;
}

export function countByState(hosts: FleetHost[]): Record<string, number> {
  const counts: Record<string, number> = {
    satisfied: 0,
    partial: 0,
    collecting: 0,
    missing: 0,
    "pending-confirm": 0,
    queued: 0,
    installing: 0,
    "reboot-pending": 0,
    ineligible: 0,
    failed: 0,
    "lease-held": 0,
  };
  for (const h of hosts) {
    if (h.state in counts) {
      counts[h.state] += 1;
    }
  }
  return counts;
}
