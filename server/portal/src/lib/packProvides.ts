import type {
  ExtensionGalleryRow,
  HandlerDecl,
  PackProvides,
} from "./api";

export type RiskLevel = "high" | "very-high";

// ADR-0010 §4 (capability surface) and §9 (high-risk grants), narrowed by the
// D13 read-class retier: probe reads (store_read, os_read, fs_read) enable
// through per-pack grants under operator review. Write/spawn/network grants
// keep the sign-off gate. net_tcp is a separate, very-high-risk grant and is
// not part of the default Agent host profile.
export const HIGH_RISK_CAPABILITIES: Record<string, RiskLevel> = {
  tool_run: "high",
  store_exec: "high",
  net_http: "high",
  net_tcp: "very-high",
};

export function isCoreOp(op: string): boolean {
  return !op.startsWith("ext.");
}

export function providesCapabilities(provides: PackProvides): string[] {
  const out = new Set<string>();
  for (const handler of provides.handlers ?? []) {
    for (const capability of handler.capabilities ?? []) out.add(capability);
  }
  for (const op of provides.ops ?? []) {
    for (const capability of op.capabilities ?? []) out.add(capability);
  }
  for (const executor of provides.executors ?? []) {
    for (const capability of executor.capabilities ?? []) out.add(capability);
  }
  for (const probe of provides.probes ?? []) {
    for (const capability of probe.capabilities ?? []) out.add(capability);
  }
  return [...out];
}

export function coreOpHandlers(
  provides: PackProvides | undefined,
): HandlerDecl[] {
  if (!provides) return [];
  return (provides.handlers ?? []).filter((handler) =>
    isCoreOp(handler.op),
  );
}

export function isInertProvides(provides: PackProvides): boolean {
  return (
    (provides.handlers ?? []).length === 0 &&
    (provides.ops ?? []).length === 0 &&
    (provides.executors ?? []).length === 0 &&
    (provides.probes ?? []).length === 0
  );
}

export function riskCapabilities(
  capabilities: Iterable<string>,
): { name: string; level: RiskLevel }[] {
  const seen = new Set<string>();
  const out: { name: string; level: RiskLevel }[] = [];
  for (const name of capabilities) {
    const level = HIGH_RISK_CAPABILITIES[name];
    if (!level || seen.has(name)) continue;
    seen.add(name);
    out.push({ name, level });
  }
  return out;
}

// Pack-level capabilities are the server's stable union across latest and
// pinned revs. Entry capabilities are folded in as a defensive fallback for
// rows indexed before the pack-level union existed.
export function knownPackCapabilities(row: ExtensionGalleryRow): string[] {
  const capabilities = new Set<string>(row.capabilities ?? []);
  for (const provides of [row.latestProvides, row.pinnedProvides]) {
    if (!provides) continue;
    for (const capability of providesCapabilities(provides)) {
      capabilities.add(capability);
    }
  }
  return [...capabilities];
}

export function knownCoreOpHandlers(row: ExtensionGalleryRow): HandlerDecl[] {
  const seen = new Set<string>();
  const out: HandlerDecl[] = [];
  for (const provides of [row.latestProvides, row.pinnedProvides]) {
    for (const handler of coreOpHandlers(provides)) {
      const key = `${handler.id}:${handler.op}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push(handler);
    }
  }
  return out;
}

export function providesAtRev(
  row: ExtensionGalleryRow,
  rev: number,
): PackProvides | undefined {
  if (rev === row.latestRev && row.latestProvides) return row.latestProvides;
  if (row.pinnedRev != null && rev === row.pinnedRev) {
    return row.pinnedProvides;
  }
  return undefined;
}

export type PinAssessment = {
  requiresConfirm: boolean;
  targetKnown: boolean;
  highRisk: { name: string; level: RiskLevel }[];
  coreHandlers: HandlerDecl[];
  unindexed: boolean;
};

// Pinning a pack with declared high-risk capabilities, a handler for a core
// op, or no indexed provides for the target rev must be an explicit choice.
export function assessPin(
  row: ExtensionGalleryRow,
  rev: number,
): PinAssessment {
  const target = providesAtRev(row, rev);
  const highRisk = riskCapabilities(knownPackCapabilities(row));
  const coreHandlers = knownCoreOpHandlers(row);
  const unindexed = target === undefined && row.format === "archive";
  return {
    requiresConfirm:
      highRisk.length > 0 || coreHandlers.length > 0 || unindexed,
    targetKnown: target !== undefined,
    highRisk,
    coreHandlers,
    unindexed,
  };
}
