import { useEffect, useState } from "react";
import { fetchParameters, listExtensions } from "./api";
import { useAuth } from "./auth";
import { fetchFleet } from "./fleet";
import { fleetUrl, type PortalSettings } from "./settings";

const CORE_EXECUTORS = ["exec.statement_batch", "exec.demo.wasm"];
const FALLBACK_DIMS = [
  "db.engine.version",
  "dbEngineVersion",
  "sql.shared",
  "net.shared",
  "entryApplied",
];

export function useHostSuggestions(settings: PortalSettings): string[] {
  const [hosts, setHosts] = useState<string[]>([]);
  const { authenticated } = useAuth();

  useEffect(() => {
    if (!authenticated) {
      setHosts([]);
      return;
    }
    const ac = new AbortController();
    void (async () => {
      try {
        const snap = await fetchFleet(fleetUrl(settings), ac.signal);
        setHosts(snap.hosts.map((h) => h.hostId));
      } catch {
        if (!ac.signal.aborted) setHosts([]);
      }
    })();
    return () => ac.abort();
  }, [settings, authenticated]);

  return hosts;
}

export function useExecutorSuggestions(settings: PortalSettings): string[] {
  const [executors, setExecutors] = useState<string[]>(CORE_EXECUTORS);
  const { authenticated } = useAuth();

  useEffect(() => {
    if (!authenticated) {
      setExecutors(CORE_EXECUTORS);
      return;
    }
    const ac = new AbortController();
    void (async () => {
      try {
        const rows = await listExtensions(settings, ac.signal);
        setExecutors([
          ...CORE_EXECUTORS,
          ...rows.map((r) => r.packId).filter((id) => !CORE_EXECUTORS.includes(id)),
        ]);
      } catch {
        if (!ac.signal.aborted) setExecutors(CORE_EXECUTORS);
      }
    })();
    return () => ac.abort();
  }, [settings, authenticated]);

  return executors;
}

export function useParameterSuggestions(settings: PortalSettings): string[] {
  const [dims, setDims] = useState<string[]>(FALLBACK_DIMS);
  const { authenticated } = useAuth();

  useEffect(() => {
    if (!authenticated) {
      setDims(FALLBACK_DIMS);
      return;
    }
    const ac = new AbortController();
    void (async () => {
      try {
        const catalog = await fetchParameters(settings, ac.signal);
        const next = [
          ...catalog.parameters.map((p) => p.id),
          ...catalog.legacyDims,
        ];
        setDims([...new Set(next)].sort());
      } catch {
        if (!ac.signal.aborted) setDims(FALLBACK_DIMS);
      }
    })();
    return () => ac.abort();
  }, [settings, authenticated]);

  return dims;
}
