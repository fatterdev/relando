import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { Link, Navigate, useLocation } from "react-router-dom";
import {
  ApiError,
  getAuthConfig,
  getMe,
  labLogin,
  logout as apiLogout,
  type AuthConfig,
  type MeResponse,
} from "./api";
import {
  loadSettings,
  saveSettings,
  SETTINGS_CHANGED_EVENT,
  type PortalRole,
  type PortalSettings,
} from "./settings";

type AuthContextValue = {
  settings: PortalSettings;
  config: AuthConfig | null;
  me: MeResponse | null;
  loading: boolean;
  error: string | null;
  authenticated: boolean;
  actor: string;
  roles: string[];
  authMode: "lab-key" | "oidc" | "disconnected";
  via: string;
  hasRole: (required: PortalRole) => boolean;
  refreshMe: () => Promise<void>;
  loginLab: (apiKey: string, role?: PortalRole) => Promise<void>;
  logout: () => Promise<void>;
};

const AuthContext = createContext<AuthContextValue | null>(null);

function expandRoles(rawRoles: string[]): Set<string> {
  const out = new Set<string>();
  for (const r of rawRoles) {
    const clean = r.trim().toLowerCase();
    if (!clean) continue;
    out.add(clean);
    if (clean === "admin") {
      out.add("fleet");
      out.add("publish");
      out.add("ops");
    } else if (clean === "publish" || clean === "ops") {
      out.add("fleet");
    }
  }
  return out;
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [settings, setSettings] = useState<PortalSettings>(() => loadSettings());
  const [config, setConfig] = useState<AuthConfig | null>(null);
  const [me, setMe] = useState<MeResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const refreshSettings = () => setSettings(loadSettings());
    const clearIdentity = () => setMe(null);
    window.addEventListener(SETTINGS_CHANGED_EVENT, refreshSettings);
    window.addEventListener("storage", refreshSettings);
    window.addEventListener("relando:unauthorized", clearIdentity);
    return () => {
      window.removeEventListener(SETTINGS_CHANGED_EVENT, refreshSettings);
      window.removeEventListener("storage", refreshSettings);
      window.removeEventListener("relando:unauthorized", clearIdentity);
    };
  }, []);

  const fetchIdentity = useCallback(
    async (signal?: AbortSignal, override?: PortalSettings) => {
      const current = override ?? settings;
      setLoading(true);
      try {
        const cfg = await getAuthConfig(current, signal);
        if (signal?.aborted) return;
        setConfig(cfg);
        try {
          const identity = await getMe(current, signal);
          if (signal?.aborted) return;
          setMe(identity);
          setError(null);
        } catch (err) {
          if (signal?.aborted) return;
          if (err instanceof ApiError && err.status === 401) {
            setMe(null);
            setError(null);
          } else {
            setMe(null);
            setError(messageOf(err));
          }
        }
      } catch (err) {
        if (signal?.aborted) return;
        setConfig(null);
        setMe(null);
        setError(messageOf(err));
      } finally {
        if (!signal?.aborted) {
          setLoading(false);
        }
      }
    },
    [settings],
  );

  useEffect(() => {
    const ac = new AbortController();
    void fetchIdentity(ac.signal);
    return () => ac.abort();
  }, [fetchIdentity]);

  const effectiveRoles = useMemo(
    () => expandRoles(me?.roles ?? []),
    [me],
  );

  const hasRole = useCallback(
    (required: PortalRole) => effectiveRoles.has(required),
    [effectiveRoles],
  );

  const loginLab = useCallback(
    async (apiKey: string, role?: PortalRole) => {
      await labLogin(settings, apiKey, role);
      const next = role ? { ...settings, role } : settings;
      if (role && role !== settings.role) {
        saveSettings(next);
      }
      await fetchIdentity(undefined, next);
    },
    [settings, fetchIdentity],
  );

  const logout = useCallback(async () => {
    try {
      await apiLogout(settings);
    } catch {
      // Local sign-out still wins even if the Engine session already expired.
    } finally {
      setMe(null);
      setError(null);
    }
  }, [settings]);

  const authMode: "lab-key" | "oidc" | "disconnected" = me
    ? (config?.mode ?? me.authMode)
    : "disconnected";

  const value = useMemo<AuthContextValue>(
    () => ({
      settings,
      config,
      me,
      loading,
      error,
      authenticated: me !== null,
      actor: me?.actor || me?.subject || "operator",
      roles: [...effectiveRoles],
      authMode,
      via: me?.via ?? "",
      hasRole,
      refreshMe: () => fetchIdentity(),
      loginLab,
      logout,
    }),
    [
      settings,
      config,
      me,
      loading,
      error,
      effectiveRoles,
      authMode,
      hasRole,
      fetchIdentity,
      loginLab,
      logout,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside <AuthProvider>");
  }
  return ctx;
}

export function RequireRole({
  role,
  children,
}: {
  role: PortalRole;
  children: ReactNode;
}) {
  const { hasRole, roles, authMode, authenticated, loading } = useAuth();
  const location = useLocation();
  if (loading) {
    return (
      <div className="card kv-card" style={{ marginTop: 12 }}>
        <p className="note">Checking session…</p>
      </div>
    );
  }
  if (!authenticated) {
    const next = encodeURIComponent(location.pathname + location.search);
    return <Navigate to={`/login?next=${next}`} replace />;
  }
  if (hasRole(role)) {
    return <>{children}</>;
  }
  return (
    <div className="card kv-card" role="alert" style={{ marginTop: 12 }}>
      <h2 className="section-title" style={{ marginTop: 0 }}>
        Insufficient permissions
      </h2>
      <p className="note" style={{ fontSize: 13, marginTop: 4 }}>
        This view requires the <code>{role}</code> role. Your current session
        carries:{" "}
        <code>{roles.length > 0 ? roles.join(", ") : "none"}</code>.
      </p>
      <p className="detail-actions">
        <Link className="btn secondary" to="/">
          Return to Fleet
        </Link>
        {authMode !== "oidc" ? (
          <Link className="btn secondary" to="/settings">
            Switch Lab Role in Settings
          </Link>
        ) : null}
      </p>
    </div>
  );
}
