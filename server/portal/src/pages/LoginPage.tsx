import { useState, type FormEvent } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { ApiError } from "../lib/api";
import { useAuth } from "../lib/auth";
import type { PortalRole } from "../lib/settings";

const ROLE_OPTIONS: { value: PortalRole; label: string }[] = [
  { value: "admin", label: "Admin (all roles)" },
  { value: "fleet", label: "Fleet-only (read-only)" },
  { value: "publish", label: "Publish (catalog, releases, gallery + fleet)" },
  { value: "ops", label: "Ops (confirm, cancel, dispatch + fleet)" },
];

function sanitizeNext(raw: string | null): string {
  const next = (raw ?? "").trim();
  if (!next.startsWith("/") || next.startsWith("//") || next.includes("\\")) {
    return "/";
  }
  return next;
}

const ERROR_LABELS: Record<string, string> = {
  oidc_disabled: "OIDC is not configured on this Engine.",
  oidc_denied: "The identity provider denied the sign-in.",
  oidc_state: "The sign-in state expired or did not match. Try again.",
  oidc_code: "The identity provider did not return an authorization code.",
  oidc_exchange: "The Engine could not exchange the authorization code.",
  oidc_verify: "The identity token could not be verified.",
  oidc_session: "The Engine could not create a session.",
  oidc_unavailable: "The identity provider is not reachable right now.",
};

export function LoginPage() {
  const {
    config,
    authenticated,
    loading,
    loginLab,
    settings,
    error: authError,
  } = useAuth();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const next = sanitizeNext(params.get("next"));
  const errorCode = params.get("error") ?? "";
  const [apiKey, setApiKey] = useState("");
  const [role, setRole] = useState<PortalRole>(settings.role);
  const [error, setError] = useState<string | null>(
    ERROR_LABELS[errorCode] ?? null,
  );
  const [busy, setBusy] = useState(false);

  if (authenticated) {
    return <Navigate to={next} replace />;
  }
  if (loading && !config) {
    return (
      <div className="login-page">
        <div className="card kv-card login-card">
          <p className="note">Checking session…</p>
        </div>
      </div>
    );
  }

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!apiKey.trim()) {
      setError("Enter the lab API key.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await loginLab(apiKey.trim(), role);
      navigate(next, { replace: true });
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 401
          ? "The Engine rejected that key."
          : err instanceof Error
            ? err.message
            : String(err),
      );
    } finally {
      setBusy(false);
    }
  };

  const oidc = config?.mode === "oidc";
  const oidcBase = settings.engineBaseUrl.replace(/\/+$/, "");
  const oidcHref = `${oidcBase}/auth/login?next=${encodeURIComponent(next)}`;

  return (
    <div className="login-page">
      <div className="card kv-card login-card">
        <h1>Sign in</h1>
        <p className="note">
          Relando Portal sessions are HttpOnly cookies issued by the Engine.
          Credentials are never stored in this browser.
        </p>

        {loading ? <p className="note">Checking session…</p> : null}
        {authError ? (
          <div className="banner error" role="alert">
            {authError}
          </div>
        ) : null}
        {error ? (
          <div className="banner error" role="alert">
            {error}
          </div>
        ) : null}

        {oidc ? (
          <>
            <p className="note">
              Identity provider: <code>{config?.issuer ?? "configured"}</code>
            </p>
            <a className="btn" href={oidcHref}>
              Sign in with IdP
            </a>
          </>
        ) : (
          <form className="form-panel" onSubmit={onSubmit}>
            <label htmlFor="labApiKey">Lab API key</label>
            <input
              id="labApiKey"
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder="dev-key"
              autoComplete="current-password"
            />
            <label htmlFor="labRole">Lab role simulation</label>
            <select
              id="labRole"
              value={role}
              onChange={(e) => setRole(e.target.value as PortalRole)}
            >
              {ROLE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <button type="submit" disabled={busy}>
              {busy ? "Signing in…" : "Sign in"}
            </button>
          </form>
        )}

        <p className="note" style={{ marginTop: 16 }}>
          <a href="/">Return to Fleet</a>
        </p>
      </div>
    </div>
  );
}
