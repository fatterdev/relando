import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import {
  issueHostKey,
  listHostKeys,
  revokeHostKey,
  rotateHostKey,
  type HostKeyInfo,
  type HostKeyIssued,
} from "../lib/api";
import { useAuth } from "../lib/auth";
import { formatLocalTime } from "../lib/format";
import {
  loadSettings,
  saveSettings,
  type PortalRole,
  type PortalSettings,
} from "../lib/settings";

const ROLE_OPTIONS: { value: PortalRole; label: string }[] = [
  { value: "admin", label: "Admin (all roles)" },
  { value: "fleet", label: "Fleet-only (read-only)" },
  { value: "publish", label: "Publish (catalog, releases, gallery + fleet)" },
  { value: "ops", label: "Ops (confirm, cancel, dispatch + fleet)" },
];

export function SettingsPage() {
  const {
    me,
    authMode,
    via,
    authenticated,
    hasRole,
    logout,
    error: authError,
  } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState<PortalSettings>(() => loadSettings());
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);

  const canManageKeys = authenticated && hasRole("ops");
  const [keyHost, setKeyHost] = useState("");
  const [keys, setKeys] = useState<HostKeyInfo[]>([]);
  const [issued, setIssued] = useState<HostKeyIssued | null>(null);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [keyNote, setKeyNote] = useState<string | null>(null);
  const [keyBusy, setKeyBusy] = useState(false);

  const refreshKeys = useCallback(async () => {
    if (!canManageKeys || !keyHost.trim()) {
      setKeys([]);
      return;
    }
    setKeyError(null);
    try {
      setKeys(await listHostKeys(form, keyHost.trim()));
    } catch (err) {
      setKeys([]);
      setKeyError(err instanceof Error ? err.message : String(err));
    }
  }, [canManageKeys, form, keyHost]);

  useEffect(() => {
    void refreshKeys();
  }, [refreshKeys]);

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    const next: PortalSettings = {
      engineBaseUrl: form.engineBaseUrl.trim() || "/api/rm/v1",
      preferSse: form.preferSse,
      role: form.role,
    };
    saveSettings(next);
    setForm(next);
    setSaved(true);
  };

  const onSignOut = async () => {
    setBusy(true);
    try {
      await logout();
      navigate("/login", { replace: true });
    } finally {
      setBusy(false);
    }
  };

  const runKeyAction = async (action: () => Promise<HostKeyIssued | void>) => {
    setKeyBusy(true);
    setKeyError(null);
    setKeyNote(null);
    try {
      const result = await action();
      if (result && "token" in result) {
        setIssued(result);
        setKeyNote(
          "Copy the token now — the Engine stores only its hash and cannot show it again.",
        );
      } else {
        setIssued(null);
        setKeyNote("Key revoked.");
      }
      await refreshKeys();
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : String(err));
    } finally {
      setKeyBusy(false);
    }
  };

  const copyIssued = async () => {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(issued.token);
      setKeyNote("Token copied to the clipboard.");
    } catch {
      setKeyNote("Clipboard unavailable — select and copy the token manually.");
    }
  };

  return (
    <>
      <h1>Settings</h1>
      {me ? (
        <div className="card kv-card" style={{ marginBottom: 16 }}>
          <dl className="kv">
            <dt>Authenticated subject</dt>
            <dd>
              <code>{me.subject}</code>
            </dd>
            <dt>Audit actor</dt>
            <dd>
              <code>{me.actor}</code>
            </dd>
            <dt>Auth mode</dt>
            <dd>
              <span className="chip live" style={{ marginLeft: 0 }}>
                {authMode}
              </span>
              {via ? <span className="note"> via {via}</span> : null}
            </dd>
            <dt>Server-enforced roles</dt>
            <dd>
              {me.roles.length > 0 ? (
                me.roles.map((r) => (
                  <span
                    key={r}
                    className="chip"
                    style={{ marginLeft: 0, marginRight: 6 }}
                  >
                    {r}
                  </span>
                ))
              ) : (
                "—"
              )}
            </dd>
          </dl>
          <p className="detail-actions">
            <button
              type="button"
              className="btn secondary"
              onClick={() => void onSignOut()}
              disabled={busy}
            >
              {busy ? "Signing out…" : "Sign out"}
            </button>
          </p>
        </div>
      ) : authError ? (
        <div className="banner error" role="alert">
          Identity check failed: {authError}
        </div>
      ) : (
        <div className="banner warn">
          Not signed in. Open the sign-in page to start a Portal session.
        </div>
      )}

      {canManageKeys ? (
        <div className="card kv-card" style={{ marginBottom: 16 }}>
          <h2 className="section-title" style={{ marginTop: 0 }}>
            Agent host keys
          </h2>
          <p className="note">
            Per-host machine credentials (<code>rmk_…</code>). Issue once, store
            the token on the Agent as <code>AGENT_KEY_FILE</code>, then rotate
            with an overlap window or revoke immediately.
          </p>
          <div className="toolbar" style={{ marginBottom: 8 }}>
            <input
              value={keyHost}
              onChange={(e) => setKeyHost(e.target.value)}
              placeholder="host id"
              aria-label="Host id for key management"
              style={{ width: 240 }}
            />
            <button
              type="button"
              className="btn secondary"
              disabled={keyBusy || !keyHost.trim()}
              onClick={() =>
                void runKeyAction(() => issueHostKey(form, keyHost.trim(), "portal"))
              }
            >
              Issue key
            </button>
            <button
              type="button"
              className="btn secondary"
              disabled={keyBusy || !keyHost.trim()}
              onClick={() => void runKeyAction(() => rotateHostKey(form, keyHost.trim()))}
            >
              Rotate all active
            </button>
          </div>
          {keyError ? (
            <div className="banner error" role="alert">
              {keyError}
            </div>
          ) : null}
          {keyNote ? <div className="banner ok">{keyNote}</div> : null}
          {issued ? (
            <div className="banner warn">
              <div>
                New key <code>{issued.keyId}</code> for{" "}
                <code>{issued.hostId}</code>
                {issued.graceSeconds
                  ? ` (previous keys retire after ${issued.graceSeconds}s)`
                  : ""}
                :
              </div>
              <code className="key-token">{issued.token}</code>
              <div className="detail-actions">
                <button type="button" className="btn secondary" onClick={() => void copyIssued()}>
                  Copy token
                </button>
                <button
                  type="button"
                  className="btn secondary"
                  onClick={() => setIssued(null)}
                >
                  Dismiss
                </button>
              </div>
            </div>
          ) : null}
          {keys.length > 0 ? (
            <table className="fleet" style={{ marginTop: 10 }}>
              <thead>
                <tr>
                  <th>Key</th>
                  <th>State</th>
                  <th>Created</th>
                  <th>Last used</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.keyId}>
                    <td>
                      <code>{k.keyId}</code>
                      {k.label ? <span className="note"> {k.label}</span> : null}
                    </td>
                    <td>
                      <span className={`chip ${k.state === "active" ? "live" : ""}`}>
                        {k.state}
                      </span>
                    </td>
                    <td>{formatLocalTime(k.createdAt)}</td>
                    <td>{k.lastUsedAt ? formatLocalTime(k.lastUsedAt) : "—"}</td>
                    <td>
                      <button
                        type="button"
                        className="btn secondary"
                        disabled={keyBusy || k.state === "revoked"}
                        onClick={() =>
                          void runKeyAction(() =>
                            revokeHostKey(form, k.hostId, k.keyId),
                          )
                        }
                      >
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="note">No keys loaded for this host.</p>
          )}
        </div>
      ) : null}

      <form className="settings-form form-panel" onSubmit={onSubmit}>
        <label htmlFor="engineBaseUrl">Engine base URL</label>
        <input
          id="engineBaseUrl"
          value={form.engineBaseUrl}
          onChange={(e) => {
            setSaved(false);
            setForm((s) => ({ ...s, engineBaseUrl: e.target.value }));
          }}
          placeholder="/api/rm/v1"
          autoComplete="off"
        />
        <p className="note">
          Default <code>/api/rm/v1</code> is proxied to the local Engine; the
          Portal session cookie requires a same-origin base URL.
        </p>

        {authMode !== "oidc" ? (
          <>
            <label htmlFor="role">
              Lab role simulation (<code>X-Relando-Lab-Role</code>)
            </label>
            <select
              id="role"
              value={form.role}
              onChange={(e) => {
                setSaved(false);
                setForm((s) => ({
                  ...s,
                  role: e.target.value as PortalRole,
                }));
              }}
            >
              {ROLE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <p className="note">
              In <code>lab-key</code> mode, the Engine honors{" "}
              <code>X-Relando-Lab-Role</code> to narrow roles server-side so you
              can test RBAC end-to-end. In production OIDC mode, roles come
              exclusively from verified ID-token claims.
            </p>
          </>
        ) : (
          <p className="note" style={{ marginTop: 14 }}>
            Roles are enforced from your OIDC token claims; lab role simulation
            is disabled.
          </p>
        )}

        <label htmlFor="preferSse">
          <input
            id="preferSse"
            type="checkbox"
            checked={form.preferSse}
            onChange={(e) => {
              setSaved(false);
              setForm((s) => ({ ...s, preferSse: e.target.checked }));
            }}
            style={{ width: "auto", marginRight: 8 }}
          />
          Prefer EventSource for <code>/fleet/stream</code>
        </label>
        <p className="note">
          The stream authenticates with the HttpOnly Portal session cookie;
          automatic 2s fetch polling remains the fallback.
        </p>

        <button type="submit">Save</button>
        {saved ? <span className="note"> Saved.</span> : null}
      </form>
      {!authenticated ? (
        <p className="note">
          Tip: the lab sign-in accepts the shared lab key (<code>dev-key</code>)
          once; it is not stored in this browser.
        </p>
      ) : null}
    </>
  );
}
