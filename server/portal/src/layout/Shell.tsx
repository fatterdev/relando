import { useEffect } from "react";
import { Link, NavLink, Outlet, useNavigate } from "react-router-dom";
import { NotificationBell } from "../components/NotificationBell";
import { useAuth } from "../lib/auth";
import type { PortalRole } from "../lib/settings";

type NavItem = { to: string; label: string; end?: boolean; role?: PortalRole };

const allLinks: NavItem[] = [
  { to: "/", label: "Fleet", end: true, role: "fleet" },
  { to: "/diagnosis", label: "Diagnosis", role: "fleet" },
  { to: "/publish", label: "Publish", role: "publish" },
  { to: "/gallery", label: "Gallery", role: "publish" },
  { to: "/ops", label: "Ops", role: "ops" },
  { to: "/settings", label: "Settings" },
];

export function Shell() {
  const { hasRole, actor, roles, authMode, via, authenticated, logout } =
    useAuth();
  const navigate = useNavigate();
  const links = allLinks.filter((l) => !l.role || hasRole(l.role));

  // Announce an internal navigation before React Router starts its transition.
  // Long-lived pages (Fleet SSE/polling) use this to abort their feed, so their
  // urgent state updates cannot starve the route transition.
  useEffect(() => {
    const onClick = (event: MouseEvent) => {
      const target = event.target as Element | null;
      const anchor = target?.closest("a[href]") as HTMLAnchorElement | null;
      if (!anchor) return;
      const href = anchor.getAttribute("href") ?? "";
      if (!href.startsWith("/") || href.startsWith("//")) return;
      window.dispatchEvent(new Event("relando:navigate"));
    };
    const onPopState = () => window.dispatchEvent(new Event("relando:navigate"));
    document.addEventListener("click", onClick, true);
    window.addEventListener("popstate", onPopState);
    return () => {
      document.removeEventListener("click", onClick, true);
      window.removeEventListener("popstate", onPopState);
    };
  }, []);

  return (
    <div className="app">
      <aside className="side">
        <div className="brand-block">
          <img
            className="brand-wordmark"
            src="/wordmark-relando-only.png"
            alt="relando"
          />
          <p className="brand-slogan">Desire the state.</p>
        </div>
        <nav>
          {links.map((link) => (
            <NavLink
              key={link.to}
              to={link.to}
              end={link.end ?? false}
              className={({ isActive }) => (isActive ? "active" : undefined)}
            >
              {link.label}
            </NavLink>
          ))}
        </nav>
        <NotificationBell />
        <div className="identity-box" aria-label="Session identity">
          {authenticated ? (
            <>
              <div className="id-actor">{actor}</div>
              <div className="note" style={{ marginTop: 2 }}>
                mode: <code>{authMode}</code>
                {via ? <> · {via}</> : null}
              </div>
              {roles.length > 0 ? (
                <div className="id-roles">
                  {roles.map((r) => (
                    <span key={r} className="chip live">
                      {r}
                    </span>
                  ))}
                </div>
              ) : null}
              <button
                type="button"
                className="btn secondary"
                style={{ marginTop: 8, width: "100%" }}
                onClick={() => {
                  void logout().finally(() => navigate("/login"));
                }}
              >
                Sign out
              </button>
            </>
          ) : (
            <div className="id-actor">
              <Link to="/login">Sign in</Link>
            </div>
          )}
        </div>
      </aside>
      <main className="content">
        <Outlet />
      </main>
    </div>
  );
}
