package httpserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/auth"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

const (
	sessionCookieName   = "rm_session"
	csrfCookieName      = "rm_csrf"
	oidcStateCookieName = "rm_oidc_state"
	oidcStateTTL        = 10 * time.Minute
	authCallbackPath    = "/api/rm/v1/auth/callback"
)

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func isUnsafeMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func (s *Server) authMode() string {
	if s.Auth != nil && s.Auth.OIDCEnabled() {
		return "oidc"
	}
	return "lab-key"
}

// isPublicAuthPath lists endpoints that must be reachable before a session or
// bearer identity exists.
func (s *Server) isPublicAuthPath(r *http.Request) bool {
	switch r.URL.Path {
	case "/api/rm/v1/auth/config":
		return r.Method == http.MethodGet
	case "/api/rm/v1/auth/lab":
		return r.Method == http.MethodPost
	case "/api/rm/v1/auth/login", "/api/rm/v1/auth/callback":
		return r.Method == http.MethodGet
	default:
		return false
	}
}

func rolesFromStrings(raw []string) []auth.Role {
	seen := map[auth.Role]struct{}{}
	out := []auth.Role{}
	for _, item := range raw {
		if role, ok := auth.ParseRole(item); ok {
			if _, dup := seen[role]; !dup {
				seen[role] = struct{}{}
				out = append(out, role)
			}
		}
	}
	return out
}

func roleStrings(roles []auth.Role) []string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		out = append(out, string(r))
	}
	return out
}

// authenticateRequest resolves Bearer first, then the Portal session cookie,
// then (for the SSE stream only) a short-lived ticket.
func (s *Server) authenticateRequest(r *http.Request) (auth.Identity, *store.PortalSession, error) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		id, err := s.Auth.Verify(r.Context(), r.Header.Get("Authorization"))
		if err != nil {
			return auth.Identity{}, nil, auth.ErrUnauthorized
		}
		return id, nil, nil
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" && s.DB != nil {
		sess, err := s.DB.GetPortalSession(r.Context(), hashToken(c.Value), s.SessionTTL)
		if err == nil {
			id := auth.Identity{
				Subject: sess.Subject,
				Roles:   rolesFromStrings(sess.Roles),
				Via:     "session",
			}
			return id, &sess, nil
		}
		if r.URL.Path != "/api/rm/v1/fleet/stream" {
			return auth.Identity{}, nil, auth.ErrUnauthorized
		}
	}
	if r.URL.Path == "/api/rm/v1/fleet/stream" {
		if ticket := r.URL.Query().Get("ticket"); ticket != "" {
			if err := s.verifyFleetTicket(ticket); err == nil {
				return auth.Identity{
					Subject: "sse-ticket",
					Roles:   []auth.Role{auth.RoleFleet},
					Via:     "ticket",
				}, nil, nil
			}
		}
	}
	return auth.Identity{}, nil, auth.ErrUnauthorized
}

func (s *Server) createPortalSession(ctx context.Context, subject string, roles []auth.Role, authMode, issuer string) (sessionID, csrf string, err error) {
	sessionID, err = auth.RandomURLToken(32)
	if err != nil {
		return "", "", err
	}
	csrf, err = auth.RandomURLToken(32)
	if err != nil {
		return "", "", err
	}
	if s.DB == nil {
		return "", "", errors.New("session store unavailable")
	}
	_ = s.DB.CleanupPortalSessions(ctx)
	if err := s.DB.CreatePortalSession(ctx, hashToken(sessionID), subject, roleStrings(roles), hashToken(csrf), authMode, issuer, s.SessionTTL); err != nil {
		return "", "", err
	}
	return sessionID, csrf, nil
}

func (s *Server) setSessionCookies(w http.ResponseWriter, sessionID, csrf string) {
	maxAge := int(s.SessionTTL.Seconds())
	expires := time.Now().Add(s.SessionTTL)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
		Expires:  expires,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrf,
		Path:     "/",
		HttpOnly: false,
		Secure:   s.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
		Expires:  expires,
	})
}

func (s *Server) clearSessionCookies(w http.ResponseWriter) {
	expired := time.Unix(0, 0)
	for _, name := range []string{sessionCookieName, csrfCookieName} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			HttpOnly: name == sessionCookieName,
			Secure:   s.SessionCookieSecure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
			Expires:  expired,
		})
	}
}

func (s *Server) clearOIDCStateCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/rm/v1/auth",
		HttpOnly: true,
		Secure:   s.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
	})
}

func (s *Server) getAuthConfig(w http.ResponseWriter, _ *http.Request) {
	mode := s.authMode()
	resp := map[string]any{
		"mode":            mode,
		"loginPath":       "/api/rm/v1/auth/login",
		"labLoginEnabled": mode == "lab-key",
	}
	if mode == "oidc" && s.OIDC != nil {
		resp["issuer"] = s.OIDC.Config().Issuer
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) labLogin(w http.ResponseWriter, r *http.Request) {
	if s.Auth.OIDCEnabled() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "lab login is disabled in oidc mode"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		APIKey string `json:"apiKey"`
		Role   string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body.APIKey = strings.TrimSpace(body.APIKey)
	body.Role = strings.TrimSpace(body.Role)
	if body.APIKey == "" {
		http.Error(w, "apiKey required", http.StatusBadRequest)
		return
	}
	if body.Role != "" {
		if _, ok := auth.ParseRole(body.Role); !ok {
			http.Error(w, "unknown role", http.StatusBadRequest)
			return
		}
	}
	id, err := s.Auth.Verify(r.Context(), "Bearer "+body.APIKey)
	if err != nil || (id.Machine && id.HostID != "") {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if id.Machine && id.HostID == "" {
		id.Subject = "lab:admin"
		id.Machine = false
	}
	// The session carries the full lab role set; X-Relando-Lab-Role narrows it
	// per request so the Settings role selector stays usable after sign-in.
	sessionID, csrf, err := s.createPortalSession(r.Context(), id.Subject, id.Roles, "lab-key", "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.setSessionCookies(w, sessionID, csrf)
	_ = s.DB.Audit(r.Context(), id.Subject, "auth.login", id.Subject, map[string]any{
		"mode": "lab-key", "role": body.Role,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"subject":  id.Subject,
		"actor":    id.Subject,
		"roles":    roleStrings(id.Roles),
		"authMode": "lab-key",
		"via":      "session",
	})
}

type oidcStatePayload struct {
	State       string `json:"state"`
	Nonce       string `json:"nonce"`
	Verifier    string `json:"verifier"`
	Next        string `json:"next"`
	RedirectURL string `json:"redirectUrl"`
	Exp         int64  `json:"exp"`
}

func (s *Server) signOIDCState(p oidcStatePayload) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.fleetTicketSecret())
	_, _ = mac.Write([]byte(payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil)), nil
}

func (s *Server) verifyOIDCState(raw string) (oidcStatePayload, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 2 {
		return oidcStatePayload{}, errors.New("malformed state")
	}
	mac := hmac.New(sha256.New, s.fleetTicketSecret())
	_, _ = mac.Write([]byte(parts[0]))
	sig, err := hex.DecodeString(parts[1])
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return oidcStatePayload{}, errors.New("invalid state signature")
	}
	rawJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return oidcStatePayload{}, err
	}
	var p oidcStatePayload
	if err := json.Unmarshal(rawJSON, &p); err != nil {
		return oidcStatePayload{}, err
	}
	if p.Exp <= time.Now().Unix() {
		return oidcStatePayload{}, errors.New("expired state")
	}
	return p, nil
}

func sanitizeNext(next string) string {
	next = strings.TrimSpace(next)
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		return "/"
	}
	return next
}

func (s *Server) oidcRedirectURL(r *http.Request) string {
	if s.OIDC != nil && s.OIDC.Config().RedirectURL != "" {
		return s.OIDC.Config().RedirectURL
	}
	if s.PublicURL != "" {
		return s.PublicURL + authCallbackPath
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		scheme = proto
	}
	host := r.Host
	if forwarded := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); forwarded != "" {
		host = forwarded
	}
	return scheme + "://" + host + authCallbackPath
}

func redirectLoginError(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusFound)
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil || !s.OIDC.Enabled() {
		redirectLoginError(w, r, "oidc_disabled")
		return
	}
	state, err := auth.RandomURLToken(16)
	if err != nil {
		redirectLoginError(w, r, "oidc_unavailable")
		return
	}
	nonce, err := auth.RandomURLToken(16)
	if err != nil {
		redirectLoginError(w, r, "oidc_unavailable")
		return
	}
	verifier, _, err := auth.NewPKCE()
	if err != nil {
		redirectLoginError(w, r, "oidc_unavailable")
		return
	}
	redirectURL := s.oidcRedirectURL(r)
	authURL, err := s.OIDC.AuthCodeURL(r.Context(), state, nonce, verifier, redirectURL)
	if err != nil {
		redirectLoginError(w, r, "oidc_unavailable")
		return
	}
	signed, err := s.signOIDCState(oidcStatePayload{
		State:       state,
		Nonce:       nonce,
		Verifier:    verifier,
		Next:        sanitizeNext(r.URL.Query().Get("next")),
		RedirectURL: redirectURL,
		Exp:         time.Now().Add(oidcStateTTL).Unix(),
	})
	if err != nil {
		redirectLoginError(w, r, "oidc_unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    signed,
		Path:     "/api/rm/v1/auth",
		HttpOnly: true,
		Secure:   s.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oidcStateTTL.Seconds()),
		Expires:  time.Now().Add(oidcStateTTL),
	})
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil || !s.OIDC.Enabled() {
		redirectLoginError(w, r, "oidc_disabled")
		return
	}
	cookie, err := r.Cookie(oidcStateCookieName)
	if err != nil || cookie.Value == "" {
		redirectLoginError(w, r, "oidc_state")
		return
	}
	payload, err := s.verifyOIDCState(cookie.Value)
	s.clearOIDCStateCookie(w)
	if err != nil {
		redirectLoginError(w, r, "oidc_state")
		return
	}
	if qerr := r.URL.Query().Get("error"); qerr != "" {
		redirectLoginError(w, r, "oidc_denied")
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(payload.State)) != 1 {
		redirectLoginError(w, r, "oidc_state")
		return
	}
	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		redirectLoginError(w, r, "oidc_code")
		return
	}
	idToken, err := s.OIDC.Exchange(r.Context(), code, payload.Verifier, payload.RedirectURL)
	if err != nil {
		redirectLoginError(w, r, "oidc_exchange")
		return
	}
	id, err := s.OIDC.VerifyIDToken(r.Context(), idToken, payload.Nonce)
	if err != nil {
		redirectLoginError(w, r, "oidc_verify")
		return
	}
	sessionID, csrf, err := s.createPortalSession(r.Context(), id.Subject, id.Roles, "oidc", s.OIDC.Config().Issuer)
	if err != nil {
		redirectLoginError(w, r, "oidc_session")
		return
	}
	s.setSessionCookies(w, sessionID, csrf)
	_ = s.DB.Audit(r.Context(), id.Subject, "auth.login", id.Subject, map[string]any{
		"mode": "oidc", "issuer": s.OIDC.Config().Issuer,
	})
	http.Redirect(w, r, sanitizeNext(payload.Next), http.StatusFound)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" && s.DB != nil {
		_ = s.DB.RevokePortalSession(r.Context(), hashToken(c.Value))
	}
	id := identityFromContext(r.Context())
	s.clearSessionCookies(w)
	if s.DB != nil {
		_ = s.DB.Audit(r.Context(), s.actorFromRequest(r, ""), "auth.logout", id.Subject, map[string]any{
			"via": id.Via,
		})
	}
	w.WriteHeader(http.StatusNoContent)
}
