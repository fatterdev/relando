package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func bearerJSON(t *testing.T, srv *Server, token, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

func cookieFrom(rr *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rr.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestHostKeyLifecycleAndBinding(t *testing.T) {
	srv := integrationServer(t)
	hostID := "key-host-" + uuid.NewString()[:8]
	otherHost := "key-other-" + uuid.NewString()[:8]

	issue := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/keys", map[string]any{"label": "enroll"})
	if issue.Code != http.StatusCreated {
		t.Fatalf("issue: code=%d body=%s", issue.Code, issue.Body.String())
	}
	var issued struct {
		KeyID string `json:"keyId"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(issue.Body.Bytes(), &issued); err != nil || issued.Token == "" || issued.KeyID == "" {
		t.Fatalf("issue body: %v %q", err, issue.Body.String())
	}

	// The host key is machine-bound and can report its own state.
	put := bearerJSON(t, srv, issued.Token, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", map[string]any{
		"dimensions": map[string]any{"sql.shared": 7},
	})
	if put.Code != http.StatusNoContent {
		t.Fatalf("host key put state: code=%d body=%s", put.Code, put.Body.String())
	}
	if got := bearerJSON(t, srv, issued.Token, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil); got.Code != http.StatusOK {
		t.Fatalf("host key due: code=%d body=%s", got.Code, got.Body.String())
	}
	if got := bearerJSON(t, srv, issued.Token, http.MethodGet, "/api/rm/v1/hosts/"+otherHost+"/due", nil); got.Code != http.StatusForbidden {
		t.Fatalf("cross-host due: code=%d want 403", got.Code)
	}

	// Rotation keeps the old key alive during the grace window.
	rot := bearerJSON(t, srv, issued.Token, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/keys/rotate", map[string]any{"graceSeconds": 60})
	if rot.Code != http.StatusOK {
		t.Fatalf("rotate: code=%d body=%s", rot.Code, rot.Body.String())
	}
	var rotated struct {
		KeyID         string   `json:"keyId"`
		Token         string   `json:"token"`
		RetiredKeyIDs []string `json:"retiredKeyIds"`
	}
	if err := json.Unmarshal(rot.Body.Bytes(), &rotated); err != nil || rotated.Token == "" {
		t.Fatalf("rotate body: %v %q", err, rot.Body.String())
	}
	if len(rotated.RetiredKeyIDs) != 1 || rotated.RetiredKeyIDs[0] != issued.KeyID {
		t.Fatalf("retired ids: %+v", rotated.RetiredKeyIDs)
	}
	if got := bearerJSON(t, srv, issued.Token, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil); got.Code != http.StatusOK {
		t.Fatalf("old key during grace: code=%d", got.Code)
	}
	if got := bearerJSON(t, srv, rotated.Token, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil); got.Code != http.StatusOK {
		t.Fatalf("new key: code=%d", got.Code)
	}

	// Operator revokes the old key immediately.
	rev := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/keys/"+issued.KeyID+"/revoke", nil)
	if rev.Code != http.StatusOK {
		t.Fatalf("revoke: code=%d body=%s", rev.Code, rev.Body.String())
	}
	if got := bearerJSON(t, srv, issued.Token, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil); got.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key: code=%d want 401", got.Code)
	}
	if got := bearerJSON(t, srv, rotated.Token, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil); got.Code != http.StatusOK {
		t.Fatalf("rotated key after revoke: code=%d", got.Code)
	}

	list := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/keys", nil)
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), rotated.KeyID) {
		t.Fatalf("list keys: code=%d body=%s", list.Code, list.Body.String())
	}
	// Cleanup the new key so repeated runs do not accumulate active credentials.
	_ = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/keys/"+rotated.KeyID+"/revoke", nil)
}

func TestLabSessionCSRFAndLogout(t *testing.T) {
	srv := integrationServer(t)

	login := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rm/v1/auth/lab", strings.NewReader(`{"apiKey":"`+srv.Key+`","role":"fleet"}`))
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(login, req)
	if login.Code != http.StatusOK {
		t.Fatalf("lab login: code=%d body=%s", login.Code, login.Body.String())
	}
	session := cookieFrom(login, sessionCookieName)
	csrf := cookieFrom(login, csrfCookieName)
	if session == nil || csrf == nil || !session.HttpOnly {
		t.Fatalf("session cookies: session=%+v csrf=%+v", session, csrf)
	}

	me := httptest.NewRecorder()
	meReq := httptest.NewRequest(http.MethodGet, "/api/rm/v1/me", nil)
	meReq.AddCookie(session)
	meReq.Header.Set("X-Relando-Lab-Role", "fleet")
	srv.Handler().ServeHTTP(me, meReq)
	if me.Code != http.StatusOK {
		t.Fatalf("me: code=%d body=%s", me.Code, me.Body.String())
	}
	var ident struct {
		Subject string   `json:"subject"`
		Roles   []string `json:"roles"`
		Via     string   `json:"via"`
	}
	if err := json.Unmarshal(me.Body.Bytes(), &ident); err != nil {
		t.Fatal(err)
	}
	if ident.Subject != "lab:fleet" || ident.Via != "session" || len(ident.Roles) != 1 || ident.Roles[0] != "fleet" {
		t.Fatalf("me identity: %+v", ident)
	}

	// Unsafe session requests require the double-submit CSRF header.
	noCSRF := httptest.NewRecorder()
	noCSRFReq := httptest.NewRequest(http.MethodPost, "/api/rm/v1/auth/logout", nil)
	noCSRFReq.AddCookie(session)
	srv.Handler().ServeHTTP(noCSRF, noCSRFReq)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("logout without csrf: code=%d want 403", noCSRF.Code)
	}

	// SSE accepts the session cookie (EventSource sends same-origin cookies).
	// The first frame runs one fleet pass, which takes hundreds of milliseconds
	// on a populated lab; cancel well after it so the frame is not dropped.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(1500 * time.Millisecond)
		cancel()
	}()
	stream := httptest.NewRecorder()
	streamReq := httptest.NewRequest(http.MethodGet, "/api/rm/v1/fleet/stream", nil).WithContext(ctx)
	streamReq.AddCookie(session)
	srv.Handler().ServeHTTP(stream, streamReq)
	if stream.Code != http.StatusOK || !strings.Contains(stream.Body.String(), "data: ") {
		t.Fatalf("cookie SSE: code=%d body=%q", stream.Code, stream.Body.String())
	}

	logout := httptest.NewRecorder()
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/rm/v1/auth/logout", nil)
	logoutReq.AddCookie(session)
	logoutReq.AddCookie(csrf)
	logoutReq.Header.Set("X-Relando-CSRF", csrf.Value)
	srv.Handler().ServeHTTP(logout, logoutReq)
	if logout.Code != http.StatusNoContent {
		t.Fatalf("logout: code=%d body=%s", logout.Code, logout.Body.String())
	}

	after := httptest.NewRecorder()
	afterReq := httptest.NewRequest(http.MethodGet, "/api/rm/v1/me", nil)
	afterReq.AddCookie(session)
	srv.Handler().ServeHTTP(after, afterReq)
	if after.Code != http.StatusUnauthorized {
		t.Fatalf("me after logout: code=%d want 401", after.Code)
	}
}

func TestLabLoginRejectsBadKey(t *testing.T) {
	srv := integrationServer(t)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rm/v1/auth/lab", strings.NewReader(`{"apiKey":"wrong"}`))
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("bad lab key: code=%d", rr.Code)
	}
}
