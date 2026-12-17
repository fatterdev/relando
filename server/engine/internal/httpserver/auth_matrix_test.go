package httpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/auth"
)

func reqFor(method, path string) *http.Request {
	return httptest.NewRequest(method, path, nil)
}

// TestRoleMatrix pins the endpoint/role enforcement table (lab identities,
// OIDC-mode operator tokens, and the OIDC-mode machine-only key).
func TestRoleMatrix(t *testing.T) {
	s := &Server{}
	lab := auth.Identity{Subject: "machine", Machine: true, Roles: auth.AllRoles}
	machineOIDC := auth.Identity{Subject: "machine", Machine: true}
	fleetOp := auth.Identity{Subject: "op", Roles: []auth.Role{auth.RoleFleet}}
	publishOp := auth.Identity{Subject: "op", Roles: []auth.Role{auth.RolePublish}}
	opsOp := auth.Identity{Subject: "op", Roles: []auth.Role{auth.RoleOps}}
	adminOp := auth.Identity{Subject: "op", Roles: []auth.Role{auth.RoleAdmin}}

	cases := []struct {
		name   string
		method string
		path   string
		id     auth.Identity
		want   bool
	}{
		{"lab key passes everything", "GET", "/api/rm/v1/fleet", lab, true},
		{"lab key publishes", "POST", "/api/rm/v1/catalog/entries", lab, true},
		{"lab key reports state", "PUT", "/api/rm/v1/hosts/h1/state", lab, true},
		{"lab key reads me", "GET", "/api/rm/v1/me", lab, true},
		{"lab key reads operator actions", "GET", "/api/rm/v1/operator-actions", lab, true},
		{"lab key reads notifications", "GET", "/api/rm/v1/notifications", lab, true},
		{"lab key acks notifications", "POST", "/api/rm/v1/notifications/n1/ack", lab, true},
		{"lab key cannot read admissions", "GET", "/api/rm/v1/catalog/admissions", lab, false},
		{"lab key cannot propose a contract", "POST", "/api/rm/v1/catalog/proposals", lab, false},

		{"fleet reads me", "GET", "/api/rm/v1/me", fleetOp, true},
		{"fleet reads fleet", "GET", "/api/rm/v1/fleet", fleetOp, true},
		{"fleet reads stream", "GET", "/api/rm/v1/fleet/stream", fleetOp, true},
		{"fleet reads due", "GET", "/api/rm/v1/hosts/h1/due", fleetOp, true},
		{"fleet reads state", "GET", "/api/rm/v1/hosts/h1/state", fleetOp, true},
		{"fleet reads history", "GET", "/api/rm/v1/hosts/h1/history", fleetOp, true},
		{"fleet reads operator actions", "GET", "/api/rm/v1/operator-actions", fleetOp, true},
		{"fleet reads host operator actions", "GET", "/api/rm/v1/hosts/h1/operator-actions", fleetOp, true},
		{"fleet reads an operator action", "GET", "/api/rm/v1/operator-actions/a1", fleetOp, true},
		{"fleet reads notifications", "GET", "/api/rm/v1/notifications", fleetOp, true},
		{"fleet reads the unacked count", "GET", "/api/rm/v1/notifications/unacked-count", fleetOp, true},
		{"fleet cannot ack a notification", "POST", "/api/rm/v1/notifications/n1/ack", fleetOp, false},
		{"fleet cannot ack all notifications", "POST", "/api/rm/v1/notifications/ack-all", fleetOp, false},
		{"fleet reads catalog", "GET", "/api/rm/v1/catalog/entries", fleetOp, true},
		{"fleet reads catalog revisions", "GET", "/api/rm/v1/catalog/revisions", fleetOp, true},
		{"fleet reads a catalog revision", "GET", "/api/rm/v1/catalog/revisions/abc", fleetOp, true},
		{"fleet cannot activate a catalog revision", "POST", "/api/rm/v1/catalog/revisions/abc/activate", fleetOp, false},
		{"fleet reads admissions", "GET", "/api/rm/v1/catalog/admissions", fleetOp, true},
		{"fleet reads an admission", "GET", "/api/rm/v1/catalog/admissions/x/1", fleetOp, true},
		{"fleet cannot transition an admission", "POST", "/api/rm/v1/catalog/admissions/x/1/transition", fleetOp, false},
		{"fleet reads releases", "GET", "/api/rm/v1/releases", fleetOp, true},
		{"fleet reads release pacing", "GET", "/api/rm/v1/releases/r1/pacing", fleetOp, true},
		{"fleet cannot store a host override", "POST", "/api/rm/v1/hosts/h1/overrides", fleetOp, false},
		{"fleet cannot remove a host override", "DELETE", "/api/rm/v1/hosts/h1/overrides/pacing", fleetOp, false},
		{"fleet reads release flow", "GET", "/api/rm/v1/releases/r1/flow", fleetOp, true},
		{"fleet reads host transitions", "GET", "/api/rm/v1/hosts/h1/transitions", fleetOp, true},
		{"fleet reads extensions", "GET", "/api/rm/v1/extensions", fleetOp, true},
		{"fleet cannot publish", "POST", "/api/rm/v1/catalog/entries", fleetOp, false},
		{"fleet cannot disable catalog", "POST", "/api/rm/v1/catalog/entries/e1/revs/0/disable", fleetOp, false},
		{"fleet cannot pin", "PUT", "/api/rm/v1/extensions/ext.x/pin", fleetOp, false},
		{"fleet cannot report state", "PUT", "/api/rm/v1/hosts/h1/state", fleetOp, false},
		{"fleet cannot confirm jobs", "POST", "/api/rm/v1/hosts/h1/jobs/j1/confirm", fleetOp, false},
		{"fleet cannot confirm plan", "POST", "/api/rm/v1/hosts/h1/plan/confirm", fleetOp, false},
		{"fleet cannot batch confirm", "POST", "/api/rm/v1/fleet/confirm", fleetOp, false},
		{"fleet cannot list ops", "GET", "/api/rm/v1/ops", fleetOp, false},
		{"fleet cannot issue host keys", "POST", "/api/rm/v1/hosts/h1/keys", fleetOp, false},
		{"fleet cannot list host keys", "GET", "/api/rm/v1/hosts/h1/keys", fleetOp, false},
		{"fleet cannot revoke host keys", "POST", "/api/rm/v1/hosts/h1/keys/k1/revoke", fleetOp, false},

		{"publish publishes", "POST", "/api/rm/v1/catalog/entries", publishOp, true},
		{"publish previews catalog", "POST", "/api/rm/v1/catalog/entries/preview", publishOp, true},
		{"publish disables catalog", "POST", "/api/rm/v1/catalog/entries/e1/revs/0/disable", publishOp, true},
		{"publish opens release", "POST", "/api/rm/v1/releases", publishOp, true},
		{"publish previews release", "POST", "/api/rm/v1/releases/preview", publishOp, true},
		{"publish patches policy", "PATCH", "/api/rm/v1/releases/r1/policy", publishOp, true},
		{"publish reads release pacing", "GET", "/api/rm/v1/releases/r1/pacing", publishOp, true},
		{"publish cannot store a host override", "POST", "/api/rm/v1/hosts/h1/overrides", publishOp, false},
		{"publish closes release", "POST", "/api/rm/v1/releases/r1/close", publishOp, true},
		{"publish reads detail", "GET", "/api/rm/v1/releases/r1", publishOp, true},
		{"publish cannot read release flow", "GET", "/api/rm/v1/releases/r1/flow", publishOp, false},
		{"publish cannot read host transitions", "GET", "/api/rm/v1/hosts/h1/transitions", publishOp, false},
		{"publish reads extensions", "GET", "/api/rm/v1/extensions", publishOp, true},
		{"publish reads catalog revisions", "GET", "/api/rm/v1/catalog/revisions", publishOp, true},
		{"publish cannot activate a catalog revision", "POST", "/api/rm/v1/catalog/revisions/abc/activate", publishOp, false},
		{"publish reads the admission queue", "GET", "/api/rm/v1/catalog/admissions", publishOp, true},
		{"publish reads an admission", "GET", "/api/rm/v1/catalog/admissions/x/1", publishOp, true},
		{"publish transitions an admission", "POST", "/api/rm/v1/catalog/admissions/x/1/transition", publishOp, true},
		{"publish proposes a contract", "POST", "/api/rm/v1/catalog/proposals", publishOp, true},
		{"publish transitions a provider", "POST", "/api/rm/v1/catalog/providers/x/1/p/1/transition", publishOp, true},
		{"publish cannot pin", "PUT", "/api/rm/v1/extensions/ext.x/pin", publishOp, false},
		{"publish reads fleet? no", "GET", "/api/rm/v1/fleet", publishOp, false},
		{"publish reads state? no", "GET", "/api/rm/v1/hosts/h1/state", publishOp, false},
		{"publish cannot confirm jobs", "POST", "/api/rm/v1/hosts/h1/jobs/j1/confirm", publishOp, false},
		{"publish cannot create ops", "POST", "/api/rm/v1/ops", publishOp, false},
		{"publish cannot list ops", "GET", "/api/rm/v1/ops", publishOp, false},
		{"publish cannot read operator actions", "GET", "/api/rm/v1/operator-actions", publishOp, false},

		{"ops creates ops", "POST", "/api/rm/v1/ops", opsOp, true},
		{"ops lists ops", "GET", "/api/rm/v1/ops", opsOp, true},
		{"ops reads ops", "GET", "/api/rm/v1/ops/o1", opsOp, true},
		{"ops transitions ops", "POST", "/api/rm/v1/ops/o1/transition", opsOp, true},
		{"ops confirms jobs", "POST", "/api/rm/v1/hosts/h1/jobs/j1/confirm", opsOp, true},
		{"ops confirms plan", "POST", "/api/rm/v1/hosts/h1/plan/confirm", opsOp, true},
		{"ops batch confirms", "POST", "/api/rm/v1/fleet/confirm", opsOp, true},
		{"ops transitions jobs", "POST", "/api/rm/v1/hosts/h1/jobs/j1/transitions", opsOp, true},
		{"ops stores a host override", "POST", "/api/rm/v1/hosts/h1/overrides", opsOp, true},
		{"ops removes a host override", "DELETE", "/api/rm/v1/hosts/h1/overrides/pacing", opsOp, true},
		{"ops reads release pacing", "GET", "/api/rm/v1/releases/r1/pacing", opsOp, true},
		{"ops uploads archive", "POST", "/api/rm/v1/artifacts", opsOp, true},
		{"ops issues host keys", "POST", "/api/rm/v1/hosts/h1/keys", opsOp, true},
		{"ops lists host keys", "GET", "/api/rm/v1/hosts/h1/keys", opsOp, true},
		{"ops rotates host keys", "POST", "/api/rm/v1/hosts/h1/keys/rotate", opsOp, true},
		{"ops revokes host keys", "POST", "/api/rm/v1/hosts/h1/keys/k1/revoke", opsOp, true},
		{"ops logs out", "POST", "/api/rm/v1/auth/logout", opsOp, true},
		{"ops reads catalog revisions", "GET", "/api/rm/v1/catalog/revisions", opsOp, true},
		{"ops cannot activate a catalog revision", "POST", "/api/rm/v1/catalog/revisions/abc/activate", opsOp, false},
		{"ops reads admissions", "GET", "/api/rm/v1/catalog/admissions", opsOp, true},
		{"ops cannot transition an admission", "POST", "/api/rm/v1/catalog/admissions/x/1/transition", opsOp, false},
		{"ops cannot propose a contract", "POST", "/api/rm/v1/catalog/proposals", opsOp, false},
		{"ops cannot publish", "POST", "/api/rm/v1/catalog/entries", opsOp, false},
		{"ops cannot read release flow", "GET", "/api/rm/v1/releases/r1/flow", opsOp, false},
		{"ops cannot read host transitions", "GET", "/api/rm/v1/hosts/h1/transitions", opsOp, false},
		{"ops cannot read operator actions (fleet only)", "GET", "/api/rm/v1/operator-actions", opsOp, false},
		{"ops acks a notification", "POST", "/api/rm/v1/notifications/n1/ack", opsOp, true},
		{"ops acks all notifications", "POST", "/api/rm/v1/notifications/ack-all", opsOp, true},
		{"ops cannot read the inbox (fleet only)", "GET", "/api/rm/v1/notifications", opsOp, false},

		{"admin reads fleet", "GET", "/api/rm/v1/fleet", adminOp, true},
		{"admin reads release flow", "GET", "/api/rm/v1/releases/r1/flow", adminOp, true},
		{"admin reads host transitions", "GET", "/api/rm/v1/hosts/h1/transitions", adminOp, true},
		{"admin reads state", "GET", "/api/rm/v1/hosts/h1/state", adminOp, true},
		{"admin confirms jobs", "POST", "/api/rm/v1/hosts/h1/jobs/j1/confirm", adminOp, true},
		{"admin pins", "PUT", "/api/rm/v1/extensions/ext.x/pin", adminOp, true},
		{"admin publishes", "POST", "/api/rm/v1/catalog/entries", adminOp, true},
		{"admin activates a catalog revision", "POST", "/api/rm/v1/catalog/revisions/abc/activate", adminOp, true},
		{"admin reads catalog revisions", "GET", "/api/rm/v1/catalog/revisions", adminOp, true},
		{"admin reads admissions", "GET", "/api/rm/v1/catalog/admissions", adminOp, true},
		{"admin transitions an admission", "POST", "/api/rm/v1/catalog/admissions/x/1/transition", adminOp, true},
		{"admin reads operator actions", "GET", "/api/rm/v1/operator-actions", adminOp, true},
		{"admin reads host operator actions", "GET", "/api/rm/v1/hosts/h1/operator-actions", adminOp, true},
		{"admin reads notifications", "GET", "/api/rm/v1/notifications", adminOp, true},
		{"admin reads the unacked count", "GET", "/api/rm/v1/notifications/unacked-count", adminOp, true},
		{"admin acks a notification", "POST", "/api/rm/v1/notifications/n1/ack", adminOp, true},
		{"admin acks all notifications", "POST", "/api/rm/v1/notifications/ack-all", adminOp, true},
		{"admin stores a host override", "POST", "/api/rm/v1/hosts/h1/overrides", adminOp, true},
		{"admin reads release pacing", "GET", "/api/rm/v1/releases/r1/pacing", adminOp, true},
		{"admin proposes a contract", "POST", "/api/rm/v1/catalog/proposals", adminOp, true},
		{"admin transitions a provider", "POST", "/api/rm/v1/catalog/providers/x/1/p/1/transition", adminOp, true},
		{"admin cannot report state", "PUT", "/api/rm/v1/hosts/h1/state", adminOp, false},

		{"machine oidc reports state", "PUT", "/api/rm/v1/hosts/h1/state", machineOIDC, true},
		{"machine oidc reads state", "GET", "/api/rm/v1/hosts/h1/state", machineOIDC, true},
		{"machine oidc transitions", "POST", "/api/rm/v1/hosts/h1/jobs/j1/transitions", machineOIDC, true},
		{"machine oidc rotates host key", "POST", "/api/rm/v1/hosts/h1/keys/rotate", machineOIDC, true},
		{"machine oidc cannot list host keys", "GET", "/api/rm/v1/hosts/h1/keys", machineOIDC, false},
		{"machine oidc cannot confirm job", "POST", "/api/rm/v1/hosts/h1/jobs/j1/confirm", machineOIDC, false},
		{"machine oidc cannot confirm plan", "POST", "/api/rm/v1/hosts/h1/plan/confirm", machineOIDC, false},
		{"machine oidc cannot batch confirm", "POST", "/api/rm/v1/fleet/confirm", machineOIDC, false},
		{"machine oidc ops transition", "POST", "/api/rm/v1/ops/o1/transition", machineOIDC, true},
		{"machine oidc downloads artifact", "GET", "/api/rm/v1/artifacts/abc", machineOIDC, true},
		{"machine oidc downloads artifact blob", "GET", "/api/rm/v1/artifacts/abc/blob", machineOIDC, true},
		{"machine oidc resolves executor", "GET", "/api/rm/v1/executors/e1/revs/1", machineOIDC, true},
		{"machine oidc reads catalog for local reconcile", "GET", "/api/rm/v1/catalog/entries", machineOIDC, true},
		{"machine oidc reads catalog revisions", "GET", "/api/rm/v1/catalog/revisions", machineOIDC, true},
		{"machine oidc cannot activate a catalog revision", "POST", "/api/rm/v1/catalog/revisions/abc/activate", machineOIDC, false},
		{"machine oidc cannot read admissions", "GET", "/api/rm/v1/catalog/admissions", machineOIDC, false},
		{"machine oidc cannot transition an admission", "POST", "/api/rm/v1/catalog/admissions/x/1/transition", machineOIDC, false},
		{"machine oidc cannot propose a contract", "POST", "/api/rm/v1/catalog/proposals", machineOIDC, false},
		{"machine oidc cannot transition a provider", "POST", "/api/rm/v1/catalog/providers/x/1/p/1/transition", machineOIDC, false},
		{"machine oidc reads due", "GET", "/api/rm/v1/hosts/h1/due", machineOIDC, true},
		{"machine oidc reads history", "GET", "/api/rm/v1/hosts/h1/history", machineOIDC, true},
		{"machine oidc reads host transitions", "GET", "/api/rm/v1/hosts/h1/transitions", machineOIDC, true},
		{"machine oidc cannot read release flow", "GET", "/api/rm/v1/releases/r1/flow", machineOIDC, false},
		{"machine oidc reads host operator actions", "GET", "/api/rm/v1/hosts/h1/operator-actions", machineOIDC, true},
		{"machine oidc cannot read global operator actions", "GET", "/api/rm/v1/operator-actions", machineOIDC, false},
		{"machine oidc cannot read an operator action", "GET", "/api/rm/v1/operator-actions/a1", machineOIDC, false},
		{"machine oidc cannot read fleet", "GET", "/api/rm/v1/fleet", machineOIDC, false},
		{"machine oidc cannot read notifications", "GET", "/api/rm/v1/notifications", machineOIDC, false},
		{"machine oidc cannot read the unacked count", "GET", "/api/rm/v1/notifications/unacked-count", machineOIDC, false},
		{"machine oidc cannot ack a notification", "POST", "/api/rm/v1/notifications/n1/ack", machineOIDC, false},
		{"machine oidc cannot ack all notifications", "POST", "/api/rm/v1/notifications/ack-all", machineOIDC, false},
		{"machine oidc cannot read release pacing", "GET", "/api/rm/v1/releases/r1/pacing", machineOIDC, false},
		{"machine oidc cannot store a host override", "POST", "/api/rm/v1/hosts/h1/overrides", machineOIDC, false},
		{"machine oidc cannot publish", "POST", "/api/rm/v1/catalog/entries", machineOIDC, false},

		{"empty identity cannot log out", "POST", "/api/rm/v1/auth/logout", auth.Identity{}, false},
		{"healthz is public", "GET", "/healthz", auth.Identity{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.path == "/healthz" {
				return // handled by authorize, not allowed()
			}
			if got := s.allowed(reqFor(tc.method, tc.path), tc.id); got != tc.want {
				t.Fatalf("%s %s: allowed=%v want %v", tc.method, tc.path, got, tc.want)
			}
		})
	}
}

// TestCatalogRevisionActivateRoleGuard pins the HTTP authorization layer for
// the admin-only activation route: a narrowed fleet/publish/ops identity is
// rejected before the handler touches the database. The 200 path needs a
// database and lives in the integration suite (TestCatalogRevisionAPI).
func TestCatalogRevisionActivateRoleGuard(t *testing.T) {
	s := New(nil, nil)
	path := "/api/rm/v1/catalog/revisions/" + paramcatalog.EmbeddedVersion() + "/activate"
	for _, role := range []string{"fleet", "publish", "ops"} {
		req := reqFor(http.MethodPost, path)
		req.Header.Set("Authorization", "Bearer "+s.Key)
		req.Header.Set("X-Relando-Lab-Role", role)
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s activate: code=%d want 403", role, rr.Code)
		}
	}
}

// TestAdmissionMachineGuard pins the HTTP authorization layer for the admission
// routes: a machine key (the shared lab key included) is rejected before the
// handler touches the database, because admission is a human publishing
// decision. The owner-gate paths need a database and live in the integration
// suite (TestAdmitParameter, TestOwnerGate).
func TestAdmissionMachineGuard(t *testing.T) {
	s := New(nil, nil)
	cases := []struct{ method, path string }{
		{http.MethodGet, "/api/rm/v1/catalog/admissions"},
		{http.MethodGet, "/api/rm/v1/catalog/admissions/x/1"},
		{http.MethodPost, "/api/rm/v1/catalog/admissions/x/1/transition"},
		{http.MethodPost, "/api/rm/v1/catalog/proposals"},
		{http.MethodPost, "/api/rm/v1/catalog/providers/x/1/p/1/transition"},
	}
	for _, tc := range cases {
		req := reqFor(tc.method, tc.path)
		req.Header.Set("Authorization", "Bearer "+s.Key)
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("%s %s as the lab machine key: code=%d want 403", tc.method, tc.path, rr.Code)
		}
	}
}

func TestAuthorizeHealthzAndGetMeLabRole(t *testing.T) {
	s := New(nil, nil)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, reqFor(http.MethodGet, "/healthz"))
	if rr.Code != 200 {
		t.Fatalf("healthz: code=%d", rr.Code)
	}
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, reqFor(http.MethodGet, "/api/rm/v1/fleet"))
	if rr.Code != 401 {
		t.Fatalf("unauthenticated fleet: code=%d", rr.Code)
	}
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, reqFor(http.MethodGet, "/api/rm/v1/auth/config"))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"mode":"lab-key"`) {
		t.Fatalf("auth config: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// Default lab key gets all roles.
	req := reqFor(http.MethodGet, "/api/rm/v1/me")
	req.Header.Set("Authorization", "Bearer "+s.Key)
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("GET /me: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var me struct {
		Subject  string   `json:"subject"`
		Actor    string   `json:"actor"`
		Roles    []string `json:"roles"`
		AuthMode string   `json:"authMode"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me.AuthMode != "lab-key" || len(me.Roles) != 4 {
		t.Fatalf("unexpected /me: %+v", me)
	}

	// Narrowing via X-Relando-Lab-Role=fleet blocks publish!
	pubReq := reqFor(http.MethodPost, "/api/rm/v1/catalog/entries")
	pubReq.Header.Set("Authorization", "Bearer "+s.Key)
	pubReq.Header.Set("X-Relando-Lab-Role", "fleet")
	rr = httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, pubReq)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("narrowed fleet role must be 403 on publish, got %d", rr.Code)
	}
}
