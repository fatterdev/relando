package httpserver

// C5/M3 HTTP integration coverage (A2, A3, A4, A5, A7, M3.9).
//
// Admission routes deny machine keys by design (C5 §1.5), so every test acts
// through a Portal session minted by POST /auth/lab and narrowed with
// X-Relando-Lab-Role. The shared lab key (authedJSON) is used only where a
// machine identity is legitimate: reading /parameters and publishing entries.
//
// The tests need the lab database (DATABASE_URL) and the 015/016 migrations;
// without DATABASE_URL integrationServer skips.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

// labSession signs in through POST /auth/lab and returns the session cookies
// and the CSRF token. The lab login mints a session with the full lab role set;
// X-Relando-Lab-Role narrows it per request (and sets the subject to
// lab:<role>, which is what ENGINE_CATALOG_OWNERS matches).
func labSession(t *testing.T, srv *Server, role string) (cookies []*http.Cookie, csrf string) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{"apiKey": srv.Key, "role": role})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/rm/v1/auth/lab", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("lab login (%s): code=%d body=%s", role, rr.Code, rr.Body.String())
	}
	for _, cookie := range rr.Result().Cookies() {
		switch cookie.Name {
		case sessionCookieName, csrfCookieName:
			cookies = append(cookies, cookie)
			if cookie.Name == csrfCookieName {
				csrf = cookie.Value
			}
		}
	}
	if csrf == "" || len(cookies) != 2 {
		t.Fatalf("lab login (%s): want session and CSRF cookies, got %v", role, rr.Result().Cookies())
	}
	return cookies, csrf
}

// labDo sends one request as the narrowed lab session.
func labDo(t *testing.T, srv *Server, cookies []*http.Cookie, csrf, role, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Relando-Lab-Role", role)
	if csrf != "" && isUnsafeMethod(method) {
		req.Header.Set("X-Relando-CSRF", csrf)
	}
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

// labClient is one narrowed Portal session.
type labClient struct {
	cookies []*http.Cookie
	csrf    string
	role    string
}

func newLabClient(t *testing.T, srv *Server, role string) *labClient {
	t.Helper()
	cookies, csrf := labSession(t, srv, role)
	return &labClient{cookies: cookies, csrf: csrf, role: role}
}

func (c *labClient) do(t *testing.T, srv *Server, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return labDo(t, srv, c.cookies, c.csrf, c.role, method, path, body)
}

// admissionHTTPID returns a unique lowercase dotted id under test.m3., so the
// cleanup (parameter_id LIKE 'test.%') is exact and two runs never share a row
// or a revision digest.
func admissionHTTPID(kind string) string {
	return "test.m3." + kind + "." + strings.ReplaceAll(uuid.NewString(), "-", "")
}

// admissionHTTPContract returns a valid host-scoped manual contract owned by
// the catalog-owner seat.
func admissionHTTPContract(id string, version int) paramcatalog.Parameter {
	return paramcatalog.Parameter{
		ID:             id,
		DisplayName:    "Admission HTTP integration test parameter",
		Description:    "Test-only contract; never part of the embedded floor.",
		SchemaVersion:  version,
		Type:           paramcatalog.TypeString,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindManual,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityManual,
	}
}

// admissionServer returns an integration Server on the embedded floor with the
// admission table backfilled, so every test starts from a known revision.
func admissionServer(t *testing.T) (*Server, string) {
	t.Helper()
	srv := integrationServer(t)
	ctx := context.Background()
	floor := paramcatalog.EmbeddedVersion()
	if floor == "" {
		t.Fatal("embedded catalog digest is empty")
	}
	if _, _, err := srv.DB.SeedEmbeddedCatalogRevision(ctx); err != nil {
		t.Fatalf("seed the embedded catalog revision: %v", err)
	}
	if err := srv.DB.ActivateCatalogRevision(ctx, floor); err != nil {
		t.Fatalf("activate the embedded catalog revision: %v", err)
	}
	// SR4: reconcile the v2 floor admission rows (a fresh table or a database
	// left with the v1-only rows by an operator activation).
	if _, err := srv.DB.MigrateEmbeddedCatalogFloor(ctx); err != nil {
		t.Fatalf("migrate the catalog floor: %v", err)
	}
	var rows int
	if err := srv.DB.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.parameter_admission`).Scan(&rows); err != nil {
		t.Fatalf("count parameter admissions: %v", err)
	}
	if rows == 0 {
		if _, err := srv.DB.BackfillParameterAdmissions(ctx); err != nil {
			t.Fatalf("backfill parameter admissions: %v", err)
		}
	}
	srv.invalidateFleetCache()
	return srv, floor
}

// cleanupAdmissionHTTP restores the embedded floor as the active revision and
// removes the test rows and test revisions. Audit events are append-only and
// stay.
func cleanupAdmissionHTTP(t *testing.T, srv *Server, floor string, revisions []string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if floor != "" {
		if err := srv.DB.ActivateCatalogRevision(ctx, floor); err != nil && !errors.Is(err, store.ErrCatalogRevisionNotFound) {
			t.Logf("cleanup: reactivate the embedded floor: %v", err)
		}
	}
	for _, stmt := range []string{
		`DELETE FROM rm.parameter_admission WHERE parameter_id LIKE 'test.%'`,
		`DELETE FROM rm.provider_admission WHERE parameter_id LIKE 'test.%'`,
		`DELETE FROM rm.replaces_edge WHERE from_entry_id LIKE 'test.%' OR to_entry_id LIKE 'test.%'`,
		`DELETE FROM rm.requires_edge WHERE from_entry_id LIKE 'test.%' OR to_entry_id LIKE 'test.%'`,
		`DELETE FROM rm.catalog_entry WHERE entry_id LIKE 'test.%'`,
	} {
		if _, err := srv.DB.Pool.Exec(ctx, stmt); err != nil {
			t.Logf("cleanup: %s: %v", stmt, err)
		}
	}
	for _, digest := range revisions {
		if digest == "" || digest == floor {
			continue
		}
		if _, err := srv.DB.Pool.Exec(ctx,
			`DELETE FROM rm.parameter_catalog_revision WHERE digest=$1`, digest); err != nil {
			t.Logf("cleanup: delete test revision %s: %v", digest, err)
		}
	}
	srv.invalidateFleetCache()
}

func admissionTransitionPath(id string, version int) string {
	return fmt.Sprintf("/api/rm/v1/catalog/admissions/%s/%d/transition", id, version)
}

func admissionDetailPath(id string, version int) string {
	return fmt.Sprintf("/api/rm/v1/catalog/admissions/%s/%d", id, version)
}

func providerTransitionPath(id string, version int, packID string, rev int) string {
	return fmt.Sprintf("/api/rm/v1/catalog/providers/%s/%d/%s/%d/transition", id, version, packID, rev)
}

// proposeTestContract records one proposal through the HTTP surface.
func proposeTestContract(t *testing.T, srv *Server, pub *labClient, contract paramcatalog.Parameter) store.ParameterAdmission {
	t.Helper()
	rr := pub.do(t, srv, http.MethodPost, "/api/rm/v1/catalog/proposals", map[string]any{
		"contract":      contract,
		"justification": "integration test proposal",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("propose %s@%d: code=%d body=%s", contract.ID, contract.SchemaVersion, rr.Code, rr.Body.String())
	}
	var row store.ParameterAdmission
	if err := json.Unmarshal(rr.Body.Bytes(), &row); err != nil {
		t.Fatalf("decode proposal %s@%d: %v", contract.ID, contract.SchemaVersion, err)
	}
	return row
}

// transitionTestContract applies one transition through the HTTP surface and
// returns the decoded result.
func transitionTestContract(t *testing.T, srv *Server, client *labClient, id string, version int, body map[string]any) admissionTransitionResponse {
	t.Helper()
	rr := client.do(t, srv, http.MethodPost, admissionTransitionPath(id, version), body)
	if rr.Code != http.StatusOK {
		t.Fatalf("transition %s@%d %v: code=%d body=%s", id, version, body["action"], rr.Code, rr.Body.String())
	}
	var result admissionTransitionResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode transition %s@%d: %v", id, version, err)
	}
	return result
}

// admitTestContract drives one contract from proposal to admission and returns
// the admitted row plus the new revision digest.
func admitTestContract(t *testing.T, srv *Server, pub, admin *labClient, contract paramcatalog.Parameter) (store.ParameterAdmission, string) {
	t.Helper()
	proposeTestContract(t, srv, pub, contract)
	transitionTestContract(t, srv, admin, contract.ID, contract.SchemaVersion, map[string]any{"action": "review"})
	result := transitionTestContract(t, srv, admin, contract.ID, contract.SchemaVersion, map[string]any{"action": "admit"})
	return result.Admission, result.Revision.Digest
}

// insertProposedProviderEdge writes a proposed provider edge directly, so a test
// can exercise the provider transition without the M4 pack-proposal path.
func insertProposedProviderEdge(t *testing.T, srv *Server, id string, version int, packID string, rev int) {
	t.Helper()
	ctx := context.Background()
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.provider_admission (parameter_id, schema_version, pack_id, rev, state, proposed_by)
		VALUES ($1,$2,$3,$4,$5,'integration-test')
		ON CONFLICT (parameter_id, schema_version, pack_id, rev) DO UPDATE SET
			state = EXCLUDED.state, updated_at = now()`,
		id, version, packID, rev, admission.ProviderProposed); err != nil {
		t.Fatalf("insert provider admission %s@%d %s@%d: %v", id, version, packID, rev, err)
	}
}

// auditPayloads returns the decoded payload of every audit event with the given
// action from an admission detail.
func auditPayloads(t *testing.T, events []store.AuditEvent, action string) []map[string]any {
	t.Helper()
	out := []map[string]any{}
	for _, event := range events {
		if event.Action != action {
			continue
		}
		var payload map[string]any
		if len(event.Payload) > 0 {
			if err := json.Unmarshal(event.Payload, &payload); err != nil {
				t.Fatalf("decode %s audit payload: %v", action, err)
			}
		}
		out = append(out, payload)
	}
	return out
}

// A2: propose → review → admit advances the catalog revision, /parameters serves
// the control-plane revision with the new contract, and a provider edge is
// admitted separately.
func TestAdmitParameter(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")

	id := admissionHTTPID("api")
	contract := admissionHTTPContract(id, 1)
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	admitted, digest := admitTestContract(t, srv, pub, admin, contract)
	revisions = append(revisions, digest)
	if admitted.State != admission.ParameterAdmitted {
		t.Fatalf("state=%q want %q", admitted.State, admission.ParameterAdmitted)
	}
	if admitted.ContractDigest != paramcatalog.ContractDigest(contract) {
		t.Fatalf("contract digest=%q want the contract's semantic digest", admitted.ContractDigest)
	}
	if digest == "" || digest == floor {
		t.Fatalf("admission did not advance the catalog revision (digest=%q floor=%q)", digest, floor)
	}

	// The Engine now serves the control-plane revision with the new contract.
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("parameters: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var served parametersResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &served); err != nil {
		t.Fatalf("decode parameters: %v", err)
	}
	if served.Source != catalogSourceControlPlane || served.Revision != digest {
		t.Fatalf("parameters source=%q revision=%q want %q/%q",
			served.Source, served.Revision, catalogSourceControlPlane, digest)
	}
	found := false
	for _, param := range served.Parameters {
		if param.ID == id && param.SchemaVersion == 1 {
			found = true
			if param.Lifecycle != paramcatalog.LifecycleActive {
				t.Fatalf("served lifecycle=%q want active", param.Lifecycle)
			}
		}
	}
	if !found {
		t.Fatalf("admitted contract %s@1 is not served by /parameters", id)
	}

	// A provider edge is admitted separately from the parameter.
	packID := "ext.test.m3.api"
	insertProposedProviderEdge(t, srv, id, 1, packID, 1)
	rr = admin.do(t, srv, http.MethodPost, providerTransitionPath(id, 1, packID, 1), map[string]any{
		"action": "admit", "justification": "integration test provider admission",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("provider admit: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var provider store.ProviderAdmission
	if err := json.Unmarshal(rr.Body.Bytes(), &provider); err != nil {
		t.Fatalf("decode provider admission: %v", err)
	}
	if provider.State != admission.ProviderAdmitted {
		t.Fatalf("provider state=%q want %q", provider.State, admission.ProviderAdmitted)
	}
	if provider.ContractDigest != paramcatalog.ContractDigest(contract) {
		t.Fatalf("provider contract digest=%q want the parameter's digest", provider.ContractDigest)
	}
	if provider.DecidedAt == nil || provider.DecisionBy == "" {
		t.Fatalf("provider admission did not record the decision: %+v", provider)
	}
}

// A3: reject and withdraw are terminal; a re-proposal at the same key is
// refused, a new schemaVersion is accepted, and the audit trail keeps both
// decisions.
func TestRejectWithdraw(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")

	id := admissionHTTPID("reject")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	proposeTestContract(t, srv, pub, admissionHTTPContract(id, 1))
	transitionTestContract(t, srv, admin, id, 1, map[string]any{"action": "review"})
	rejected := transitionTestContract(t, srv, admin, id, 1, map[string]any{
		"action": "reject", "justification": "integration test rejection",
	})
	if rejected.Admission.State != admission.ParameterRejected {
		t.Fatalf("state=%q want %q", rejected.Admission.State, admission.ParameterRejected)
	}

	// A re-proposal at the rejected key needs a new schemaVersion.
	rr := pub.do(t, srv, http.MethodPost, "/api/rm/v1/catalog/proposals", map[string]any{
		"contract": admissionHTTPContract(id, 1),
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("re-proposal at a rejected key: code=%d want 409 (body=%s)", rr.Code, rr.Body.String())
	}
	var conflict struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &conflict)
	if conflict.Code != "invalid-transition" {
		t.Fatalf("re-proposal code=%q want invalid-transition", conflict.Code)
	}

	// A new schemaVersion is a new proposal.
	proposeTestContract(t, srv, pub, admissionHTTPContract(id, 2))
	withdrawn := transitionTestContract(t, srv, admin, id, 2, map[string]any{
		"action": "withdraw", "justification": "integration test withdrawal",
	})
	if withdrawn.Admission.State != admission.ParameterWithdrawn {
		t.Fatalf("state=%q want %q", withdrawn.Admission.State, admission.ParameterWithdrawn)
	}

	// Both trails keep the proposal, the rejection, and the withdrawal.
	rr = admin.do(t, srv, http.MethodGet, admissionDetailPath(id, 1), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("detail v1: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var detail admissionDetail
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail v1: %v", err)
	}
	if len(auditPayloads(t, detail.Audit, "parameter.propose")) == 0 {
		t.Fatalf("v1 audit trail has no proposal: %+v", detail.Audit)
	}
	rejections := auditPayloads(t, detail.Audit, "parameter.reject")
	if len(rejections) != 1 || rejections[0]["from"] != admission.ParameterInReview {
		t.Fatalf("v1 rejection audit=%v want one in_review → rejected", rejections)
	}
	if detail.Admission.State != admission.ParameterRejected {
		t.Fatalf("v1 state=%q want rejected", detail.Admission.State)
	}

	rr = admin.do(t, srv, http.MethodGet, admissionDetailPath(id, 2), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("detail v2: code=%d body=%s", rr.Code, rr.Body.String())
	}
	detail = admissionDetail{}
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail v2: %v", err)
	}
	withdrawals := auditPayloads(t, detail.Audit, "parameter.withdraw")
	if len(withdrawals) != 1 || withdrawals[0]["from"] != admission.ParameterProposed {
		t.Fatalf("v2 withdrawal audit=%v want one proposed → withdrawn", withdrawals)
	}
}

// A4: the owner gate denies a non-owner with 403 owner-required (audited), and
// an admin overrides it (audited with override: true).
func TestOwnerGate(t *testing.T) {
	// Propose and review under the configured seat; then move the seat away so
	// the publish session is not an owner.
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")

	id := admissionHTTPID("owner")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	proposeTestContract(t, srv, pub, admissionHTTPContract(id, 1))
	transitionTestContract(t, srv, admin, id, 1, map[string]any{"action": "review"})

	t.Setenv(catalogOwnersEnv, "someone-else")
	rr := pub.do(t, srv, http.MethodPost, admissionTransitionPath(id, 1), map[string]any{"action": "admit"})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("non-owner admit: code=%d want 403 (body=%s)", rr.Code, rr.Body.String())
	}
	var denied struct {
		Code  string `json:"code"`
		Owner string `json:"owner"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &denied); err != nil {
		t.Fatalf("decode denial: %v", err)
	}
	if denied.Code != "owner-required" || denied.Owner != "seat:catalog-owner" {
		t.Fatalf("denial=%+v want owner-required/seat:catalog-owner", denied)
	}

	// The row did not move.
	rr = admin.do(t, srv, http.MethodGet, admissionDetailPath(id, 1), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("detail after denial: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var detail admissionDetail
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Admission.State != admission.ParameterInReview {
		t.Fatalf("a denied transition moved the row to %q", detail.Admission.State)
	}

	// admin overrides the owner gate.
	admitted := transitionTestContract(t, srv, admin, id, 1, map[string]any{"action": "admit"})
	if admitted.Admission.State != admission.ParameterAdmitted {
		t.Fatalf("state=%q want admitted", admitted.Admission.State)
	}
	revisions = append(revisions, admitted.Revision.Digest)

	rr = admin.do(t, srv, http.MethodGet, admissionDetailPath(id, 1), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("detail after override: code=%d body=%s", rr.Code, rr.Body.String())
	}
	detail = admissionDetail{}
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}

	denials := auditPayloads(t, detail.Audit, "parameter.admit")
	var sawDenied, sawOverride bool
	for _, payload := range denials {
		if payload["outcome"] == "denied" &&
			payload["reason"] == "owner-required" &&
			payload["actor"] == "lab:publish" &&
			payload["owner"] == "seat:catalog-owner" {
			sawDenied = true
		}
		if payload["override"] == true && payload["owner"] == "seat:catalog-owner" {
			sawOverride = true
		}
	}
	if !sawDenied {
		t.Fatalf("no audited owner-required denial for lab:publish: %v", denials)
	}
	if !sawOverride {
		t.Fatalf("no audited admin override: %v", denials)
	}
	var overrideActor string
	for _, event := range detail.Audit {
		if event.Action != "parameter.admit" {
			continue
		}
		var payload map[string]any
		_ = json.Unmarshal(event.Payload, &payload)
		if payload["override"] == true {
			overrideActor = event.Actor
		}
	}
	if overrideActor != "lab:admin" {
		t.Fatalf("override actor=%q want lab:admin", overrideActor)
	}
}

// A5: a semantic change at an existing (id, schemaVersion) is contract-immutable;
// a bumped version is admitted and auto-deprecates the old one with replacedBy.
func TestContractImmutability(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")

	id := admissionHTTPID("immutable")
	v1 := admissionHTTPContract(id, 1)
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	_, digest := admitTestContract(t, srv, pub, admin, v1)
	revisions = append(revisions, digest)

	// A different semantic field at the same key is refused.
	changed := v1
	changed.Type = paramcatalog.TypeInteger
	rr := pub.do(t, srv, http.MethodPost, "/api/rm/v1/catalog/proposals", map[string]any{"contract": changed})
	if rr.Code != http.StatusConflict {
		t.Fatalf("changed contract at v1: code=%d want 409 (body=%s)", rr.Code, rr.Body.String())
	}
	var conflict struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &conflict)
	if conflict.Code != "contract-immutable" {
		t.Fatalf("changed contract code=%q want contract-immutable", conflict.Code)
	}

	// A bumped version is admitted and deprecates v1 with replacedBy. An
	// amendment before admission is allowed: contract_digest moves to the
	// amended contract, proposed_digest keeps the first proposal, and the owner
	// is never reassigned by a re-proposal.
	v2 := admissionHTTPContract(id, 2)
	first := proposeTestContract(t, srv, pub, v2)
	if first.State != admission.ParameterProposed || first.ProposedDigest != first.ContractDigest {
		t.Fatalf("first proposal state=%q proposedDigest=%q contractDigest=%q",
			first.State, first.ProposedDigest, first.ContractDigest)
	}
	amended := v2
	amended.Type = paramcatalog.TypeInteger
	amended.Owner = "user:intruder"
	second := proposeTestContract(t, srv, pub, amended)
	if second.State != admission.ParameterProposed {
		t.Fatalf("amended proposal state=%q want proposed", second.State)
	}
	if second.ContractDigest != paramcatalog.ContractDigest(amended) {
		t.Fatalf("amended contract digest=%q want the amended semantic digest", second.ContractDigest)
	}
	if second.ProposedDigest != first.ContractDigest {
		t.Fatalf("amended proposedDigest=%q want the first proposal %q",
			second.ProposedDigest, first.ContractDigest)
	}
	if second.Owner != "seat:catalog-owner" || second.Contract.Owner != "seat:catalog-owner" {
		t.Fatalf("a re-proposal reassigned the owner: column=%q contract=%q",
			second.Owner, second.Contract.Owner)
	}
	transitionTestContract(t, srv, admin, id, 2, map[string]any{"action": "review"})
	admittedResult := transitionTestContract(t, srv, admin, id, 2, map[string]any{"action": "admit"})
	admitted := admittedResult.Admission
	revisions = append(revisions, admittedResult.Revision.Digest)
	if admitted.State != admission.ParameterAdmitted {
		t.Fatalf("v2 state=%q want admitted", admitted.State)
	}
	if admitted.Contract.Type != paramcatalog.TypeInteger {
		t.Fatalf("admitted contract type=%q want the amended %q", admitted.Contract.Type, paramcatalog.TypeInteger)
	}

	rr = admin.do(t, srv, http.MethodGet, admissionDetailPath(id, 1), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("detail v1: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var detail admissionDetail
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail v1: %v", err)
	}
	if detail.Admission.State != admission.ParameterDeprecated || detail.Admission.ReplacedBy != 2 {
		t.Fatalf("v1 state=%q replacedBy=%d want deprecated/2",
			detail.Admission.State, detail.Admission.ReplacedBy)
	}

	// The served document keeps both versions, with v2 active.
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("parameters: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var served parametersResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &served); err != nil {
		t.Fatalf("decode parameters: %v", err)
	}
	lifecycles := map[int]string{}
	for _, param := range served.Parameters {
		if param.ID == id {
			lifecycles[param.SchemaVersion] = param.Lifecycle
		}
	}
	if lifecycles[1] != paramcatalog.LifecycleDeprecated || lifecycles[2] != paramcatalog.LifecycleActive {
		t.Fatalf("served lifecycles=%v want v1 deprecated / v2 active", lifecycles)
	}
}

// A7: retirement is blocked while an entry references the contract, a stale
// acknowledgment is refused, force + the computed digest retires it, and the
// served document no longer contains it.
func TestRetireImpact(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")

	id := admissionHTTPID("retire")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	_, digest := admitTestContract(t, srv, pub, admin, admissionHTTPContract(id, 1))
	revisions = append(revisions, digest)

	// An enabled entry whose when clause references the admitted contract.
	entryID := admissionHTTPID("entry")
	entry := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": id, "op": "eq", "value": "x"}}},
		"requiresDoc": map[string]any{},
		"offerMode":   "always",
		"startMode":   "unattended",
		"priority":    10,
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "integration",
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", entry)
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish entry: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// Without force the retirement is refused with the computed impact.
	rr = admin.do(t, srv, http.MethodPost, admissionTransitionPath(id, 1), map[string]any{"action": "retire"})
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("retire without force: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
	}
	var required struct {
		Code         string           `json:"code"`
		ImpactDigest string           `json:"impactDigest"`
		Impact       admission.Impact `json:"impact"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &required); err != nil {
		t.Fatalf("decode impact-required: %v", err)
	}
	if required.Code != "impact-required" || required.ImpactDigest == "" {
		t.Fatalf("impact-required=%+v", required)
	}
	if !containsString(required.Impact.Entries, entryID) {
		t.Fatalf("impact entries=%v do not include %q", required.Impact.Entries, entryID)
	}

	// The detail preview carries the same computed digest and set, so the
	// Portal can open the confirmation panel before the first transition
	// (C5/M5).
	rr = admin.do(t, srv, http.MethodGet, admissionDetailPath(id, 1), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("admission detail: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var preview admissionDetail
	if err := json.Unmarshal(rr.Body.Bytes(), &preview); err != nil {
		t.Fatalf("decode admission detail: %v (body=%s)", err, rr.Body.String())
	}
	if preview.ImpactDigest != required.ImpactDigest {
		t.Fatalf("detail impactDigest=%q want %q", preview.ImpactDigest, required.ImpactDigest)
	}
	if !containsString(preview.UsedBy.Entries, entryID) {
		t.Fatalf("detail usedBy entries=%v do not include %q", preview.UsedBy.Entries, entryID)
	}

	// A stale acknowledgment is refused.
	rr = admin.do(t, srv, http.MethodPost, admissionTransitionPath(id, 1), map[string]any{
		"action": "retire", "force": true, "impactDigest": strings.Repeat("0", 64),
	})
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("stale impact digest: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
	}
	var stale struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &stale)
	if stale.Code != "impact-stale" {
		t.Fatalf("stale digest code=%q want impact-stale", stale.Code)
	}

	// Force with the computed digest retires the contract.
	retired := transitionTestContract(t, srv, admin, id, 1, map[string]any{
		"action":        "retire",
		"force":         true,
		"impactDigest":  required.ImpactDigest,
		"justification": "integration test retirement",
	})
	if retired.Admission.State != admission.ParameterRetired {
		t.Fatalf("state=%q want retired", retired.Admission.State)
	}
	if !retired.RevisionChanged {
		t.Fatal("retiring a served contract must change the catalog document")
	}
	revisions = append(revisions, retired.Revision.Digest)

	// The served document no longer contains the retired contract.
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("parameters after retire: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var served parametersResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &served); err != nil {
		t.Fatalf("decode parameters: %v", err)
	}
	if served.Source != catalogSourceControlPlane {
		t.Fatalf("parameters source=%q want control-plane", served.Source)
	}
	for _, param := range served.Parameters {
		if param.ID == id {
			t.Fatalf("retired contract %s@%d is still served", id, param.SchemaVersion)
		}
	}

	// The detail keeps the impact evidence.
	rr = admin.do(t, srv, http.MethodGet, admissionDetailPath(id, 1), nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("detail after retire: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var detail admissionDetail
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	retirements := auditPayloads(t, detail.Audit, "parameter.retire")
	if len(retirements) != 1 {
		t.Fatalf("retirement audits=%d want 1", len(retirements))
	}
	impact, _ := retirements[0]["impact"].(map[string]any)
	entries, _ := impact["entries"].([]any)
	if !containsAnyString(entries, entryID) {
		t.Fatalf("retirement audit impact=%v does not record %q", retirements[0]["impact"], entryID)
	}
	if !containsString(detail.UsedBy.Entries, entryID) {
		t.Fatalf("used-by entries=%v do not include %q", detail.UsedBy.Entries, entryID)
	}
}

// M3.9: the transition counters, the queue age gauge, and the serving revision
// gauges are published.
func TestAdmissionMetrics(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")

	id := admissionHTTPID("metrics")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	_, digest := admitTestContract(t, srv, pub, admin, admissionHTTPContract(id, 1))
	revisions = append(revisions, digest)

	// A denied decision on a second contract proves the denied label.
	deniedID := admissionHTTPID("metricsdenied")
	proposeTestContract(t, srv, pub, admissionHTTPContract(deniedID, 1))
	transitionTestContract(t, srv, admin, deniedID, 1, map[string]any{"action": "review"})
	t.Setenv(catalogOwnersEnv, "someone-else")
	rr := pub.do(t, srv, http.MethodPost, admissionTransitionPath(deniedID, 1), map[string]any{"action": "admit"})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("denied admit: code=%d want 403 (body=%s)", rr.Code, rr.Body.String())
	}

	// The queue read publishes the age gauge.
	rr = admin.do(t, srv, http.MethodGet, "/api/rm/v1/catalog/admissions?state=admitted", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("admission queue: code=%d body=%s", rr.Code, rr.Body.String())
	}

	counters, gauges := srv.Metrics.Snapshot()
	allowedKey := renderSeries("relando_engine_parameter_admissions_total",
		map[string]string{"state": admission.ParameterAdmitted, "outcome": "allowed"})
	if counters[allowedKey] < 1 {
		t.Fatalf("counter %s=%d want >= 1 (have %v)", allowedKey, counters[allowedKey], counters)
	}
	deniedKey := renderSeries("relando_engine_parameter_admissions_total",
		map[string]string{"state": admission.ParameterInReview, "outcome": "denied"})
	if counters[deniedKey] != 1 {
		t.Fatalf("counter %s=%d want 1 (have %v)", deniedKey, counters[deniedKey], counters)
	}

	ageKey := renderSeries("relando_engine_parameter_admissions_age_seconds",
		map[string]string{"state": admission.ParameterAdmitted})
	if _, ok := gauges[ageKey]; !ok {
		t.Fatalf("gauge %s is missing (have %v)", ageKey, gauges)
	}
	if gauges[ageKey] < 0 {
		t.Fatalf("gauge %s=%d must not be negative", ageKey, gauges[ageKey])
	}

	active, found, err := srv.DB.ActiveCatalogRevision(context.Background())
	if err != nil || !found {
		t.Fatalf("read the active revision: found=%t err=%v", found, err)
	}
	if gauges["relando_engine_vocabulary_revision"] != active.RevisionID {
		t.Fatalf("relando_engine_vocabulary_revision=%d want %d",
			gauges["relando_engine_vocabulary_revision"], active.RevisionID)
	}
	if gauges["relando_engine_vocabulary_document_bytes"] != int64(len(active.DocumentJSON)) {
		t.Fatalf("relando_engine_vocabulary_document_bytes=%d want %d",
			gauges["relando_engine_vocabulary_document_bytes"], len(active.DocumentJSON))
	}
}

// containsAnyString reports whether a decoded JSON array contains want.
func containsAnyString(values []any, want string) bool {
	for _, value := range values {
		if text, ok := value.(string); ok && text == want {
			return true
		}
	}
	return false
}
