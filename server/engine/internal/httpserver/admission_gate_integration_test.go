package httpserver

// C5/M4 ingress gates (M4.7, A7): the observation gate, the pin gate, the
// publish reason pre-scan and the retirement fail-closed path. They need the lab
// database (DATABASE_URL) and migrations 015/016; integrationServer skips
// without it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

// admissionObservedContract is a test-only observed host-scoped contract, so an
// observation can be posted without an endpoint.
func admissionObservedContract(id string, version int) paramcatalog.Parameter {
	return paramcatalog.Parameter{
		ID:             id,
		DisplayName:    "Admission observation test parameter",
		Description:    "Test-only observed contract; never part of the embedded floor.",
		SchemaVersion:  version,
		Type:           paramcatalog.TypeString,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindObserved,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Freshness:      "1h",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityProbeOnly,
	}
}

// postedObservation is the decoded rejection entry of an observation report.
type postedObservation struct {
	Accepted int `json:"accepted"`
	Rejected []struct {
		ParameterID string `json:"parameterId"`
		EndpointID  string `json:"endpointId"`
		Code        string `json:"code"`
		Detail      string `json:"detail"`
	} `json:"rejected"`
}

// postAdmissionObservations posts one observation report and returns the decoded
// accepted/rejected summary.
func postAdmissionObservations(t *testing.T, srv *Server, hostID string, observation map[string]any) postedObservation {
	t.Helper()
	report := map[string]any{
		"probeApi":          supply.ProbeAPI,
		"vocabularyVersion": matcher.VocabularyVersion,
		"observations":      []any{observation},
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/observations", report)
	if rr.Code != http.StatusOK && rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("observations: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var out postedObservation
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode observations: %v (body=%s)", err, rr.Body.String())
	}
	return out
}

// probePackManifestMap builds a valid v2 probe pack document for the HTTP pack
// publish path.
func probePackManifestMap(packID string, rev int, parameterID string, schemaVersion int, endpointScoped bool) map[string]any {
	provides := map[string]any{"id": parameterID, "schemaVersion": schemaVersion}
	var probe map[string]any
	capabilities := []string{"store_read"}
	if endpointScoped {
		provides["type"] = "version"
		provides["endpointKinds"] = []string{"sqlserver"}
		probe = map[string]any{
			"parameter": parameterID, "kind": "sql_query", "endpointKind": "sqlserver",
			"query":        "SELECT SERVERPROPERTY('ProductVersion')",
			"output":       map[string]any{"column": 0, "type": "version"},
			"capabilities": []string{"store_read"},
		}
	} else {
		provides["type"] = "string"
		capabilities = []string{"tool_run"}
		probe = map[string]any{
			"parameter": parameterID, "kind": "command", "tool": "hostname",
			"output":       map[string]any{"selector": "text", "type": "string"},
			"capabilities": []string{"tool_run"},
		}
	}
	return map[string]any{
		"apiVersion":   "relando.ext/v2",
		"id":           packID,
		"rev":          rev,
		"kind":         "probe",
		"capabilities": capabilities,
		"parameters":   map[string]any{"provides": []any{provides}},
		"probes":       []any{probe},
	}
}

// seedProbePackFor publishes and pins a v2 probe pack for one test contract,
// without a provider admission row.
func seedProbePackFor(t *testing.T, srv *Server, packID, parameterID string, schemaVersion int) {
	t.Helper()
	ctx := context.Background()
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersionV2,
		ID:           packID,
		Rev:          1,
		Kind:         "probe",
		Capabilities: []string{"tool_run"},
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: parameterID, SchemaVersion: schemaVersion, Type: "string",
		}}},
		Probes: []packmanifest.Probe{{
			Parameter: parameterID, Kind: packmanifest.ProbeKindCommand, Tool: "hostname",
			Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "string"},
			Capabilities: []string{"tool_run"},
		}},
	}
	index, err := store.BuildExtensionManifest(packID, 1, manifest)
	if err != nil {
		t.Fatalf("build probe manifest %s@1: %v", packID, err)
	}
	sum := sha256Hex(packID)
	if err := srv.DB.PublishExecutorWithManifest(ctx, store.ExecutorAssetRow{
		ID: packID, Rev: 1, ContentHash: sum, Format: "archive",
	}, index); err != nil {
		t.Fatalf("publish probe pack %s@1: %v", packID, err)
	}
	if _, err := srv.DB.UpsertExtensionPin(ctx, store.ExtensionPin{PackID: packID, PinnedRev: 1, Enabled: true}); err != nil {
		t.Fatalf("pin probe pack %s@1: %v", packID, err)
	}
	t.Cleanup(func() {
		_, _ = srv.DB.UpsertExtensionPin(ctx, store.ExtensionPin{PackID: packID, PinnedRev: 1, Enabled: false})
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.provider_admission WHERE pack_id = $1`, packID)
	})
}

func sha256Hex(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// TestObservationAdmissionGate proves the observation ingress applies the
// parameter and provider admission projection: pending/retired contracts and
// non-admitted provider edges are rejected with the precise reason, while an
// admitted (and a pinned deprecated) edge is accepted.
func TestObservationAdmissionGate(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	hostID := "admission-obs-" + uuid.NewString()
	putTestState(t, srv, hostID, 5)
	observedAt := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)

	// A proposed contract is not admitted: the observation is rejected before
	// the catalog shape checks.
	proposedID := admissionHTTPID("obsproposed")
	proposeTestContract(t, srv, pub, admissionObservedContract(proposedID, 1))
	out := postAdmissionObservations(t, srv, hostID, map[string]any{
		"parameterId": proposedID, "schemaVersion": 1, "value": "x",
		"observedAt": observedAt, "status": supply.StatusOK, "providerRef": "ext.test.absent@1",
	})
	if out.Accepted != 0 || len(out.Rejected) != 1 || out.Rejected[0].Code != supply.ReasonParameterNotAdmitted {
		t.Fatalf("proposed observation = %+v, want parameter-not-admitted", out)
	}

	// A retired contract is a hard stop.
	retiredID := admissionHTTPID("obsretired")
	_, digest := admitTestContract(t, srv, pub, admin, admissionObservedContract(retiredID, 1))
	revisions = append(revisions, digest)
	retired := transitionTestContract(t, srv, admin, retiredID, 1, map[string]any{"action": "retire"})
	revisions = append(revisions, retired.Revision.Digest)
	out = postAdmissionObservations(t, srv, hostID, map[string]any{
		"parameterId": retiredID, "schemaVersion": 1, "value": "x",
		"observedAt": observedAt, "status": supply.StatusOK, "providerRef": "ext.test.absent@1",
	})
	if out.Accepted != 0 || len(out.Rejected) != 1 || out.Rejected[0].Code != supply.ReasonParameterRetired {
		t.Fatalf("retired observation = %+v, want parameter-retired", out)
	}

	// A pinned probe pack is not an admitted provider: no row, then proposed,
	// then revoked, all fail closed with the precise provider reason.
	packID := "ext.it.obs." + uuid.NewString()[:8]
	seedProbePack(t, srv, packID)
	versionObservation := map[string]any{
		"parameterId": collectionParameterID, "schemaVersion": 2, "endpointId": "ep1",
		"value": "16.0.4125.3", "observedAt": observedAt, "status": supply.StatusOK,
		"providerRef": packID + "@1",
	}
	out = postAdmissionObservations(t, srv, hostID, versionObservation)
	if out.Accepted != 0 || len(out.Rejected) != 1 || out.Rejected[0].Code != supply.ReasonProviderNotAdmitted {
		t.Fatalf("missing provider edge = %+v, want provider-not-admitted", out)
	}

	insertProposedProviderEdge(t, srv, collectionParameterID, 2, packID, 1)
	srv.invalidateFleetCache()
	out = postAdmissionObservations(t, srv, hostID, versionObservation)
	if out.Accepted != 0 || len(out.Rejected) != 1 || out.Rejected[0].Code != supply.ReasonProviderNotAdmitted {
		t.Fatalf("proposed provider edge = %+v, want provider-not-admitted", out)
	}

	if _, err := srv.DB.Pool.Exec(context.Background(), `
		UPDATE rm.provider_admission SET state=$1
		WHERE parameter_id=$2 AND schema_version=2 AND pack_id=$3 AND rev=1`,
		supply.ProviderStateRevoked, collectionParameterID, packID); err != nil {
		t.Fatalf("revoke the provider edge: %v", err)
	}
	srv.invalidateFleetCache()
	out = postAdmissionObservations(t, srv, hostID, versionObservation)
	if out.Accepted != 0 || len(out.Rejected) != 1 || out.Rejected[0].Code != supply.ReasonProviderRevoked {
		t.Fatalf("revoked provider edge = %+v, want provider-revoked", out)
	}

	// An admitted edge is accepted.
	admittedPack := "ext.it.obs.adm." + uuid.NewString()[:8]
	seedProbePack(t, srv, admittedPack)
	insertProposedProviderEdge(t, srv, collectionParameterID, 2, admittedPack, 1)
	rr := admin.do(t, srv, http.MethodPost, providerTransitionPath(collectionParameterID, 2, admittedPack, 1),
		map[string]any{"action": "admit"})
	if rr.Code != http.StatusOK {
		t.Fatalf("admit provider: code=%d body=%s", rr.Code, rr.Body.String())
	}
	out = postAdmissionObservations(t, srv, hostID, map[string]any{
		"parameterId": collectionParameterID, "schemaVersion": 2, "endpointId": "ep1",
		"value": "16.0.4125.3", "observedAt": observedAt, "status": supply.StatusOK,
		"providerRef": admittedPack + "@1",
	})
	if out.Accepted != 1 || len(out.Rejected) != 0 {
		t.Fatalf("admitted provider edge = %+v, want accepted", out)
	}

	// A pinned deprecated version is accepted for diagnosis: the edge was
	// admitted before v2 deprecated v1, and the document keeps both versions.
	deprecatedID := admissionHTTPID("obsdeprecated")
	_, digest = admitTestContract(t, srv, pub, admin, admissionObservedContract(deprecatedID, 1))
	revisions = append(revisions, digest)
	deprecatedPack := "ext.it.obs.dep." + uuid.NewString()[:8]
	seedProbePackFor(t, srv, deprecatedPack, deprecatedID, 1)
	admitProbeProvider(t, srv, deprecatedPack, deprecatedID, 1)
	_, digest = admitTestContract(t, srv, pub, admin, admissionObservedContract(deprecatedID, 2))
	revisions = append(revisions, digest)

	out = postAdmissionObservations(t, srv, hostID, map[string]any{
		"parameterId": deprecatedID, "schemaVersion": 1, "value": "x",
		"observedAt": observedAt, "status": supply.StatusOK, "providerRef": deprecatedPack + "@1",
	})
	if out.Accepted != 1 || len(out.Rejected) != 0 {
		t.Fatalf("deprecated pinned observation = %+v, want accepted", out)
	}
}

// TestPinNoAdmittedEdge proves the pin gate: an all-proposed pack cannot be
// enabled, admitting the parameter + provider edge makes it pinnable, and a pack
// with no parameter edges is unaffected.
func TestPinNoAdmittedEdge(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	admin := newLabClient(t, srv, "admin")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	packID := "ext.it.pin." + uuid.NewString()[:8]
	publishTestPackBundle(t, srv, packID, 1, probePackManifestMap(packID, 1, collectionParameterID, 2, true))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.extension_pin WHERE pack_id = $1`, packID)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.extension_manifest WHERE pack_id = $1`, packID)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.executor_asset WHERE executor_id = $1`, packID)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.provider_admission WHERE pack_id = $1`, packID)
	})
	pin := func() *httptest.ResponseRecorder {
		return authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin",
			map[string]any{"pinnedRev": 1, "enabled": true, "updatedBy": "integration-test"})
	}

	// No admission row at all: nothing is admitted.
	rr := pin()
	if rr.Code != http.StatusConflict {
		t.Fatalf("pin without an edge: code=%d want 409 (body=%s)", rr.Code, rr.Body.String())
	}
	var refusal struct {
		Code     string         `json:"code"`
		Proposed []proposedEdge `json:"proposed"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &refusal); err != nil {
		t.Fatalf("decode pin refusal: %v", err)
	}
	if refusal.Code != "no-admitted-edge" {
		t.Fatalf("pin refusal code=%q want no-admitted-edge", refusal.Code)
	}
	if len(refusal.Proposed) != 1 || refusal.Proposed[0].ParameterID != collectionParameterID ||
		refusal.Proposed[0].SchemaVersion != 2 {
		t.Fatalf("proposed edges = %+v, want %s@2", refusal.Proposed, collectionParameterID)
	}
	var pins int
	if err := srv.DB.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM rm.extension_pin WHERE pack_id=$1`, packID).Scan(&pins); err != nil {
		t.Fatalf("count pins: %v", err)
	}
	if pins != 0 {
		t.Fatalf("a refused pin wrote %d rows; it must write none", pins)
	}

	// C5/M5: the read-only assessment exposes the same refusal before a write.
	assessment := func() extensionAdmissionAssessment {
		t.Helper()
		rr := authedJSON(t, srv, http.MethodGet,
			"/api/rm/v1/extensions/"+packID+"/revs/1/admission", nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET admission assessment: code=%d body=%s", rr.Code, rr.Body.String())
		}
		var out extensionAdmissionAssessment
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode admission assessment: %v (body=%s)", err, rr.Body.String())
		}
		return out
	}
	a := assessment()
	if a.PinAllowed || a.Reason != "no-admitted-edge" {
		t.Fatalf("assessment before admission = %+v, want pinAllowed=false reason=no-admitted-edge", a)
	}
	if !a.Indexed || len(a.Edges) != 1 {
		t.Fatalf("assessment edges = %+v, want one indexed edge", a.Edges)
	}
	if edge := a.Edges[0]; edge.ParameterID != collectionParameterID || edge.SchemaVersion != 2 ||
		edge.ParameterState != supply.ParameterStateAdmitted ||
		edge.ProviderState != supply.ProviderStateProposed || edge.Admitted {
		t.Fatalf("assessment edge = %+v, want admitted parameter with a proposed provider (the pack publish proposes it), not admitted", edge)
	}

	// A proposed edge is still not admitted.
	insertProposedProviderEdge(t, srv, collectionParameterID, 2, packID, 1)
	if a := assessment(); a.PinAllowed || len(a.Edges) != 1 ||
		a.Edges[0].ProviderState != supply.ProviderStateProposed {
		t.Fatalf("assessment with a proposed provider = %+v, want still blocked with providerState=proposed", a)
	}
	if rr := pin(); rr.Code != http.StatusConflict {
		t.Fatalf("pin with only a proposed edge: code=%d want 409 (body=%s)", rr.Code, rr.Body.String())
	}

	// Admitting the parameter (already admitted by the backfill) and the
	// provider edge makes the pack pinnable.
	rr = admin.do(t, srv, http.MethodPost, providerTransitionPath(collectionParameterID, 2, packID, 1),
		map[string]any{"action": "admit"})
	if rr.Code != http.StatusOK {
		t.Fatalf("admit provider: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if a := assessment(); !a.PinAllowed || a.Reason != "" || len(a.Admitted) != 1 ||
		a.Admitted[0] != collectionParameterID+"@2" || len(a.Proposed) != 0 {
		t.Fatalf("assessment after admission = %+v, want pinnable with %s@2 admitted", a, collectionParameterID)
	}
	if rr := pin(); rr.Code != http.StatusOK {
		t.Fatalf("pin with an admitted edge: code=%d want 200 (body=%s)", rr.Code, rr.Body.String())
	}

	// A pack with no parameter edges is unaffected.
	plainID := "ext.it.pin.plain." + uuid.NewString()[:8]
	publishTestPackBundle(t, srv, plainID, 1,
		testPackManifest(plainID, 1, []string{"fs_read"}, plainID+":engine", []string{"fs_read"}))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.extension_pin WHERE pack_id = $1`, plainID)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.extension_manifest WHERE pack_id = $1`, plainID)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.executor_asset WHERE executor_id = $1`, plainID)
	})
	rr = authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+plainID+"/pin",
		map[string]any{"pinnedRev": 1, "enabled": true, "updatedBy": "integration-test"})
	if rr.Code != http.StatusOK {
		t.Fatalf("pin a pack without parameter edges: code=%d want 200 (body=%s)", rr.Code, rr.Body.String())
	}
	rr = authedJSON(t, srv, http.MethodGet,
		"/api/rm/v1/extensions/"+plainID+"/revs/1/admission", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET admission assessment for a pack without edges: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var plain extensionAdmissionAssessment
	if err := json.Unmarshal(rr.Body.Bytes(), &plain); err != nil {
		t.Fatalf("decode plain assessment: %v (body=%s)", err, rr.Body.String())
	}
	if !plain.Indexed || !plain.PinAllowed || len(plain.Edges) != 0 || plain.Edges == nil {
		t.Fatalf("plain assessment = %+v, want indexed, pinnable, and an empty non-nil edges array", plain)
	}
}

// TestPublishAdmissionReasons is M4.7: the publish pre-scan names the admission
// reason (proposed/retired) for an entry or release, accepts a deprecated bare
// dim, and leaves an unknown dim to the generic 422.
func TestPublishAdmissionReasons(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	entryBody := func(entryID, dim string) map[string]any {
		return map[string]any{
			"entryId": entryID, "rev": 0, "family": "sql",
			"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": dim, "op": "eq", "value": "x"}}},
			"requiresDoc": map[string]any{},
			"offerMode":   "always", "startMode": "unattended",
			"priority":    1000 + int(uuid.New().ID()%800000),
			"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
			"publishedBy": "integration",
		}
	}
	assertBlock := func(rr *httptest.ResponseRecorder, code, parameterID string, replacedBy int) {
		t.Helper()
		if rr.Code != http.StatusUnprocessableEntity {
			t.Fatalf("publish: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
		}
		var body struct {
			Code        string `json:"code"`
			Message     string `json:"message"`
			ParameterID string `json:"parameterId"`
			ReplacedBy  int    `json:"replacedBy"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode refusal: %v (body=%s)", err, rr.Body.String())
		}
		if body.Code != code || body.ParameterID != parameterID || body.ReplacedBy != replacedBy {
			t.Fatalf("refusal = %+v, want code=%q parameterId=%q replacedBy=%d", body, code, parameterID, replacedBy)
		}
		if body.Message == "" {
			t.Fatalf("refusal has no message: %+v", body)
		}
	}

	// A proposed contract: entry and release both name parameter-not-admitted.
	proposedID := admissionHTTPID("publishproposed")
	proposeTestContract(t, srv, pub, admissionObservedContract(proposedID, 1))
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries",
		entryBody("test.publish."+uuid.NewString(), proposedID))
	assertBlock(rr, supply.ReasonParameterNotAdmitted, proposedID, 0)

	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases", map[string]any{
		"label": "it-admission-" + uuid.NewString()[:8], "createdBy": "integration",
		"policyDoc": map[string]any{"canaryPercent": 100},
		"requirements": []any{map[string]any{"predicateDoc": map[string]any{
			"all": []any{map[string]any{"dim": proposedID, "op": "eq", "value": "x"}},
		}}},
	})
	assertBlock(rr, supply.ReasonParameterNotAdmitted, proposedID, 0)
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/preview", map[string]any{
		"label": "it-admission-" + uuid.NewString()[:8], "createdBy": "integration",
		"policyDoc": map[string]any{"canaryPercent": 100},
		"requirements": []any{map[string]any{"predicateDoc": map[string]any{
			"all": []any{map[string]any{"dim": proposedID, "op": "eq", "value": "x"}},
		}}},
	})
	assertBlock(rr, supply.ReasonParameterNotAdmitted, proposedID, 0)

	// A retired contract: parameter-retired.
	retiredID := admissionHTTPID("publishretired")
	_, digest := admitTestContract(t, srv, pub, admin, admissionHTTPContract(retiredID, 1))
	revisions = append(revisions, digest)
	retired := transitionTestContract(t, srv, admin, retiredID, 1, map[string]any{"action": "retire"})
	revisions = append(revisions, retired.Revision.Digest)
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries",
		entryBody("test.publish."+uuid.NewString(), retiredID))
	assertBlock(rr, supply.ReasonParameterRetired, retiredID, 0)

	// A deprecated bare dim is accepted: the active version resolves it.
	deprecatedID := admissionHTTPID("publishdeprecated")
	_, digest = admitTestContract(t, srv, pub, admin, admissionHTTPContract(deprecatedID, 1))
	revisions = append(revisions, digest)
	_, digest = admitTestContract(t, srv, pub, admin, admissionHTTPContract(deprecatedID, 2))
	revisions = append(revisions, digest)
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries",
		entryBody("test.publish."+uuid.NewString(), deprecatedID))
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish with a deprecated active dim: code=%d want 201 (body=%s)", rr.Code, rr.Body.String())
	}

	// An unknown dim stays a generic 422 (the pre-scan does not invent a reason).
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries",
		entryBody("test.publish."+uuid.NewString(), "test.unknown."+strings.ReplaceAll(uuid.NewString(), "-", "")))
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("publish with an unknown dim: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
	}
}

// TestRetirementFailsClosed is A7: a retired contract blocks a new entry, its
// observations are rejected, and a resolver lock pinning it fails closed with
// parameter-retired.
func TestRetirementFailsClosed(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	retiredID := admissionHTTPID("retireclosed")
	_, digest := admitTestContract(t, srv, pub, admin, admissionObservedContract(retiredID, 1))
	revisions = append(revisions, digest)
	retired := transitionTestContract(t, srv, admin, retiredID, 1, map[string]any{"action": "retire"})
	revisions = append(revisions, retired.Revision.Digest)

	// A new entry referencing the retired contract is refused with the precise
	// reason (not a generic unknown dimension).
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", map[string]any{
		"entryId": "test.retired." + uuid.NewString(), "rev": 0, "family": "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": retiredID, "op": "eq", "value": "x"}}},
		"requiresDoc": map[string]any{}, "offerMode": "always", "startMode": "unattended",
		"priority": 1200, "executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
	})
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("entry with a retired dim: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
	}
	var refusal struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &refusal)
	if refusal.Code != supply.ReasonParameterRetired {
		t.Fatalf("entry refusal code=%q want parameter-retired", refusal.Code)
	}

	// An observation of the retired contract is rejected.
	hostID := "retire-obs-" + uuid.NewString()
	putTestState(t, srv, hostID, 6)
	out := postAdmissionObservations(t, srv, hostID, map[string]any{
		"parameterId": retiredID, "schemaVersion": 1, "value": "x",
		"observedAt": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
		"status":     supply.StatusOK, "providerRef": "ext.test.retired@1",
	})
	if out.Accepted != 0 || len(out.Rejected) != 1 || out.Rejected[0].Code != supply.ReasonParameterRetired {
		t.Fatalf("retired observation = %+v, want parameter-retired", out)
	}

	// A release lock pinning the retired contract fails closed in the resolver
	// (the M4-B2 pack/probe path completes the /due end-to-end assertion).
	projection, err := srv.DB.AdmissionProjection(context.Background())
	if err != nil {
		t.Fatalf("admission projection: %v", err)
	}
	lock := supply.ReleaseSupplyLock{
		ReleaseID: "test-retired-release", PolicyVersion: supply.PolicyVersion,
		Parameters: []supply.LockParameter{{
			ID: retiredID, SchemaVersion: 1, Scope: paramcatalog.ScopeHost, Freshness: "1h",
		}},
	}
	lock.Normalize()
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	resolution, err := supply.Resolve(supply.ResolverInput{
		ReleaseID: "test-retired-release",
		Catalog:   catalog,
		Steps:     []supply.StepContract{{EntryID: "test.retired.entry", ExecutorID: "ext.test.track", ExecutorRev: 1}},
		Contracts: map[string]supply.ExecutorContract{"ext.test.track": {
			ID: "ext.test.track", Rev: 1, ContentHash: "hash",
			Requires: []supply.ParameterRequirement{{ID: retiredID, SchemaVersion: 1}},
		}},
		Providers: []supply.ProviderCandidate{{
			ParameterID: retiredID, ProviderRef: "ext.test.pack@1", ContentHash: "hash",
			Trust: "lab", AdmissionState: supply.ProviderStateAdmitted,
		}},
		Host: supply.HostContext{
			HostID: "test-host", ProbeAPI: supply.ProbeAPI,
			VocabularyVersion: matcher.VocabularyVersion,
		},
		Now:               time.Now().UTC(),
		CurrentVocabulary: matcher.VocabularyVersion,
		ReleaseLock:       &lock,
		Admission:         projection.View(),
	})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	found := false
	for _, reason := range resolution.Ineligible {
		if reason.Code == supply.ReasonParameterRetired && reason.ParameterID == retiredID {
			found = true
		}
	}
	if !found {
		t.Fatalf("resolver reasons = %+v, want parameter-retired for %s", resolution.Ineligible, retiredID)
	}
	if _, eligible := resolution.EligibleEntryIDs["test.retired.entry"]; eligible {
		t.Fatal("a lock pinning a retired contract must block the step")
	}
}
