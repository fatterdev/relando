package httpserver

// M2.4/M2.5: the Engine serves the active control-plane catalog revision.
//
// These tests need the lab database (DATABASE_URL). They seed a revision that
// is the embedded floor plus one active test parameter, activate it through the
// store, and assert that /parameters, host coverage and publish validation
// follow it; deleting the active row serves the embedded floor as a whole
// (source: floor), never a partial merge.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

// c5TestParameterID is the test-only parameter appended to the embedded floor.
// The id is fixed so the revision digest is deterministic; the row is deleted in
// cleanup and never reaches the embedded catalog.
const c5TestParameterID = "test.c5.param"

// seedActiveTestCatalogRevision seeds a revision (embedded floor + one active
// test parameter) and activates it. It returns the revision digest and restores
// the embedded floor in cleanup.
func seedActiveTestCatalogRevision(t *testing.T, srv *Server) string {
	t.Helper()
	ctx := context.Background()

	floor, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	floorDoc, err := paramcatalog.Canonical(floor)
	if err != nil {
		t.Fatalf("canonical embedded catalog: %v", err)
	}
	// Parse a private copy: Load returns a shared read-only catalog.
	catalog, err := paramcatalog.Parse(floorDoc)
	if err != nil {
		t.Fatalf("parse embedded catalog copy: %v", err)
	}
	catalog.Parameters = append(catalog.Parameters, paramcatalog.Parameter{
		ID:             c5TestParameterID,
		DisplayName:    "Test-only catalog revision parameter",
		Description:    "Integration test data; never part of the embedded floor.",
		SchemaVersion:  1,
		Type:           paramcatalog.TypeString,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindManual,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityManual,
	})
	doc, err := paramcatalog.Canonical(catalog)
	if err != nil {
		t.Fatalf("canonical custom catalog: %v", err)
	}
	digest, err := paramcatalog.Digest(catalog)
	if err != nil {
		t.Fatalf("digest custom catalog: %v", err)
	}

	// The floor row must exist so cleanup can always restore it.
	if _, _, err := srv.DB.SeedEmbeddedCatalogRevision(ctx); err != nil {
		t.Fatalf("seed embedded catalog revision: %v", err)
	}
	if _, _, err := srv.DB.SeedCatalogRevision(ctx, store.CatalogRevision{
		Digest:        digest,
		SchemaVersion: paramcatalog.SchemaVersion,
		DocumentJSON:  doc,
		Source:        store.CatalogRevisionSourceImport,
		CreatedBy:     "http-integration",
	}); err != nil {
		t.Fatalf("seed test catalog revision: %v", err)
	}
	if err := srv.DB.ActivateCatalogRevision(ctx, digest); err != nil {
		t.Fatalf("activate test catalog revision: %v", err)
	}
	srv.invalidateFleetCache()

	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.DB.ActivateCatalogRevision(cleanupCtx, paramcatalog.EmbeddedVersion()); err != nil {
			t.Logf("cleanup: reactivate the embedded floor: %v", err)
		}
		if _, err := srv.DB.Pool.Exec(cleanupCtx,
			`DELETE FROM rm.parameter_catalog_revision WHERE digest=$1`, digest); err != nil {
			t.Logf("cleanup: delete test catalog revision: %v", err)
		}
		srv.invalidateFleetCache()
	})
	return digest
}

// TestServeActiveRevision (M2.4): /parameters and host coverage serve the
// active control-plane revision; with no active row they serve the embedded
// floor as a whole.
func TestServeActiveRevision(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	digest := seedActiveTestCatalogRevision(t, srv)

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("parameters: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var global parametersResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &global); err != nil {
		t.Fatalf("parameters body: %v", err)
	}
	if global.Source != catalogSourceControlPlane {
		t.Fatalf("source = %q, want %q", global.Source, catalogSourceControlPlane)
	}
	if global.Revision != digest {
		t.Fatalf("revision = %q, want %q", global.Revision, digest)
	}
	if global.VocabularyVersion != matcher.VocabularyVersion {
		t.Fatalf("vocabularyVersion = %q, want the floor identity %q", global.VocabularyVersion, matcher.VocabularyVersion)
	}
	if global.FloorVersion != matcher.VocabularyVersion {
		t.Fatalf("floorVersion = %q, want %q", global.FloorVersion, matcher.VocabularyVersion)
	}
	found := false
	for _, p := range global.Parameters {
		if p.ID == c5TestParameterID {
			found = true
		}
	}
	if !found {
		t.Fatalf("active revision parameter %s is not served: %+v", c5TestParameterID, global.Parameters)
	}

	hostID := "catalog-rev-host-" + uuid.NewString()[:8]
	putTestState(t, srv, hostID, int(uuid.New().ID()%100000)+700000)
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("host parameters: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var hostDoc struct {
		Revision          string `json:"revision"`
		Source            string `json:"source"`
		FloorVersion      string `json:"floorVersion"`
		VocabularyVersion string `json:"vocabularyVersion"`
		Parameters        []struct {
			ParameterID string `json:"parameterId"`
		} `json:"parameters"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &hostDoc); err != nil {
		t.Fatalf("host parameters body: %v", err)
	}
	if hostDoc.Source != catalogSourceControlPlane || hostDoc.Revision != digest {
		t.Fatalf("host source/revision = %q/%q, want %q/%q", hostDoc.Source, hostDoc.Revision, catalogSourceControlPlane, digest)
	}
	if hostDoc.FloorVersion != matcher.VocabularyVersion {
		t.Fatalf("host floorVersion = %q, want %q", hostDoc.FloorVersion, matcher.VocabularyVersion)
	}
	hostFound := false
	for _, row := range hostDoc.Parameters {
		if row.ParameterID == c5TestParameterID {
			hostFound = true
		}
	}
	if !hostFound {
		t.Fatalf("host coverage is missing the active revision parameter: %+v", hostDoc.Parameters)
	}

	// Delete the active custom row: no revision is active any more, so the
	// Engine must serve the embedded floor as a whole (I4).
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`DELETE FROM rm.parameter_catalog_revision WHERE digest=$1`, digest); err != nil {
		t.Fatalf("delete active test revision: %v", err)
	}
	srv.invalidateFleetCache()

	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("floor parameters: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var floorDoc parametersResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &floorDoc); err != nil {
		t.Fatalf("floor parameters body: %v", err)
	}
	if floorDoc.Source != catalogSourceFloor {
		t.Fatalf("source = %q, want %q with no active revision", floorDoc.Source, catalogSourceFloor)
	}
	if floorDoc.Revision != paramcatalog.EmbeddedVersion() {
		t.Fatalf("revision = %q, want the embedded floor %q", floorDoc.Revision, paramcatalog.EmbeddedVersion())
	}
	for _, p := range floorDoc.Parameters {
		if p.ID == c5TestParameterID {
			t.Fatalf("floor must not serve the deleted revision's parameter: %+v", p)
		}
	}
}

// TestPublishUsesActiveRevision (M2.5): entry and release publish validation
// accepts a parameter that exists only in the active revision and rejects a
// parameter that exists in neither.
func TestPublishUsesActiveRevision(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	seedActiveTestCatalogRevision(t, srv)
	ctx := context.Background()

	entryID := "c5-active-entry-" + uuid.NewString()
	body := map[string]any{
		"entryId": entryID,
		"rev":     0,
		"family":  "sql",
		"whenDoc": map[string]any{"all": []any{
			map[string]any{"dim": c5TestParameterID, "op": "eq", "value": "present"},
		}},
		"requiresDoc": map[string]any{},
		"offerMode":   "always",
		"startMode":   "unattended",
		"priority":    1000 + int(uuid.New().ID()%900000),
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish active-revision entry: code=%d body=%s", rr.Code, rr.Body.String())
	}
	t.Cleanup(func() {
		_ = srv.DB.DisableCatalogEntry(ctx, entryID, 0)
	})

	missing := map[string]any{
		"entryId":     "c5-missing-entry-" + uuid.NewString(),
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": "missing.parameter", "op": "eq", "value": "x"}}},
		"requiresDoc": map[string]any{},
		"offerMode":   "always",
		"startMode":   "unattended",
		"priority":    1000 + int(uuid.New().ID()%900000),
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", missing)
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("publish unknown-dimension entry: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "missing.parameter") {
		t.Fatalf("unknown-dimension rejection must name the dimension: %s", rr.Body.String())
	}

	releaseBody := map[string]any{
		"label":     "c5-active-" + uuid.NewString()[:8],
		"createdBy": "http-integration",
		"policyDoc": map[string]any{"canaryPercent": 100},
		"requirements": []any{
			map[string]any{"predicateDoc": map[string]any{"all": []any{
				map[string]any{"dim": c5TestParameterID, "op": "eq", "value": "present"},
			}}},
		},
	}
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases", releaseBody)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create active-revision release: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	releaseID, _ := created["releaseId"].(string)
	if releaseID == "" {
		t.Fatalf("missing releaseId: %v", created)
	}
	t.Cleanup(func() {
		if id, err := uuid.Parse(releaseID); err == nil {
			_ = srv.DB.CloseRelease(ctx, id)
		}
	})

	// The same requirement predicate must fail closed once the floor is active
	// again: the parameter exists only in the control-plane revision.
	if err := srv.DB.ActivateCatalogRevision(ctx, paramcatalog.EmbeddedVersion()); err != nil {
		t.Fatalf("reactivate the embedded floor: %v", err)
	}
	srv.invalidateFleetCache()
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases", map[string]any{
		"label":     "c5-floor-" + uuid.NewString()[:8],
		"createdBy": "http-integration",
		"policyDoc": map[string]any{"canaryPercent": 100},
		"requirements": []any{
			map[string]any{"predicateDoc": map[string]any{"all": []any{
				map[string]any{"dim": c5TestParameterID, "op": "eq", "value": "present"},
			}}},
		},
	})
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("release on the floor with a revision-only parameter: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
	}
}

// TestCatalogRevisionAPI exercises the read surface, the admin activation
// affordance and the not-found/invalid mappings.
func TestCatalogRevisionAPI(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	ctx := context.Background()
	floor := paramcatalog.EmbeddedVersion()
	if _, _, err := srv.DB.SeedEmbeddedCatalogRevision(ctx); err != nil {
		t.Fatalf("seed embedded catalog revision: %v", err)
	}
	if err := srv.DB.ActivateCatalogRevision(ctx, floor); err != nil {
		t.Fatalf("activate embedded catalog revision: %v", err)
	}
	srv.invalidateFleetCache()

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/catalog/revisions", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("list revisions: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var list []catalogRevisionSummary
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatalf("list body: %v", err)
	}
	listed := false
	for _, rev := range list {
		if rev.Digest == floor {
			listed = true
			if !rev.IsActive {
				t.Fatalf("the floor revision must be listed active: %+v", rev)
			}
			if rev.Source != store.CatalogRevisionSourceMigration {
				t.Fatalf("floor source = %q, want %q", rev.Source, store.CatalogRevisionSourceMigration)
			}
		}
	}
	if !listed {
		t.Fatalf("floor revision %s missing from the list: %+v", floor, list)
	}

	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/catalog/revisions/"+floor, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get revision: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var detail struct {
		catalogRevisionSummary
		Document json.RawMessage `json:"document"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &detail); err != nil {
		t.Fatalf("detail body: %v", err)
	}
	if detail.Digest != floor || len(detail.Document) == 0 {
		t.Fatalf("detail = %+v", detail)
	}
	floorCatalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	canonical, err := paramcatalog.Canonical(floorCatalog)
	if err != nil {
		t.Fatalf("canonical embedded catalog: %v", err)
	}
	if !bytes.Equal(detail.Document, canonical) {
		t.Fatalf("served document is not the canonical bytes (got %d bytes, want %d)", len(detail.Document), len(canonical))
	}
	if got := paramcatalog.CanonicalDigest(mustParseCatalog(t, detail.Document)); got != floor {
		t.Fatalf("served document digest = %q, want %q", got, floor)
	}

	unknown := strings.Repeat("0", 64)
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/catalog/revisions/"+unknown, nil); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown revision: code=%d want 404 (body=%s)", rr.Code, rr.Body.String())
	}

	// A corrupt row exists but is never served: detail and activation are 422.
	corrupt := strings.Repeat("a", 64)
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.parameter_catalog_revision (digest, schema_version, document_json, source)
		VALUES ($1, 1, '{"schemaVersion":1}', 'import')
		ON CONFLICT (digest) DO NOTHING`, corrupt); err != nil {
		t.Fatalf("insert corrupt revision: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if _, err := srv.DB.Pool.Exec(cleanupCtx,
			`DELETE FROM rm.parameter_catalog_revision WHERE digest=$1`, corrupt); err != nil {
			t.Logf("cleanup: delete corrupt revision: %v", err)
		}
	})
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/catalog/revisions/"+corrupt, nil); rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("corrupt revision detail: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/revisions/"+corrupt+"/activate", nil); rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("corrupt revision activation: code=%d want 422 (body=%s)", rr.Code, rr.Body.String())
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/revisions/"+unknown+"/activate", nil); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown revision activation: code=%d want 404 (body=%s)", rr.Code, rr.Body.String())
	}

	// Admin activation of the already-active floor is a 200 no-op; a narrowed
	// fleet identity is rejected at the authorization layer.
	req := reqFor(http.MethodPost, "/api/rm/v1/catalog/revisions/"+floor+"/activate")
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	req.Header.Set("X-Relando-Lab-Role", "fleet")
	fleetRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(fleetRR, req)
	if fleetRR.Code != http.StatusForbidden {
		t.Fatalf("fleet activation: code=%d want 403 (body=%s)", fleetRR.Code, fleetRR.Body.String())
	}

	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/revisions/"+floor+"/activate", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("admin activation: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var activated struct {
		Digest string `json:"digest"`
		Source string `json:"source"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &activated); err != nil {
		t.Fatalf("activation body: %v", err)
	}
	if activated.Digest != floor || activated.Source != catalogSourceControlPlane {
		t.Fatalf("activation = %+v, want %s/%s", activated, floor, catalogSourceControlPlane)
	}
}

func mustParseCatalog(t *testing.T, doc []byte) *paramcatalog.Catalog {
	t.Helper()
	catalog, err := paramcatalog.Parse(doc)
	if err != nil {
		t.Fatalf("parse served document: %v", err)
	}
	return catalog
}
