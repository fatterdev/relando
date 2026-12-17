package httpserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
)

func TestListParametersServesCatalog(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	s.listParameters(rec, httptest.NewRequest(http.MethodGet, "/api/rm/v1/parameters", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out parametersResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.SchemaVersion != paramcatalog.SchemaVersionV2 || out.VocabularyVersion == "" {
		t.Fatalf("response = %+v", out)
	}
	found := false
	for _, p := range out.Parameters {
		if p.ID == "db.engine.version" {
			found = true
			if p.Type != "version" || p.Scope != "endpoint" || p.Sensitivity != "internal" {
				t.Fatalf("db.engine.version = %+v", p)
			}
		}
	}
	if !found {
		t.Fatal("db.engine.version not served")
	}
	if len(out.LegacyDims) == 0 {
		t.Fatal("legacy dims missing")
	}
	if out.Source != catalogSourceFloor || out.Revision != paramcatalog.EmbeddedVersion() {
		t.Fatalf("a server without a database serves the floor: source=%q revision=%q", out.Source, out.Revision)
	}
	if out.FloorVersion != matcher.VocabularyVersion || out.VocabularyVersion != matcher.VocabularyVersion {
		t.Fatalf("floor identity fields = %q/%q, want %q", out.FloorVersion, out.VocabularyVersion, matcher.VocabularyVersion)
	}
}

// TestSnapshotCatalogIdentity pins the floor/control-plane reporting and the
// nil-safe accessors every read path relies on (a nil snapshot, and a snapshot
// built by a test fixture without a catalog, both serve the floor).
func TestSnapshotCatalogIdentity(t *testing.T) {
	floor, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	var nilSnap *fleetSnapshot
	revision, source := nilSnap.catalogIdentity()
	if revision != paramcatalog.EmbeddedVersion() || source != catalogSourceFloor {
		t.Fatalf("nil snapshot identity = %q/%q, want the floor", revision, source)
	}
	if nilSnap.servingVocabulary().Version() != matcher.VocabularyVersion {
		t.Fatalf("nil snapshot vocabulary = %q, want the floor", nilSnap.servingVocabulary().Version())
	}
	if got, err := nilSnap.servingCatalog(); err != nil || got != floor {
		t.Fatalf("nil snapshot catalog = %v/%v, want the embedded floor", got, err)
	}

	vocab, err := matcher.NewVocabulary("test-revision-digest", floor.Dims(), floor.Aliases())
	if err != nil {
		t.Fatalf("build test vocabulary: %v", err)
	}
	snap := &fleetSnapshot{
		catalog:       floor,
		catalogDigest: "test-revision-digest",
		catalogSource: catalogSourceControlPlane,
		catalogVocab:  vocab,
	}
	revision, source = snap.catalogIdentity()
	if revision != "test-revision-digest" || source != catalogSourceControlPlane {
		t.Fatalf("control-plane identity = %q/%q", revision, source)
	}
	if snap.servingVocabulary() != vocab {
		t.Fatal("the snapshot must serve its own evaluation vocabulary")
	}
	if got, err := snap.servingCatalog(); err != nil || got != floor {
		t.Fatalf("snapshot catalog = %v/%v", got, err)
	}
}
