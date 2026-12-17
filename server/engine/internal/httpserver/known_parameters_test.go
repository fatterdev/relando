package httpserver

// C5 M6: probeApi 3 known set, per-parameter fence, observation ingress range
// and the /due vocabulary block.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/google/uuid"
)

// floorKnownParameters is the embedded floor's known set: the v1 probeApi 3
// Agent report. A test fixture that keeps probeApi 3 must report it, or the
// per-parameter fence correctly fences every observed parameter.
func floorKnownParameters(t *testing.T) supply.KnownParameters {
	t.Helper()
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	return supply.KnownParametersFromCatalog(catalog)
}

// putKnownHostState reports a probeApi 3 host with an explicit known set.
func putKnownHostState(t *testing.T, srv *Server, hostID string, known supply.KnownParameters, dims map[string]any) {
	t.Helper()
	state := map[string]any{
		"reportedAt":        "2026-11-19T00:00:00Z",
		"probeApi":          supply.ProbeAPI,
		"vocabularyVersion": matcher.VocabularyVersion,
		"knownParameters":   known,
		"endpoints": []any{
			map[string]any{"endpointId": "ep1", "kind": "sqlserver", "scope": "instance"},
		},
		"dimensions": dims,
	}
	rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", state)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("put state %s: code=%d body=%s", hostID, rr.Code, rr.Body.String())
	}
}

func postObservationReport(t *testing.T, srv *Server, hostID string, report map[string]any) (int, map[string]any) {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/observations", report)
	var body map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	return rr.Code, body
}

func floorObservation(parameterID string) map[string]any {
	return map[string]any{
		"parameterId": parameterID, "schemaVersion": 2, "endpointId": "ep1",
		"value": "16.0.4125.3", "observedAt": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
		"status": supply.StatusOK, "providerRef": "ext.m6.probe@1",
	}
}

// TestV3ObservationIngress is M6.2: a v3 report is accepted without a global
// vocabulary match (the Agent proves per-parameter knowledge), a v2 mismatch
// still returns 409, and an unsupported probeApi is rejected.
func TestV3ObservationIngress(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.m6.probe." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	hostID := "m6-ingress-" + uuid.NewString()[:8]
	putKnownHostState(t, srv, hostID, floorKnownParameters(t), map[string]any{"agent": "8.80"})

	observation := floorObservation(collectionParameterID)
	observation["providerRef"] = packID + "@1"

	// v3: a vocabularyVersion from a different build is informational, so the
	// report reaches per-item validation and the admitted observation is
	// accepted.
	code, body := postObservationReport(t, srv, hostID, map[string]any{
		"probeApi":          supply.ProbeAPIVocabulary,
		"vocabularyVersion": "floor-from-a-different-build",
		"observations":      []any{observation},
	})
	if code != http.StatusOK {
		t.Fatalf("v3 report: code=%d body=%v", code, body)
	}
	if accepted, _ := body["accepted"].(float64); int(accepted) != 1 {
		t.Fatalf("v3 report accepted=%v, want 1 (%v)", body["accepted"], body)
	}

	// v2: the global vocabulary equality fence is unchanged.
	code, _ = postObservationReport(t, srv, hostID, map[string]any{
		"probeApi":          supply.ProbeAPICollection,
		"vocabularyVersion": "floor-from-a-different-build",
		"observations":      []any{observation},
	})
	if code != http.StatusConflict {
		t.Fatalf("v2 vocabulary mismatch: code=%d want 409", code)
	}

	// v3: an unknown (id, schemaVersion) is rejected per item, not accepted.
	// SR4 moved the floor to v2, so db.engine.version@2 is now a real contract;
	// the unknown-schema case uses a synthetic id (unknown-parameter) and a
	// version absent from the floor (schema-version-mismatch).
	unknown := floorObservation("test.unknown." + uuid.NewString()[:8])
	unknown["providerRef"] = packID + "@1"
	unknown["schemaVersion"] = 2
	code, body = postObservationReport(t, srv, hostID, map[string]any{
		"probeApi":          supply.ProbeAPIVocabulary,
		"vocabularyVersion": matcher.VocabularyVersion,
		"observations":      []any{unknown},
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown parameter: code=%d want 422 (%v)", code, body)
	}
	rejected, _ := body["rejected"].([]any)
	if len(rejected) != 1 {
		t.Fatalf("rejected = %v, want one entry", body["rejected"])
	}
	row, _ := rejected[0].(map[string]any)
	if row["code"] != "unknown-parameter" {
		t.Fatalf("rejection = %v, want unknown-parameter", row)
	}

	mismatch := floorObservation(collectionParameterID)
	mismatch["providerRef"] = packID + "@1"
	mismatch["schemaVersion"] = 3
	code, body = postObservationReport(t, srv, hostID, map[string]any{
		"probeApi":          supply.ProbeAPIVocabulary,
		"vocabularyVersion": matcher.VocabularyVersion,
		"observations":      []any{mismatch},
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("unknown schemaVersion: code=%d want 422 (%v)", code, body)
	}
	rejected, _ = body["rejected"].([]any)
	if len(rejected) != 1 {
		t.Fatalf("rejected = %v, want one entry", body["rejected"])
	}
	row, _ = rejected[0].(map[string]any)
	if row["code"] != "schema-version-mismatch" {
		t.Fatalf("rejection = %v, want schema-version-mismatch", row)
	}

	// A newer Agent against this Engine fails closed.
	code, _ = postObservationReport(t, srv, hostID, map[string]any{
		"probeApi":     supply.ProbeAPI + 1,
		"observations": []any{observation},
	})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("future probeApi: code=%d want 422", code)
	}
}

// TestCampaignIndependentOfKnownSet is M6.5: two hosts with different known sets
// get the same campaign allocation (the fleet pass is matcher-only) and
// different per-host fences. It also pins the /due vocabulary block and the
// /parameters known summary.
func TestCampaignIndependentOfKnownSet(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.m6.fence." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)

	// An executor pack whose contract requires db.engine.version: the entry is
	// always applicable (campaign non-empty), while the parameter itself is a
	// supply requirement the per-parameter fence can block.
	executorID := "ext.m6.exec." + uuid.NewString()[:8]
	cleanupPackRows(t, srv, executorID)
	manifest := testPackManifest(executorID, 1, []string{"fs_read"}, executorID+":engine", []string{"fs_read"})
	manifest["apiVersion"] = "relando.ext/v2"
	manifest["kind"] = "executor"
	manifest["parameters"] = map[string]any{"requires": []any{map[string]any{
		"id": collectionParameterID, "schemaVersion": 2,
	}}}
	if _, code, body := publishPackBundleResponse(t, srv, executorID, 1, manifest, nil); code != http.StatusCreated {
		t.Fatalf("publish executor pack: code=%d body=%s", code, body)
	}
	if rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+executorID+"/pin",
		map[string]any{"pinnedRev": 1, "enabled": true, "updatedBy": "integration-test"}); rr.Code != http.StatusOK {
		t.Fatalf("pin executor pack: code=%d body=%s", rr.Code, rr.Body.String())
	}

	entryID := "m6-fence-entry-" + uuid.NewString()[:8]
	uniqueVal := int(uuid.New().ID()%100000) + 2100000
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{},
		"requiresDoc": map[string]any{},
		"advancesDoc": map[string]any{"sql.shared": uniqueVal + 1},
		"offerMode":   "when_required",
		"startMode":   "unattended",
		"priority":    10,
		"executorRef": map[string]any{"id": executorID + ":engine", "rev": 1},
		"publishedBy": "http-integration",
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body); rr.Code != http.StatusCreated {
		t.Fatalf("publish: code=%d body=%s", rr.Code, rr.Body.String())
	}
	// A leftover always-offered entry with an unknown condition would surface
	// as ineligible on every later host; remove the test entry explicitly.
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.release_requires WHERE entry_id=$1`, entryID)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.catalog_entry WHERE entry_id=$1`, entryID)
	})
	releaseID := openTestRelease(t, srv, []string{entryID})

	knownHost := "m6-knows-" + uuid.NewString()[:8]
	unknownHost := "m6-unknown-" + uuid.NewString()[:8]
	putKnownHostState(t, srv, knownHost, floorKnownParameters(t), map[string]any{"agent": "8.80"})
	only := supply.NormalizeKnownParameters([]supply.KnownParameter{{ID: "os.build", SchemaVersion: 2}})
	putKnownHostState(t, srv, unknownHost, only, map[string]any{"agent": "8.80"})

	type dueProjection struct {
		Campaign   []string `json:"campaignEntryIds"`
		Ineligible []struct {
			EntryID string `json:"entryId"`
			Reason  string `json:"reason"`
		} `json:"ineligible"`
		Collection *supply.CollectionState `json:"collection"`
		Vocabulary *vocabularyBlock        `json:"vocabulary"`
	}
	dueFor := func(hostID string) dueProjection {
		t.Helper()
		rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due?release="+releaseID, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("due %s: code=%d body=%s", hostID, rr.Code, rr.Body.String())
		}
		var out dueProjection
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("due %s: %v", hostID, err)
		}
		return out
	}

	knows := dueFor(knownHost)
	unknown := dueFor(unknownHost)

	// The campaign allocation is the fleet pass's: identical for both hosts.
	if strings.Join(knows.Campaign, ",") != strings.Join(unknown.Campaign, ",") {
		t.Fatalf("campaign differs by known set: %v vs %v", knows.Campaign, unknown.Campaign)
	}
	foundCampaign := false
	for _, id := range knows.Campaign {
		if id == entryID {
			foundCampaign = true
		}
	}
	if !foundCampaign {
		t.Fatalf("campaign = %v, want %s", knows.Campaign, entryID)
	}

	// The knowing host collects the missing observation.
	if knows.Collection == nil || knows.Collection.State != supply.CollectionCollecting {
		t.Fatalf("knowing host collection = %+v, want collecting", knows.Collection)
	}
	// The unknown host is fenced per parameter, with the precise reason.
	fenced := false
	for _, reason := range unknown.Ineligible {
		if strings.Contains(reason.Reason, supply.ReasonAgentVocabularyUnknown) &&
			strings.Contains(reason.Reason, "db.engine.version") {
			fenced = true
		}
	}
	if !fenced {
		t.Fatalf("unknown host reasons = %+v, want agent-vocabulary-unknown for db.engine.version", unknown.Ineligible)
	}
	if unknown.Collection != nil && unknown.Collection.State == supply.CollectionCollecting {
		t.Fatalf("a fenced host must not collect: %+v", unknown.Collection)
	}

	// /due carries the additive serving-revision identity (informational).
	for name, due := range map[string]dueProjection{"knows": knows, "unknown": unknown} {
		if due.Vocabulary == nil || due.Vocabulary.Revision == "" || due.Vocabulary.Digest != due.Vocabulary.Revision ||
			due.Vocabulary.FloorVersion != matcher.VocabularyVersion {
			t.Fatalf("%s vocabulary block = %+v", name, due.Vocabulary)
		}
		if due.Vocabulary.Source != catalogSourceControlPlane && due.Vocabulary.Source != catalogSourceFloor {
			t.Fatalf("%s vocabulary source = %q", name, due.Vocabulary.Source)
		}
	}

	// /parameters exposes the per-parameter fence projection for diagnosis.
	params := func(hostID string) map[string]any {
		t.Helper()
		rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/parameters", nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("parameters %s: code=%d body=%s", hostID, rr.Code, rr.Body.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
			t.Fatalf("parameters %s: %v", hostID, err)
		}
		return doc
	}
	knownRow := func(doc map[string]any, parameterID string) (any, bool) {
		rows, _ := doc["parameters"].([]any)
		for _, raw := range rows {
			row, _ := raw.(map[string]any)
			if row["parameterId"] == parameterID {
				return row["known"], true
			}
		}
		return nil, false
	}
	knowsParams := params(knownHost)
	if known, ok := knownRow(knowsParams, "db.engine.version"); !ok || known != true {
		t.Fatalf("knowing host db.engine.version known=%v ok=%t", known, ok)
	}
	unknownParams := params(unknownHost)
	if known, ok := knownRow(unknownParams, "db.engine.version"); !ok || known != false {
		t.Fatalf("unknown host db.engine.version known=%v ok=%t", known, ok)
	}
	summary, _ := unknownParams["knownParameters"].(map[string]any)
	if summary == nil || summary["reported"] != true || summary["count"] != float64(1) || summary["truncated"] != false {
		t.Fatalf("unknown host known summary = %v", unknownParams["knownParameters"])
	}
}
