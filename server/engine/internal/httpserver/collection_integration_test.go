package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const collectionParameterID = "db.engine.version"

// seedProbeProvider publishes and pins a v2 declarative probe pack that
// provides db.engine.version and admits its provider edge, mirroring the M4
// legacy provider seed for an enabled pin whose contract is in the catalog.
// Other enabled providers for the parameter are temporarily disabled so a dirty
// lab DB cannot make the provider ambiguous; every pin is restored in cleanup.
func seedProbeProvider(t *testing.T, srv *Server, packID string) {
	t.Helper()
	seedProbePack(t, srv, packID)
	admitProbeProvider(t, srv, packID, collectionParameterID, 2)
}

// seedProbePack publishes and pins a v2 declarative probe pack that provides
// db.engine.version, without a provider admission row: the pack is pinned but
// its provider edge is not admitted (C5/M4 decision 3).
func seedProbePack(t *testing.T, srv *Server, packID string) {
	t.Helper()
	disableProbeProviders(t, srv, collectionParameterID)
	ctx := context.Background()
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersionV2,
		ID:           packID,
		Rev:          1,
		Kind:         "probe",
		Capabilities: []string{"store_read"},
		Parameters: &packmanifest.Parameters{
			Provides: []packmanifest.ParameterContract{{
				ID: collectionParameterID, SchemaVersion: 2,
				EndpointKinds: []string{"sqlserver"}, Type: "version",
			}},
		},
		Probes: []packmanifest.Probe{{
			Parameter:    collectionParameterID,
			Kind:         "sql_query",
			EndpointKind: "sqlserver",
			Query:        "SELECT SERVERPROPERTY('ProductVersion')",
			Output:       &packmanifest.ProbeOutput{Column: 0, Type: "version"},
			Capabilities: []string{"store_read"},
			Placement:    "host",
		}},
	}
	index, err := store.BuildExtensionManifest(packID, 1, manifest)
	if err != nil {
		t.Fatalf("build probe manifest %s@1: %v", packID, err)
	}
	sum := sha256.Sum256([]byte(packID))
	if err := srv.DB.PublishExecutorWithManifest(ctx, store.ExecutorAssetRow{
		ID: packID, Rev: 1, ContentHash: hex.EncodeToString(sum[:]), Format: "archive",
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

// admitProbeProvider writes an admitted provider edge for one pinned probe
// pack, using the admission row's contract digest (falling back to the embedded
// floor for a pack seeded before the contract was admitted).
func admitProbeProvider(t *testing.T, srv *Server, packID, parameterID string, schemaVersion int) {
	t.Helper()
	ctx := context.Background()
	var digest string
	err := srv.DB.Pool.QueryRow(ctx, `
		SELECT contract_digest FROM rm.parameter_admission
		WHERE parameter_id=$1 AND schema_version=$2`, parameterID, schemaVersion).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		catalog, catalogErr := paramcatalog.Load()
		if catalogErr != nil {
			t.Fatalf("load catalog: %v", catalogErr)
		}
		parameter, ok := catalog.LookupVersion(parameterID, schemaVersion)
		if !ok {
			t.Fatalf("parameter %s@%d is not in the embedded catalog", parameterID, schemaVersion)
		}
		digest = paramcatalog.ContractDigest(parameter)
	} else if err != nil {
		t.Fatalf("read the parameter admission %s@%d: %v", parameterID, schemaVersion, err)
	}
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.provider_admission (
			parameter_id, schema_version, pack_id, rev, state, contract_digest,
			capabilities, risk_class, proposed_by, decision_by, decided_at
		) VALUES ($1,$2,$3,1,$4,$5,$6,'low','integration-test',$7,now())
		ON CONFLICT (parameter_id, schema_version, pack_id, rev) DO UPDATE SET
			state = EXCLUDED.state,
			contract_digest = EXCLUDED.contract_digest,
			updated_at = now()`,
		parameterID, schemaVersion, packID, supply.ProviderStateAdmitted,
		digest, []string{"store_read"}, "integration-test"); err != nil {
		t.Fatalf("admit provider %s@%d %s@1: %v", parameterID, schemaVersion, packID, err)
	}
	srv.invalidateFleetCache()
}

// disableProbeProviders disables every enabled pack that provides a probe for
// parameterID and restores the pins in cleanup.
func disableProbeProviders(t *testing.T, srv *Server, parameterID string) {
	t.Helper()
	ctx := context.Background()
	packs, err := srv.DB.ListEnabledPacks(ctx)
	if err != nil {
		t.Fatalf("list enabled packs: %v", err)
	}
	for _, pack := range packs {
		if pack.Provides == nil {
			continue
		}
		provides := false
		for _, probe := range pack.Provides.Probes {
			if probe.Parameter == parameterID {
				provides = true
				break
			}
		}
		if !provides {
			continue
		}
		id, rev := pack.ID, pack.Rev
		if _, err := srv.DB.UpsertExtensionPin(ctx, store.ExtensionPin{PackID: id, PinnedRev: rev, Enabled: false}); err != nil {
			t.Fatalf("disable probe provider %s@%d: %v", id, rev, err)
		}
		t.Cleanup(func() {
			_, _ = srv.DB.UpsertExtensionPin(ctx, store.ExtensionPin{PackID: id, PinnedRev: rev, Enabled: true})
		})
	}
}

// publishCollectionEntry publishes an always-offered entry whose when clause
// uses dim/op/value. The priority is randomized so the P2 publish collision
// check (same family/priority/when/requires) cannot trip on a prior lab run.
// The entry is disabled in cleanup: its condition dims are unknown to other
// tests' hosts and would otherwise pollute fleet classification.
func publishCollectionEntry(t *testing.T, srv *Server, entryID, dim, op string, value any) {
	t.Helper()
	publishCollectionEntryOffer(t, srv, entryID, dim, op, value, "always")
}

func publishCollectionEntryOffer(t *testing.T, srv *Server, entryID, dim, op string, value any, offerMode string) {
	t.Helper()
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": dim, "op": op, "value": value}}},
		"requiresDoc": map[string]any{},
		"offerMode":   offerMode,
		"startMode":   "unattended",
		"priority":    1000 + int(uuid.New().ID()%900000),
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish %s: code=%d body=%s", entryID, rr.Code, rr.Body.String())
	}
	ctx := context.Background()
	t.Cleanup(func() {
		_ = srv.DB.DisableCatalogEntry(ctx, entryID, 0)
	})
}

// openPredicateRelease opens a release with a standalone predicate requirement
// plus one campaign entry, and closes it in cleanup.
func openPredicateRelease(t *testing.T, srv *Server, entryID string, predicate map[string]any) string {
	t.Helper()
	body := map[string]any{
		"label":     "it-pred-" + uuid.NewString()[:8],
		"createdBy": "http-integration",
		"policyDoc": map[string]any{"canaryPercent": 100},
		"requirements": []any{
			map[string]any{"predicateDoc": predicate},
			map[string]any{"catalogEntryId": entryID},
		},
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create predicate release: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	releaseID, _ := created["releaseId"].(string)
	if releaseID == "" {
		t.Fatalf("missing releaseId: %v", created)
	}
	ctx := context.Background()
	t.Cleanup(func() {
		if id, err := uuid.Parse(releaseID); err == nil {
			_ = srv.DB.CloseRelease(ctx, id)
		}
	})
	return releaseID
}

// openCollectionRelease opens a release and closes it in cleanup so repeated
// runs do not accumulate open releases that pollute collection candidates.
func openCollectionRelease(t *testing.T, srv *Server, entryIDs []string) string {
	t.Helper()
	releaseID := openTestRelease(t, srv, entryIDs)
	ctx := context.Background()
	t.Cleanup(func() {
		if id, err := uuid.Parse(releaseID); err == nil {
			_ = srv.DB.CloseRelease(ctx, id)
		}
	})
	return releaseID
}

func putCollectionHostState(t *testing.T, srv *Server, hostID string) {
	t.Helper()
	putCollectionHostStateWithKnown(t, srv, hostID, floorKnownParameters(t))
}

// putCollectionHostStateWithKnown reports a collection-capable host with an
// explicit probeApi 3 known set. A test that admits a brand-new contract must
// include it here, mirroring an Agent floor build that contains it (v1 has no
// runtime supplement: C5 M6).
func putCollectionHostStateWithKnown(t *testing.T, srv *Server, hostID string, known supply.KnownParameters) {
	t.Helper()
	state := map[string]any{
		"reportedAt":        "2026-11-12T00:00:00Z",
		"probeApi":          supply.ProbeAPI,
		"vocabularyVersion": matcher.VocabularyVersion,
		"knownParameters":   known,
		"endpoints": []any{
			map[string]any{"endpointId": "ep1", "kind": "sqlserver", "scope": "instance"},
		},
		"dimensions": map[string]any{"agent": "8.80"},
	}
	rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", state)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("put state: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func getDueDoc(t *testing.T, srv *Server, hostID string) map[string]any {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatalf("due body: %v", err)
	}
	return doc
}

func getParametersDoc(t *testing.T, srv *Server, hostID string) map[string]any {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("parameters: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatalf("parameters body: %v", err)
	}
	return doc
}

func postCollectionObservations(t *testing.T, srv *Server, hostID, lockDigest string, report map[string]any) {
	t.Helper()
	report["lockDigest"] = lockDigest
	report["probeApi"] = supply.ProbeAPI
	report["vocabularyVersion"] = matcher.VocabularyVersion
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/observations", report)
	if rr.Code != http.StatusOK {
		t.Fatalf("observations: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var out struct {
		Accepted int   `json:"accepted"`
		Rejected []any `json:"rejected"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("observations body: %v", err)
	}
	if out.Accepted != 1 {
		t.Fatalf("observations accepted = %d, want 1 (rejected %v)", out.Accepted, out.Rejected)
	}
}

func collectionBlock(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	collection, ok := doc["collection"].(map[string]any)
	if !ok {
		t.Fatalf("collection missing from response: %v", doc)
	}
	return collection
}

func collectionRequirements(t *testing.T, collection map[string]any) []map[string]any {
	t.Helper()
	items, _ := collection["requirements"].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		requirement, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("collection requirement is not an object: %v", item)
		}
		out = append(out, requirement)
	}
	return out
}

func planSteps(t *testing.T, doc map[string]any) []map[string]any {
	t.Helper()
	items, _ := doc["plan"].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		step, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("plan step is not an object: %v", item)
		}
		out = append(out, step)
	}
	return out
}

func ineligibleItems(t *testing.T, doc map[string]any) []map[string]any {
	t.Helper()
	items, _ := doc["ineligible"].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("ineligible item is not an object: %v", item)
		}
		out = append(out, row)
	}
	return out
}

func probeRequests(t *testing.T, doc map[string]any) []map[string]any {
	t.Helper()
	plan, ok := doc["probePlan"].(map[string]any)
	if !ok {
		return nil
	}
	items, _ := plan["requests"].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		request, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("probe request is not an object: %v", item)
		}
		out = append(out, request)
	}
	return out
}

func stringList(value any) []string {
	items, _ := value.([]any)
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// T1: a never-observed catalogued condition with an admitted provider is a
// collection requirement, not an ineligible entry, and /due exposes it.
func TestCollectionDueConditionDriven(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.it.collection." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	doc := getDueDoc(t, srv, hostID)
	collection := collectionBlock(t, doc)
	if collection["state"] != supply.CollectionCollecting {
		t.Fatalf("collection.state = %v, want %s (%v)", collection["state"], supply.CollectionCollecting, collection)
	}
	requirements := collectionRequirements(t, collection)
	if len(requirements) != 1 {
		t.Fatalf("collection requirements = %v, want exactly 1", requirements)
	}
	requirement := requirements[0]
	if requirement["parameterId"] != collectionParameterID {
		t.Fatalf("requirement parameter = %v, want %s", requirement, collectionParameterID)
	}
	if requirement["endpointId"] != "ep1" {
		t.Fatalf("requirement endpoint = %v, want ep1", requirement)
	}
	if requirement["reason"] != supply.CollectionReasonMissing {
		t.Fatalf("requirement reason = %v, want %s", requirement["reason"], supply.CollectionReasonMissing)
	}
	if requirement["providerRef"] != packID+"@1" {
		t.Fatalf("requirement provider = %v, want %s@1", requirement["providerRef"], packID)
	}
	if blocks := stringList(requirement["blocks"]); !containsString(blocks, entryID) {
		t.Fatalf("requirement blocks = %v, want it to include %s", requirement["blocks"], entryID)
	}

	requests := probeRequests(t, doc)
	if len(requests) != 1 {
		t.Fatalf("probe requests = %v, want 1", requests)
	}
	if requests[0]["parameterId"] != collectionParameterID || requests[0]["endpointId"] != "ep1" {
		t.Fatalf("probe request = %v, want %s@ep1", requests[0], collectionParameterID)
	}
	if steps := planSteps(t, doc); len(steps) != 0 {
		t.Fatalf("plan steps = %v, want empty", steps)
	}
	for _, item := range ineligibleItems(t, doc) {
		if item["entryId"] == entryID {
			t.Fatalf("collecting entry must not be ineligible: %v", item)
		}
	}

	parameters := getParametersDoc(t, srv, hostID)
	parameterCollection := collectionBlock(t, parameters)
	if parameterCollection["state"] != supply.CollectionCollecting {
		t.Fatalf("parameters collection.state = %v, want collecting", parameterCollection["state"])
	}
	if parameterCollection["digest"] != collection["digest"] {
		t.Fatalf("parameters collection.digest = %v, want %v", parameterCollection["digest"], collection["digest"])
	}
	parameterRequirements := collectionRequirements(t, parameterCollection)
	if len(parameterRequirements) != 1 || parameterRequirements[0]["parameterId"] != collectionParameterID {
		t.Fatalf("parameters requirements = %v, want one %s", parameterRequirements, collectionParameterID)
	}
}

// T2: a fresh observation makes the entry executable and stops the probe.
func TestCollectionFreshObservationPlansEntry(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.it.collection." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	doc := getDueDoc(t, srv, hostID)
	if collectionBlock(t, doc)["state"] != supply.CollectionCollecting {
		t.Fatalf("first /due must be collecting: %v", doc["collection"])
	}
	lockDigest, _ := doc["supplyLockDigest"].(string)
	if lockDigest == "" {
		t.Fatal("supplyLockDigest missing from /due")
	}
	postCollectionObservations(t, srv, hostID, lockDigest, map[string]any{
		"observations": []any{map[string]any{
			"parameterId":   collectionParameterID,
			"schemaVersion": 2,
			"endpointId":    "ep1",
			"value":         "16.0.4125.3",
			"observedAt":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
			"status":        supply.StatusOK,
			"providerRef":   packID + "@1",
		}},
	})

	doc = getDueDoc(t, srv, hostID)
	steps := planSteps(t, doc)
	foundStep := false
	for _, step := range steps {
		if step["id"] == entryID {
			foundStep = true
		}
	}
	if !foundStep {
		t.Fatalf("plan steps = %v, want %s", steps, entryID)
	}
	if state := collectionBlock(t, doc)["state"]; state != supply.CollectionReady {
		t.Fatalf("collection.state = %v, want ready", state)
	}
	if doc["probePlan"] != nil {
		t.Fatalf("fresh observation must not re-probe: %v", doc["probePlan"])
	}
}

// T3: an unresolved dim without a provider path stays ineligible and never
// creates a collection requirement.
func TestCollectionNonCollectableUnknown(t *testing.T) {
	srv := integrationServer(t)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, "windowsVersion", "gte", "10.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	doc := getDueDoc(t, srv, hostID)
	collection := collectionBlock(t, doc)
	for _, requirement := range collectionRequirements(t, collection) {
		if requirement["parameterId"] == "windowsVersion" {
			t.Fatalf("windowsVersion must not be collectable: %v", requirement)
		}
	}
	found := false
	for _, item := range ineligibleItems(t, doc) {
		if item["entryId"] != entryID {
			continue
		}
		reason, _ := item["reason"].(string)
		if strings.Contains(reason, "unknown dimension windowsVersion") {
			found = true
		}
	}
	if !found {
		t.Fatalf("ineligible = %v, want unknown dimension windowsVersion for %s", doc["ineligible"], entryID)
	}
}

// T4: no admitted provider is an ineligible reason, never collecting, and no
// probe request.
func TestCollectionNoProvider(t *testing.T) {
	srv := integrationServer(t)
	disableProbeProviders(t, srv, collectionParameterID)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	doc := getDueDoc(t, srv, hostID)
	collection := collectionBlock(t, doc)
	if collection["state"] != supply.CollectionReady {
		t.Fatalf("collection.state = %v, want ready", collection["state"])
	}
	if requirements := collectionRequirements(t, collection); len(requirements) != 0 {
		t.Fatalf("collection requirements = %v, want none", requirements)
	}
	if doc["probePlan"] != nil {
		t.Fatalf("no provider must not emit probe requests: %v", doc["probePlan"])
	}
	found := false
	for _, item := range ineligibleItems(t, doc) {
		if item["entryId"] != entryID {
			continue
		}
		reason, _ := item["reason"].(string)
		if strings.Contains(reason, supply.ReasonNoProvider) {
			found = true
		}
	}
	if !found {
		t.Fatalf("ineligible = %v, want a no-provider reason for %s", doc["ineligible"], entryID)
	}
}

// T5: stale and error observations keep the entry collecting with the matching
// requirement and retry reason.
func TestCollectionStaleAndError(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.it.collection." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	doc := getDueDoc(t, srv, hostID)
	lockDigest, _ := doc["supplyLockDigest"].(string)
	if lockDigest == "" {
		t.Fatal("supplyLockDigest missing from /due")
	}

	postCollectionObservations(t, srv, hostID, lockDigest, map[string]any{
		"observations": []any{map[string]any{
			"parameterId":   collectionParameterID,
			"schemaVersion": 2,
			"endpointId":    "ep1",
			"value":         "16.0.4125.3",
			"observedAt":    time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339Nano),
			"status":        supply.StatusOK,
			"providerRef":   packID + "@1",
		}},
	})
	doc = getDueDoc(t, srv, hostID)
	if state := collectionBlock(t, doc)["state"]; state != supply.CollectionCollecting {
		t.Fatalf("stale collection.state = %v, want collecting", state)
	}
	requirements := collectionRequirements(t, collectionBlock(t, doc))
	if len(requirements) != 1 || requirements[0]["reason"] != supply.CollectionReasonStale {
		t.Fatalf("stale requirements = %v, want reason %s", requirements, supply.CollectionReasonStale)
	}
	requests := probeRequests(t, doc)
	if len(requests) != 1 || requests[0]["reason"] != supply.CollectionReasonStale {
		t.Fatalf("stale probe requests = %v, want reason %s", requests, supply.CollectionReasonStale)
	}
	if steps := planSteps(t, doc); len(steps) != 0 {
		t.Fatalf("stale entry must not be planned: %v", steps)
	}

	postCollectionObservations(t, srv, hostID, lockDigest, map[string]any{
		"errors": []any{map[string]any{
			"parameterId": collectionParameterID,
			"endpointId":  "ep1",
			"code":        "probe-timeout",
		}},
	})
	doc = getDueDoc(t, srv, hostID)
	if state := collectionBlock(t, doc)["state"]; state != supply.CollectionCollecting {
		t.Fatalf("error collection.state = %v, want collecting", state)
	}
	requirements = collectionRequirements(t, collectionBlock(t, doc))
	if len(requirements) != 1 || requirements[0]["reason"] != supply.CollectionReasonError {
		t.Fatalf("error requirements = %v, want reason %s", requirements, supply.CollectionReasonError)
	}
	requests = probeRequests(t, doc)
	if len(requests) != 1 || requests[0]["reason"] != supply.CollectionReasonError {
		t.Fatalf("error probe requests = %v, want reason %s", requests, supply.CollectionReasonError)
	}
}

// A release-level predicate on a collectable parameter is collected before any
// entry is planned: the requirement has no entry blocks and the campaign entry
// (when_required) stays out of the plan until the observation arrives.
func TestCollectionReleasePredicate(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.it.collection." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntryOffer(t, srv, entryID, "agent", "eq", "8.80", "when_required")
	openPredicateRelease(t, srv, entryID, map[string]any{
		"all": []any{map[string]any{"dim": collectionParameterID, "op": "gte", "value": "15.0"}},
	})
	putCollectionHostState(t, srv, hostID)

	doc := getDueDoc(t, srv, hostID)
	collection := collectionBlock(t, doc)
	if collection["state"] != supply.CollectionCollecting {
		t.Fatalf("collection.state = %v, want collecting (%v)", collection["state"], collection)
	}
	requirements := collectionRequirements(t, collection)
	found := false
	for _, requirement := range requirements {
		if requirement["parameterId"] != collectionParameterID {
			continue
		}
		found = true
		if blocks := stringList(requirement["blocks"]); len(blocks) != 0 {
			t.Fatalf("release requirement must not claim entry blocks: %v", requirement)
		}
		if requirement["providerRef"] != packID+"@1" || requirement["reason"] != supply.CollectionReasonMissing {
			t.Fatalf("release requirement = %v", requirement)
		}
	}
	if !found {
		t.Fatalf("release requirement for %s missing: %v", collectionParameterID, requirements)
	}
	if requests := probeRequests(t, doc); len(requests) != 1 || requests[0]["parameterId"] != collectionParameterID {
		t.Fatalf("release requirement must be probed: %v", requests)
	}
	for _, step := range planSteps(t, doc) {
		if step["id"] == entryID {
			t.Fatalf("when_required entry must not be planned before the release predicate holds: %v", step)
		}
	}

	lockDigest, _ := doc["supplyLockDigest"].(string)
	if lockDigest == "" {
		t.Fatal("supplyLockDigest missing from /due")
	}
	postCollectionObservations(t, srv, hostID, lockDigest, map[string]any{
		"observations": []any{map[string]any{
			"parameterId":   collectionParameterID,
			"schemaVersion": 2,
			"endpointId":    "ep1",
			"value":         "16.0.4125.3",
			"observedAt":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
			"status":        supply.StatusOK,
			"providerRef":   packID + "@1",
		}},
	})

	doc = getDueDoc(t, srv, hostID)
	if state := collectionBlock(t, doc)["state"]; state != supply.CollectionReady {
		t.Fatalf("collection.state = %v, want ready", state)
	}
	foundStep := false
	for _, step := range planSteps(t, doc) {
		if step["id"] == entryID {
			foundStep = true
		}
	}
	if !foundStep {
		t.Fatalf("release predicate satisfied but entry not planned: %v", doc["plan"])
	}
}

// T6: the collection digest is stable for identical calls, changes when the
// requirement set changes, and never gates execution (P14 unchanged).
func TestCollectionDigestStableAndInformational(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.it.collection." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	first := getDueDoc(t, srv, hostID)
	second := getDueDoc(t, srv, hostID)
	firstDigest := collectionBlock(t, first)["digest"]
	secondDigest := collectionBlock(t, second)["digest"]
	if firstDigest == "" || firstDigest != secondDigest {
		t.Fatalf("collection digest not stable: %v != %v", firstDigest, secondDigest)
	}
	if first["planDigest"] != second["planDigest"] || first["planNeedsConfirm"] != second["planNeedsConfirm"] {
		t.Fatalf("collection must not change plan gating: %v/%v vs %v/%v",
			first["planDigest"], first["planNeedsConfirm"], second["planDigest"], second["planNeedsConfirm"])
	}

	lockDigest, _ := first["supplyLockDigest"].(string)
	if lockDigest == "" {
		t.Fatal("supplyLockDigest missing from /due")
	}
	postCollectionObservations(t, srv, hostID, lockDigest, map[string]any{
		"observations": []any{map[string]any{
			"parameterId":   collectionParameterID,
			"schemaVersion": 2,
			"endpointId":    "ep1",
			"value":         "16.0.4125.3",
			"observedAt":    time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339Nano),
			"status":        supply.StatusOK,
			"providerRef":   packID + "@1",
		}},
	})
	third := getDueDoc(t, srv, hostID)
	thirdDigest := collectionBlock(t, third)["digest"]
	if thirdDigest == firstDigest {
		t.Fatalf("collection digest must change when the requirement reason changes: %v", thirdDigest)
	}
	if third["planDigest"] != first["planDigest"] || third["planNeedsConfirm"] != first["planNeedsConfirm"] {
		t.Fatalf("collection must not change plan gating: %v/%v vs %v/%v",
			first["planDigest"], first["planNeedsConfirm"], third["planDigest"], third["planNeedsConfirm"])
	}
	if third["supplyLockDigest"] != first["supplyLockDigest"] {
		t.Fatalf("collection must not change the supply lock: %v vs %v", first["supplyLockDigest"], third["supplyLockDigest"])
	}
}
