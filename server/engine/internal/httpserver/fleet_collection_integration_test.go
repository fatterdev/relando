package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/google/uuid"
)

// fleetDocQuery reads GET /fleet with an optional query string.
func fleetDocQuery(t *testing.T, srv *Server, query string) map[string]any {
	t.Helper()
	path := "/api/rm/v1/fleet"
	if query != "" {
		path += "?" + query
	}
	rr := authedJSON(t, srv, http.MethodGet, path, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatalf("fleet body: %v", err)
	}
	return doc
}

func fleetDoc(t *testing.T, srv *Server) map[string]any {
	t.Helper()
	return fleetDocQuery(t, srv, "")
}

func fleetRows(t *testing.T, doc map[string]any) []map[string]any {
	t.Helper()
	items, _ := doc["hosts"].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("fleet row is not an object: %v", item)
		}
		out = append(out, row)
	}
	return out
}

func fleetRowFor(t *testing.T, doc map[string]any, hostID string) map[string]any {
	t.Helper()
	for _, row := range fleetRows(t, doc) {
		if row["hostId"] == hostID {
			return row
		}
	}
	t.Fatalf("host %s missing from the fleet projection: %v", hostID, doc)
	return nil
}

func fleetRowInt(t *testing.T, row map[string]any, field string) int {
	t.Helper()
	raw, ok := row[field]
	if !ok {
		t.Fatalf("field %s missing from row %v", field, row)
	}
	value, ok := raw.(float64)
	if !ok {
		t.Fatalf("field %s is not a number: %v", field, raw)
	}
	return int(value)
}

// putFleetHostState reports a host state with the given dimensions. probeApi 3
// with the floor known set keeps the host collection-capable (C5 M6).
func putFleetHostState(t *testing.T, srv *Server, hostID string, dims map[string]any) {
	t.Helper()
	state := map[string]any{
		"reportedAt":        "2026-11-17T00:00:00Z",
		"probeApi":          supply.ProbeAPI,
		"vocabularyVersion": matcher.VocabularyVersion,
		"knownParameters":   floorKnownParameters(t),
		"endpoints": []any{
			map[string]any{"endpointId": "ep1", "kind": "sqlserver", "scope": "instance"},
		},
		"dimensions": dims,
	}
	rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", state)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("put state: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

// publishFleetEntry publishes an always-offered entry with an explicit when
// document and disables it in cleanup.
func publishFleetEntry(t *testing.T, srv *Server, entryID string, whenDoc map[string]any) {
	t.Helper()
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     whenDoc,
		"requiresDoc": map[string]any{},
		"offerMode":   "always",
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

// C1: a host whose plan is empty only because a collectable observation is
// missing reads `collecting` in FleetView, the reason names the parameter, and
// it is not reported as ineligible.
func TestFleetCollectingState(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	packID := "ext.it.fleet." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "fleet-collecting-entry-" + uuid.NewString()
	hostID := "fleet-collecting-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	doc := fleetDoc(t, srv)
	row := fleetRowFor(t, doc, hostID)
	if row["state"] != "collecting" {
		t.Fatalf("state = %v, want collecting (%v)", row["state"], row)
	}
	reason, _ := row["reason"].(string)
	if !strings.Contains(reason, collectionParameterID) {
		t.Fatalf("reason = %q, want it to name %s", reason, collectionParameterID)
	}
	if !strings.Contains(reason, "ep1") || !strings.Contains(reason, supply.CollectionReasonMissing) {
		t.Fatalf("reason = %q, want endpoint ep1 and reason missing", reason)
	}
	if strings.Contains(reason, "unknown dimension") {
		t.Fatalf("collecting reason must not be an unknown-dimension note: %q", reason)
	}
	if row["collectionState"] != supply.CollectionCollecting {
		t.Fatalf("collectionState = %v, want collecting", row["collectionState"])
	}
	if row["collecting"] != true {
		t.Fatalf("collecting = %v, want true", row["collecting"])
	}
	if got := fleetRowInt(t, row, "collectionRequirements"); got != 1 {
		t.Fatalf("collectionRequirements = %d, want 1", got)
	}
	if got := fleetRowInt(t, row, "collectingEntries"); got != 1 {
		t.Fatalf("collectingEntries = %d, want 1", got)
	}
	if digest, _ := row["collectionDigest"].(string); !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("collectionDigest = %q, want a sha256 digest", digest)
	}

	counters, _ := srv.Metrics.Snapshot()
	series := metricFleetCollectionStates + `{state="collecting"}`
	if counters[series] < 1 {
		t.Fatalf("%s = %d, want >= 1", series, counters[series])
	}
}

// C2: a host that still has steps and also has collecting entries reads
// `partial` with the collecting badge fields.
func TestFleetCollectingPartialBadge(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	packID := "ext.it.fleet." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	stepEntry := "fleet-step-entry-" + uuid.NewString()
	collectingEntry := "fleet-partial-entry-" + uuid.NewString()
	hostID := "fleet-partial-host-" + uuid.NewString()
	publishFleetEntry(t, srv, stepEntry, map[string]any{
		"all": []any{map[string]any{"dim": "agent", "op": "eq", "value": "8.80"}},
	})
	publishCollectionEntry(t, srv, collectingEntry, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{stepEntry, collectingEntry})
	putCollectionHostState(t, srv, hostID)

	row := fleetRowFor(t, fleetDoc(t, srv), hostID)
	if row["state"] != "partial" {
		t.Fatalf("state = %v, want partial (%v)", row["state"], row)
	}
	if got := fleetRowInt(t, row, "planLen"); got != 1 {
		t.Fatalf("planLen = %d, want 1", got)
	}
	if row["collectionState"] != supply.CollectionCollecting || row["collecting"] != true {
		t.Fatalf("collection fields = %v/%v, want collecting/true", row["collectionState"], row["collecting"])
	}
	if got := fleetRowInt(t, row, "collectingEntries"); got != 1 {
		t.Fatalf("collectingEntries = %d, want 1", got)
	}
	if reason, _ := row["reason"].(string); reason != "" {
		t.Fatalf("partial reason = %q, want empty (badge only)", reason)
	}
}

// C3: fresh observations make the collection phase ready and clear the badge.
func TestFleetCollectionReady(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	packID := "ext.it.fleet." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "fleet-ready-entry-" + uuid.NewString()
	hostID := "fleet-ready-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	due := getDueDoc(t, srv, hostID)
	lockDigest, _ := due["supplyLockDigest"].(string)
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

	row := fleetRowFor(t, fleetDoc(t, srv), hostID)
	if row["collectionState"] != supply.CollectionReady {
		t.Fatalf("collectionState = %v, want ready (%v)", row["collectionState"], row)
	}
	if _, ok := row["collecting"]; ok {
		t.Fatalf("collecting must be omitted for a ready host: %v", row)
	}
	if _, ok := row["collectionRequirements"]; ok {
		t.Fatalf("collectionRequirements must be omitted for a ready host: %v", row)
	}
	if _, ok := row["collectingEntries"]; ok {
		t.Fatalf("collectingEntries must be omitted for a ready host: %v", row)
	}
}

// C4: an unresolved dim without a provider path stays ineligible and never
// creates a collection requirement.
func TestFleetNonCollectableUnknownStaysIneligible(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	entryID := "fleet-noncollectable-entry-" + uuid.NewString()
	hostID := "fleet-noncollectable-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, "windowsVersion", "gte", "10.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	row := fleetRowFor(t, fleetDoc(t, srv), hostID)
	if row["state"] != "ineligible" {
		t.Fatalf("state = %v, want ineligible (%v)", row["state"], row)
	}
	// The lab DB may carry other active catalog entries from earlier tests, so
	// the row reason can name any unresolved dimension; what matters here is
	// that the non-collectable clause stays ineligible and never becomes a
	// collection requirement.
	reason, _ := row["reason"].(string)
	if !strings.Contains(reason, "unknown dimension") {
		t.Fatalf("reason = %q, want an unknown-dimension reason", reason)
	}
	if row["collectionState"] != supply.CollectionReady {
		t.Fatalf("collectionState = %v, want ready", row["collectionState"])
	}
	if _, ok := row["collecting"]; ok {
		t.Fatalf("non-collectable unknown must not be collecting: %v", row)
	}
}

// C5: ?state=collecting returns exactly the collecting hosts, and an unknown
// state is a client error.
func TestFleetStateFilterCollecting(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	packID := "ext.it.fleet." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	collectingEntry := "fleet-filter-collecting-" + uuid.NewString()
	collectingHost := "fleet-filter-collecting-host-" + uuid.NewString()
	// The collectable entry only applies to hosts whose agent is 8.80; the
	// second host has a different agent version and only sees the
	// non-collectable entry.
	publishFleetEntry(t, srv, collectingEntry, map[string]any{
		"all": []any{
			map[string]any{"dim": "agent", "op": "eq", "value": "8.80"},
			map[string]any{"dim": collectionParameterID, "op": "gte", "value": "15.0"},
		},
	})
	ineligibleEntry := "fleet-filter-ineligible-" + uuid.NewString()
	ineligibleHost := "fleet-filter-ineligible-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, ineligibleEntry, "windowsVersion", "gte", "10.0")
	openCollectionRelease(t, srv, []string{collectingEntry, ineligibleEntry})
	putFleetHostState(t, srv, collectingHost, map[string]any{"agent": "8.80"})
	putFleetHostState(t, srv, ineligibleHost, map[string]any{"agent": "9.90"})

	all := fleetDoc(t, srv)
	if row := fleetRowFor(t, all, collectingHost); row["state"] != "collecting" {
		t.Fatalf("collecting host state = %v, want collecting (%v)", row["state"], row)
	}
	if row := fleetRowFor(t, all, ineligibleHost); row["state"] != "ineligible" {
		t.Fatalf("ineligible host state = %v, want ineligible (%v)", row["state"], row)
	}

	filtered := fleetRows(t, fleetDocQuery(t, srv, "state="+url.QueryEscape("collecting")))
	foundCollecting, foundIneligible := false, false
	for _, row := range filtered {
		if row["state"] != "collecting" {
			t.Fatalf("?state=collecting returned %v", row)
		}
		switch row["hostId"] {
		case collectingHost:
			foundCollecting = true
		case ineligibleHost:
			foundIneligible = true
		}
	}
	if !foundCollecting {
		t.Fatalf("?state=collecting is missing %s: %v", collectingHost, filtered)
	}
	if foundIneligible {
		t.Fatalf("?state=collecting returned the ineligible host %s", ineligibleHost)
	}

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet?state=bogus", nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown state: code=%d, want 400 (body=%s)", rr.Code, rr.Body.String())
	}
}

// C7 parity: the snapshot's collection projection equals the read-model
// resolution (resolveSupplyWithInputs with persist=false) for the same host.
func TestFleetCollectionParityWithResolveSupply(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	packID := "ext.it.fleet." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "fleet-parity-entry-" + uuid.NewString()
	hostID := "fleet-parity-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)

	fleetDoc(t, srv)
	ctx := context.Background()
	snap, err := srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	projected, ok := snap.collection[hostID]
	if !ok {
		t.Fatalf("host %s missing from the snapshot collection map", hostID)
	}
	stateRaw, err := srv.DB.GetHostState(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	in, err := srv.hostPlanInputsForState(ctx, hostID, stateRaw, snap)
	if err != nil {
		t.Fatalf("host plan inputs: %v", err)
	}
	resolution, err := srv.resolveSupplyWithInputs(ctx, hostID, in.plan, in.releaseID, in.stateRaw, in.observations, in.dims, false,
		snap.catRows, snap.entries, snap.releases, snap.packs, hostLockHint{}, snap.catalog, snap.catalogVocab, snap.admission, snap.providerStates)
	if err != nil {
		t.Fatalf("resolve supply: %v", err)
	}
	want := resolution.Collection
	if projected.State != want.State || projected.Digest != want.Digest {
		t.Fatalf("collection state/digest = %v/%v, want %v/%v", projected.State, projected.Digest, want.State, want.Digest)
	}
	if !reflect.DeepEqual(projected.Requirements, want.Requirements) {
		t.Fatalf("collection requirements = %v, want %v", projected.Requirements, want.Requirements)
	}
	if !reflect.DeepEqual(projected.Entries, want.Entries) {
		t.Fatalf("collection entries = %v, want %v", projected.Entries, want.Entries)
	}
}

// C7: a host with no collection requirements keeps its matcher-only state and
// carries no collection badge.
func TestFleetRowWithoutCollectionUnchanged(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	hostID := "fleet-plain-host-" + uuid.NewString()
	putTestState(t, srv, hostID, int(uuid.New().ID()%100000)+700000)

	row := fleetRowFor(t, fleetDoc(t, srv), hostID)
	if row["state"] == "collecting" {
		t.Fatalf("host without collection requirements must not be collecting: %v", row)
	}
	if row["collectionState"] != supply.CollectionReady {
		t.Fatalf("collectionState = %v, want ready", row["collectionState"])
	}
	if _, ok := row["collecting"]; ok {
		t.Fatalf("collecting must be omitted: %v", row)
	}
	if _, ok := row["collectingEntries"]; ok {
		t.Fatalf("collectingEntries must be omitted: %v", row)
	}
}
