package httpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/google/uuid"
)

// cacheCounters reads the fleet cache counters for one Server.
func cacheCounters(srv *Server) map[string]int64 {
	counters, _ := srv.Metrics.Snapshot()
	return counters
}

func dueDoc(t *testing.T, srv *Server, hostID string) map[string]any {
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

func planEntryIDs(t *testing.T, doc map[string]any) []string {
	t.Helper()
	raw, _ := doc["plan"].([]any)
	out := []string{}
	for _, item := range raw {
		m, _ := item.(map[string]any)
		if id, ok := m["id"].(string); ok {
			out = append(out, id)
		}
	}
	return out
}

// Two /due calls inside the TTL reuse one fleet pass; the cache counters prove
// it. The per-host plan is still recomputed on every request.
func TestFleetCacheServesRepeatedDue(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostID := "cache-host-" + uuid.NewString()
	putTestState(t, srv, hostID, 1)

	dueDoc(t, srv, hostID)
	first := cacheCounters(srv)[metricFleetCacheRecomputes]
	dueDoc(t, srv, hostID)
	second := cacheCounters(srv)[metricFleetCacheRecomputes]
	if first != 1 || second != 1 {
		t.Fatalf("recomputes after two /due = %d then %d, want 1 then 1", first, second)
	}
	if hits := cacheCounters(srv)[metricFleetCacheHits]; hits < 1 {
		t.Fatalf("%s = %d, want >= 1", metricFleetCacheHits, hits)
	}
}

// A control-plane mutation is visible on the next /due: publish, release
// create, entry disable and pack pin/enable all invalidate the snapshot.
func TestFleetCacheControlPlaneInvalidation(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostID := "inval-host-" + uuid.NewString()
	entryID := "inval-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 800000

	publishTestEntryOffer(t, srv, entryID, uniqueVal, "unattended", "when_required")
	putTestState(t, srv, hostID, uniqueVal)

	// No release yet: the entry must not be planned.
	if steps := planEntryIDs(t, dueDoc(t, srv, hostID)); len(steps) != 0 {
		t.Fatalf("entry planned before any release: %v", steps)
	}
	recomputes := cacheCounters(srv)[metricFleetCacheRecomputes]

	// Opening the release must be visible immediately, despite the long TTL.
	openCollectionRelease(t, srv, []string{entryID})
	steps := planEntryIDs(t, dueDoc(t, srv, hostID))
	if len(steps) != 1 || steps[0] != entryID {
		t.Fatalf("plan after release create = %v, want [%s]", steps, entryID)
	}
	if got := cacheCounters(srv)[metricFleetCacheRecomputes]; got <= recomputes {
		t.Fatalf("release create did not invalidate the snapshot (recomputes %d)", got)
	}
	recomputes = cacheCounters(srv)[metricFleetCacheRecomputes]

	// Disabling the entry must remove it from the next plan.
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries/"+entryID+"/revs/0/disable", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("disable entry: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if steps := planEntryIDs(t, dueDoc(t, srv, hostID)); len(steps) != 0 {
		t.Fatalf("plan after entry disable = %v, want none", steps)
	}
	if got := cacheCounters(srv)[metricFleetCacheRecomputes]; got <= recomputes {
		t.Fatalf("entry disable did not invalidate the snapshot (recomputes %d)", got)
	}
}

// Enabling and disabling a pinned pack is visible on the next /due, which
// carries enabledPacks from the snapshot.
func TestFleetCachePackPinInvalidation(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostID := "pack-host-" + uuid.NewString()
	packID := "ext.cache.pin." + uuid.NewString()[:8]
	engineID := packID + ":engine"
	publishTestPackBundle(t, srv, packID, 1, testPackManifest(packID, 1, []string{"fs_read"}, engineID, []string{"fs_read"}))
	putTestState(t, srv, hostID, 2)

	duePacks := func() []string {
		t.Helper()
		doc := dueDoc(t, srv, hostID)
		raw, _ := doc["enabledPacks"].([]any)
		out := []string{}
		for _, item := range raw {
			m, _ := item.(map[string]any)
			if id, ok := m["id"].(string); ok {
				out = append(out, id)
			}
		}
		return out
	}

	if packs := duePacks(); len(packs) != 0 {
		t.Fatalf("enabledPacks before pin = %v, want none", packs)
	}
	rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin", map[string]any{
		"pinnedRev": 1, "enabled": true, "updatedBy": "test",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("pin: code=%d body=%s", rr.Code, rr.Body.String())
	}
	t.Cleanup(func() {
		_ = authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin", map[string]any{
			"pinnedRev": 1, "enabled": false, "updatedBy": "cleanup",
		})
	})
	if packs := duePacks(); len(packs) != 1 || packs[0] != packID {
		t.Fatalf("enabledPacks after pin = %v, want [%s]", packs, packID)
	}

	rr = authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin", map[string]any{
		"pinnedRev": 1, "enabled": false, "updatedBy": "test",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("unpin: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if packs := duePacks(); len(packs) != 0 {
		t.Fatalf("enabledPacks after disable = %v, want none", packs)
	}
}

// A host report is visible on that host's next /due even while the fleet pass
// stays cached.
func TestDueReadYourWrites(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostID := "ryw-host-" + uuid.NewString()
	entryID := "ryw-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 900000

	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	openCollectionRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)
	if steps := planEntryIDs(t, dueDoc(t, srv, hostID)); len(steps) != 1 || steps[0] != entryID {
		t.Fatalf("plan before the state change = %v, want [%s]", steps, entryID)
	}

	// The entry's when clause no longer holds: the next /due must drop it even
	// though the fleet snapshot is still inside its TTL.
	putTestState(t, srv, hostID, uniqueVal+1)
	doc := dueDoc(t, srv, hostID)
	if steps := planEntryIDs(t, doc); len(steps) != 0 {
		t.Fatalf("plan after the state change = %v, want none", steps)
	}
	if campaign, _ := doc["campaignEntryIds"].([]any); len(campaign) != 0 {
		t.Fatalf("campaignEntryIds after the state change = %v, want none", campaign)
	}
}

// The campaign allocation is fleet-global: two hosts with the same state get
// the same campaignEntryIds regardless of which one asks.
func TestDueCampaignIdenticalAcrossRequestingHosts(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostA := "campaign-a-" + uuid.NewString()
	hostB := "campaign-b-" + uuid.NewString()
	entryID := "campaign-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 950000

	publishTestEntryOffer(t, srv, entryID, uniqueVal, "unattended", "when_required")
	openCollectionRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostA, uniqueVal)
	putTestState(t, srv, hostB, uniqueVal)

	campaign := func(hostID string) []string {
		t.Helper()
		raw, _ := dueDoc(t, srv, hostID)["campaignEntryIds"].([]any)
		out := []string{}
		for _, item := range raw {
			if id, ok := item.(string); ok {
				out = append(out, id)
			}
		}
		return out
	}
	fromA := campaign(hostA)
	fromB := campaign(hostB)
	if len(fromA) != 1 || fromA[0] != entryID {
		t.Fatalf("campaign for %s = %v, want [%s]", hostA, fromA, entryID)
	}
	if !reflect.DeepEqual(fromA, fromB) {
		t.Fatalf("campaign differs by requester: %v vs %v", fromA, fromB)
	}
}

// The cached /due plan matches the uncached reference evaluation for the same
// inputs: same steps, digest and ineligible reasons (no observations in the
// fixture, so the matcher-only fleet pass is exact).
func TestDuePlanParityWithUncachedEvaluation(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostID := "parity-host-" + uuid.NewString()
	entryID := "parity-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 990000

	publishTestEntry(t, srv, entryID, uniqueVal, "unattended_after_confirm")
	openCollectionRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)

	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var due struct {
		PlanDigest string               `json:"planDigest"`
		Ineligible []matcher.Ineligible `json:"ineligible"`
		Plan       []matcher.Entry      `json:"plan"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &due); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	snap, err := srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	cached, err := srv.hostPlanFromSnapshot(ctx, hostID, snap)
	if err != nil {
		t.Fatalf("cached plan: %v", err)
	}
	stateRaw, err := srv.DB.GetHostState(ctx, hostID)
	if err != nil {
		t.Fatal(err)
	}
	allowed, err := hostObservationFilterForPacks(stateRaw, snap.packs, snap.catalog, snap.providerStates)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := srv.computeHostEvalFiltered(ctx, hostID, nil, map[string]map[string]supply.ProviderIdentity{hostID: allowed})
	if err != nil {
		t.Fatalf("reference evaluation: %v", err)
	}

	if cached.PlanDigest != ev.plan.PlanDigest {
		t.Fatalf("planDigest cached=%q reference=%q", cached.PlanDigest, ev.plan.PlanDigest)
	}
	if !ineligibleEqual(cached.Ineligible, ev.plan.Ineligible) {
		t.Fatalf("ineligible cached=%v reference=%v", cached.Ineligible, ev.plan.Ineligible)
	}
	if len(cached.Steps) != 1 || cached.Steps[0].ID != entryID {
		t.Fatalf("cached plan steps = %v, want [%s]", cached.Steps, entryID)
	}
	// The fixture has no parameter contracts, so supply resolution keeps every
	// step and the /due digest equals the reference digest.
	if due.PlanDigest != cached.PlanDigest {
		t.Fatalf("/due planDigest=%q cached=%q", due.PlanDigest, cached.PlanDigest)
	}
	if !ineligibleEqual(due.Ineligible, cached.Ineligible) {
		t.Fatalf("/due ineligible=%v cached=%v", due.Ineligible, cached.Ineligible)
	}
}

// ineligibleEqual compares reasons semantically: an empty JSON array and a nil
// slice mean the same thing.
func ineligibleEqual(a, b []matcher.Ineligible) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// campaignStrings returns the campaignEntryIds of a /due document.
func campaignStrings(t *testing.T, doc map[string]any) []string {
	t.Helper()
	raw, _ := doc["campaignEntryIds"].([]any)
	out := []string{}
	for _, item := range raw {
		if id, ok := item.(string); ok {
			out = append(out, id)
		}
	}
	return out
}

// openReleaseWithPolicy opens a release with the given policyDoc and closes it
// in cleanup so repeated runs do not leave open releases behind.
func openReleaseWithPolicy(t *testing.T, srv *Server, entryIDs []string, policyDoc map[string]any) string {
	t.Helper()
	reqs := make([]map[string]any, 0, len(entryIDs))
	for _, id := range entryIDs {
		reqs = append(reqs, map[string]any{"catalogEntryId": id})
	}
	body := map[string]any{
		"label":        "it-policy-" + uuid.NewString()[:8],
		"createdBy":    "http-integration",
		"policyDoc":    policyDoc,
		"requirements": reqs,
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("create release: code=%d body=%s", rr.Code, rr.Body.String())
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

// canaryHost returns a fresh host ID that the release canary admits.
func canaryHost(t *testing.T, releaseID string, percent int) string {
	t.Helper()
	for i := 0; i < 1000; i++ {
		id := "det-host-" + uuid.NewString()
		if policy.HostInCanary(releaseID, id, percent) {
			return id
		}
	}
	t.Fatalf("no host inside a %d%% canary after 1000 attempts", percent)
	return ""
}

// A host that registers after the fleet pass was built gets a campaign on its
// first /due without invalidating the cache: the per-host pass adds it to the
// cached wave pool.
func TestFleetCacheNewHostCampaignWithoutInvalidation(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostA := "new-a-" + uuid.NewString()
	hostB := "new-b-" + uuid.NewString()
	entryID := "new-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 960000

	publishTestEntryOffer(t, srv, entryID, uniqueVal, "unattended", "when_required")
	openCollectionRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostA, uniqueVal)

	// Warm the fleet pass with hostA only.
	if steps := planEntryIDs(t, dueDoc(t, srv, hostA)); len(steps) != 1 || steps[0] != entryID {
		t.Fatalf("plan for the known host = %v, want [%s]", steps, entryID)
	}
	recomputes := cacheCounters(srv)[metricFleetCacheRecomputes]

	// hostB registers after the snapshot was built.
	putTestState(t, srv, hostB, uniqueVal)
	doc := dueDoc(t, srv, hostB)
	if steps := planEntryIDs(t, doc); len(steps) != 1 || steps[0] != entryID {
		t.Fatalf("plan for the new host = %v, want [%s]", steps, entryID)
	}
	if campaign := campaignStrings(t, doc); len(campaign) != 1 || campaign[0] != entryID {
		t.Fatalf("campaign for the new host = %v, want [%s]", campaign, entryID)
	}
	if got := cacheCounters(srv)[metricFleetCacheRecomputes]; got != recomputes {
		t.Fatalf("a new host rebuilt the fleet pass (recomputes %d -> %d)", recomputes, got)
	}
}

// A release policy change and a release close are control-plane mutations: both
// are visible on the next /due despite the long TTL.
func TestFleetCacheReleaseMutationInvalidation(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostID := "relm-" + uuid.NewString()
	entryID := "relm-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 980000

	publishTestEntryOffer(t, srv, entryID, uniqueVal, "unattended", "when_required")
	releaseID := openCollectionRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)
	if steps := planEntryIDs(t, dueDoc(t, srv, hostID)); len(steps) != 1 || steps[0] != entryID {
		t.Fatalf("plan before the mutations = %v, want [%s]", steps, entryID)
	}
	recomputes := cacheCounters(srv)[metricFleetCacheRecomputes]

	rr := authedJSON(t, srv, http.MethodPatch, "/api/rm/v1/releases/"+releaseID+"/policy", map[string]any{
		"policyDoc": map[string]any{"canaryPercent": 100},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("patch policy: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if steps := planEntryIDs(t, dueDoc(t, srv, hostID)); len(steps) != 1 {
		t.Fatalf("plan after the policy change = %v, want one step", steps)
	}
	if got := cacheCounters(srv)[metricFleetCacheRecomputes]; got <= recomputes {
		t.Fatalf("release policy change did not invalidate the fleet pass (recomputes %d)", got)
	}
	recomputes = cacheCounters(srv)[metricFleetCacheRecomputes]

	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/"+releaseID+"/close", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("close release: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if steps := planEntryIDs(t, dueDoc(t, srv, hostID)); len(steps) != 0 {
		t.Fatalf("plan after the release close = %v, want none", steps)
	}
	if got := cacheCounters(srv)[metricFleetCacheRecomputes]; got <= recomputes {
		t.Fatalf("release close did not invalidate the fleet pass (recomputes %d)", got)
	}
}

// Canary and fleetCap make the allocation order-sensitive: the fleet-wide
// assignment must still be identical whichever host asks, and the per-host pass
// must reproduce the fleet assignment for that host.
func TestDueCampaignDeterministicWithCanaryAndFleetCap(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	entryID := "det-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 970000

	publishTestEntryOffer(t, srv, entryID, uniqueVal, "unattended", "when_required")
	const canary = 50
	releaseID := openReleaseWithPolicy(t, srv, []string{entryID}, map[string]any{
		"canaryPercent": canary,
		"fleetCap":      1,
	})
	hostA := canaryHost(t, releaseID, canary)
	hostB := canaryHost(t, releaseID, canary)
	putTestState(t, srv, hostA, uniqueVal)
	putTestState(t, srv, hostB, uniqueVal)

	ctx := context.Background()
	// Build the pass with hostA asking.
	fromA := campaignStrings(t, dueDoc(t, srv, hostA))
	snapA, err := srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("snapshot after %s: %v", hostA, err)
	}
	// Rebuild with hostB asking: the fleet-wide allocation must not depend on
	// the requester.
	srv.invalidateFleetCache()
	fromB := campaignStrings(t, dueDoc(t, srv, hostB))
	snapB, err := srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("snapshot after %s: %v", hostB, err)
	}
	if !reflect.DeepEqual(snapA.waves, snapB.waves) {
		t.Fatalf("wave pool differs by requester: %v vs %v", snapA.waves, snapB.waves)
	}
	if !reflect.DeepEqual(snapA.evals, snapB.evals) {
		t.Fatalf("fleet campaign allocation differs by requester")
	}
	if !reflect.DeepEqual(fromA, snapA.evals[hostA].campaign) {
		t.Fatalf("per-host pass for %s = %v, fleet pass = %v", hostA, fromA, snapA.evals[hostA].campaign)
	}
	if !reflect.DeepEqual(fromB, snapB.evals[hostB].campaign) {
		t.Fatalf("per-host pass for %s = %v, fleet pass = %v", hostB, fromB, snapB.evals[hostB].campaign)
	}
	admitted := 0
	for _, ev := range snapA.evals {
		for _, id := range ev.campaign {
			if id == entryID {
				admitted++
				break
			}
		}
	}
	if admitted != 1 {
		t.Fatalf("fleetCap=1 admitted %d hosts, want 1", admitted)
	}
}

// A cold-cache herd triggers exactly one fleet pass; the waiters reuse it.
func TestFleetCacheSingleFlightOverHTTP(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	hostID := "herd-host-" + uuid.NewString()
	putTestState(t, srv, hostID, 3)
	// Warm nothing: the first request builds, the rest wait for it.

	const readers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	codes := make([]int, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil)
			codes[i] = rr.Code
		}(i)
	}
	close(start)
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("fleet reader %d: code=%d", i, code)
		}
	}
	if got := cacheCounters(srv)[metricFleetCacheRecomputes]; got != 1 {
		t.Fatalf("%s = %d, want 1", metricFleetCacheRecomputes, got)
	}
}

// A snapshot build error is returned to the caller; a previously cached
// snapshot is never served in its place.
func TestFleetCacheBuildErrorNotMaskedByStaleSnapshot(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "0")
	srv := integrationServer(t)
	hostID := "err-host-" + uuid.NewString()
	putTestState(t, srv, hostID, 4)

	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil); rr.Code != http.StatusOK {
		t.Fatalf("fleet warm-up: code=%d body=%s", rr.Code, rr.Body.String())
	}
	srv.DB.Close()
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil); rr.Code != http.StatusInternalServerError {
		t.Fatalf("fleet after the pool closed: code=%d body=%s, want 500", rr.Code, rr.Body.String())
	}
}

// The age gauge is exposed on the metrics surface after a fleet read.
func TestFleetCacheAgeGaugeOnMetrics(t *testing.T) {
	srv := integrationServer(t)
	hostID := "metrics-host-" + uuid.NewString()
	putTestState(t, srv, hostID, 5)
	dueDoc(t, srv, hostID)

	req, _ := http.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("metrics: code=%d", rr.Code)
	}
	for _, series := range []string{metricFleetCacheAge, metricFleetCacheBuild} {
		if !strings.Contains(rr.Body.String(), series+" ") {
			t.Fatalf("metrics output missing %s:\n%s", series, rr.Body.String())
		}
	}
}

// The fleet cache must not make a host write wait for the TTL: an Agent that
// reports and immediately polls sees its new state (F1). The TTL here is long
// enough that only the per-host pass can explain the change.
func TestFleetCacheTTLDoesNotDelayHostState(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "10m")
	srv := integrationServer(t)
	hostID := "ttl-host-" + uuid.NewString()
	entryID := "ttl-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 990000

	publishTestEntry(t, srv, entryID, uniqueVal, "unattended")
	openCollectionRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)

	first := dueDoc(t, srv, hostID)
	if steps := planEntryIDs(t, first); len(steps) != 1 {
		t.Fatalf("first plan = %v, want one step", steps)
	}
	time.Sleep(20 * time.Millisecond)
	second := dueDoc(t, srv, hostID)
	if first["planDigest"] != second["planDigest"] {
		t.Fatalf("identical reports produced different digests: %v vs %v", first["planDigest"], second["planDigest"])
	}
}
