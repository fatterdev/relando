package httpserver

// Multi-release fan-out (2026-11-17 macrostep): the per-host release queue is
// the oldest predicate-true release the host is not satisfied for, the explicit
// `?release=` override wins when it names an open release, campaign/canary/
// fleetCap/collection are scoped to the selected release, and an empty plan with
// ObservedState keeps the selected release's identity and lock.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/google/uuid"
)

// mrCohortPredicate is a release requirement that selects one host cohort.
func mrCohortPredicate(dim string, values ...int) map[string]any {
	items := make([]any, 0, len(values))
	for _, value := range values {
		items = append(items, value)
	}
	return map[string]any{"all": []any{map[string]any{"dim": dim, "op": "in", "value": items}}}
}

// mrForeignReleaseIDs returns the releases that were already open before the
// test created its own. The tests never close a release they did not open: the
// lab is shared with the Portal and the load harness. Owned releases are pinned
// to 2020 (mrPinReleaseOrder), older than any realistic operator release, so a
// foreign release can never win the per-host queue for a host whose predicates
// match ours. Residual: a concurrent real fleetload run against the same lab
// fails closed on foreign rows (acceptable).
func mrForeignReleaseIDs(t *testing.T, srv *Server) map[string]struct{} {
	t.Helper()
	releases, err := srv.DB.ListOpenReleases(context.Background())
	if err != nil {
		t.Fatalf("list open releases: %v", err)
	}
	out := make(map[string]struct{}, len(releases))
	for _, release := range releases {
		out[release.ReleaseID] = struct{}{}
	}
	return out
}

// mrCohortSeq hands out per-run unique sql.shared cohort bases, so a host left
// behind by a previous run can never join this run's cohort.
var mrCohortSeq atomic.Int64

func init() { mrCohortSeq.Store(time.Now().UnixNano() % 100_000_000) }

func mrCohortBase() int { return int(mrCohortSeq.Add(1000)) * 10 }

// mrDeleteReleases deletes the test's own releases (join rows first) in cleanup:
// closing leaves a closed row behind, and the shared lab must stay free of
// test-owned releases.
func mrDeleteReleases(t *testing.T, srv *Server, ids ...string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		for _, id := range ids {
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.release_requires WHERE release_id = $1::uuid`, id)
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.release WHERE release_id = $1::uuid`, id)
		}
	})
}

// mrDeleteEntries deletes the test's own catalog entries in cleanup.
func mrDeleteEntries(t *testing.T, srv *Server, ids ...string) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = srv.DB.Pool.Exec(context.Background(),
			`DELETE FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, ids)
	})
}

// mrCleanupHosts deletes the test's own host rows (children first) so the load
// harness's foreign-host check stays clean.
func mrCleanupHosts(t *testing.T, srv *Server, hostIDs ...string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		for _, hostID := range hostIDs {
			for _, sql := range []string{
				`DELETE FROM rm.host_journal WHERE host_id = $1`,
				`DELETE FROM rm.install_job WHERE host_id = $1`,
				`DELETE FROM rm.ops_job WHERE host_id = $1`,
				`DELETE FROM rm.host WHERE host_id = $1`,
			} {
				_, _ = srv.DB.Pool.Exec(ctx, sql, hostID)
			}
		}
	})
}

// mrPublishEntry publishes a when_required entry with an explicit start mode and
// disables it in cleanup.
func mrPublishEntry(t *testing.T, srv *Server, entryID string, when map[string]any, startMode string) {
	t.Helper()
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "app",
		"whenDoc":     when,
		"requiresDoc": map[string]any{},
		"offerMode":   "when_required",
		"startMode":   startMode,
		"priority":    1000 + int(uuid.New().ID()%900000),
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body); rr.Code != http.StatusCreated {
		t.Fatalf("publish %s: code=%d body=%s", entryID, rr.Code, rr.Body.String())
	}
	t.Cleanup(func() { _ = srv.DB.DisableCatalogEntry(context.Background(), entryID, 0) })
}

// mrSorted returns a sorted copy, so map-derived slices compare deterministically.
func mrSorted(items []string) []string {
	out := append([]string(nil), items...)
	sort.Strings(out)
	return out
}

// mrSetKeys returns the keys of a set as a sorted slice.
func mrSetKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	sort.Strings(out)
	return out
}

// mrOpenRelease opens a release with an optional standalone predicate
// requirement, a policy and campaign entries, and closes it in cleanup.
func mrOpenRelease(t *testing.T, srv *Server, entryIDs []string, policy, predicate map[string]any) string {
	t.Helper()
	reqs := make([]any, 0, len(entryIDs)+1)
	if predicate != nil {
		reqs = append(reqs, map[string]any{"predicateDoc": predicate})
	}
	for _, id := range entryIDs {
		reqs = append(reqs, map[string]any{"catalogEntryId": id})
	}
	if policy == nil {
		policy = map[string]any{"canaryPercent": 100}
	}
	body := map[string]any{
		"label":        "mr-" + uuid.NewString()[:8],
		"createdBy":    "http-integration",
		"policyDoc":    policy,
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

// mrPinReleaseOrder forces the oldest-first order the queue rule reads and pins
// owned releases to 2020: older than any realistic operator release, so a
// foreign open release cannot flip a host whose predicates match ours.
func mrPinReleaseOrder(t *testing.T, srv *Server, ids ...string) {
	t.Helper()
	ctx := context.Background()
	base := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, id := range ids {
		if _, err := srv.DB.Pool.Exec(ctx, `UPDATE rm.release SET opened_at=$1 WHERE release_id=$2::uuid`,
			base.Add(time.Duration(i)*time.Minute), id); err != nil {
			t.Fatalf("pin release order %s: %v", id, err)
		}
	}
	srv.invalidateFleetCache()
}

// mrPutState writes a host ObservedState with the given dimensions, optional
// applied entries and optional SQL Server endpoint.
func mrPutState(t *testing.T, srv *Server, hostID string, dims map[string]any, applied []string, withEndpoint bool) {
	t.Helper()
	state := map[string]any{
		"reportedAt":        "2026-11-17T00:00:00Z",
		"probeApi":          supply.ProbeAPI,
		"vocabularyVersion": matcher.VocabularyVersion,
		"knownParameters":   floorKnownParameters(t),
		"dimensions":        dims,
	}
	if len(applied) > 0 {
		entries := make([]any, 0, len(applied))
		for _, id := range applied {
			entries = append(entries, map[string]any{"entryId": id, "rev": 0})
		}
		state["appliedEntries"] = entries
	}
	if withEndpoint {
		state["endpoints"] = []any{
			map[string]any{"endpointId": "ep1", "kind": "sqlserver", "scope": "instance"},
		}
	}
	rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/hosts/"+hostID+"/state", state)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("put state %s: code=%d body=%s", hostID, rr.Code, rr.Body.String())
	}
}

func mrReleaseID(t *testing.T, doc map[string]any) string {
	t.Helper()
	id, _ := doc["releaseId"].(string)
	return id
}

func mrDue(t *testing.T, srv *Server, hostID, query string) map[string]any {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due"+query, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("due %s%s: code=%d body=%s", hostID, query, rr.Code, rr.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatalf("due body: %v", err)
	}
	return doc
}

// mrAssertPlan asserts the selected release, the ordered plan and the campaign.
func mrAssertPlan(t *testing.T, srv *Server, hostID, wantRelease string, wantEntries []string) map[string]any {
	t.Helper()
	doc := dueDoc(t, srv, hostID)
	if got := mrReleaseID(t, doc); got != wantRelease {
		t.Fatalf("%s releaseId = %q, want %q (plan %v)", hostID, got, wantRelease, planEntryIDs(t, doc))
	}
	if got := planEntryIDs(t, doc); !reflect.DeepEqual(got, wantEntries) {
		t.Fatalf("%s plan = %v, want %v", hostID, got, wantEntries)
	}
	if got := campaignStrings(t, doc); !reflect.DeepEqual(got, wantEntries) {
		t.Fatalf("%s campaign = %v, want %v", hostID, got, wantEntries)
	}
	return doc
}

// mrAssertNoForeignEntries fails when any entry of another release leaks into
// the plan, campaign or ineligible list.
func mrAssertNoForeignEntries(t *testing.T, doc map[string]any, foreign ...string) {
	t.Helper()
	for _, id := range foreign {
		if containsString(planEntryIDs(t, doc), id) {
			t.Fatalf("plan leaked foreign entry %s: %v", id, planEntryIDs(t, doc))
		}
		if containsString(campaignStrings(t, doc), id) {
			t.Fatalf("campaign leaked foreign entry %s: %v", id, campaignStrings(t, doc))
		}
		for _, item := range ineligibleItems(t, doc) {
			if item["entryId"] == id {
				t.Fatalf("ineligible leaked foreign entry %s: %v", id, doc["ineligible"])
			}
		}
	}
}

// A2/A3: three releases with disjoint entries and cohort predicates; each cohort
// host selects its own release, the all-matching host queues on the oldest
// unfinished release, a blocked release is never skipped, closing a release
// advances the queue, and an empty plan keeps the selected release identity.
func TestMultiReleaseOldestMatchingQueue(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	// Recorded, never closed: the lab is shared and these releases belong to the
	// operator/other packages.
	foreign := mrForeignReleaseIDs(t, srv)
	sfx := uuid.NewString()[:8]
	base := mrCohortBase()
	cohortA, cohortB, cohortC, cohortBoth, cohortNone := base+1, base+2, base+3, base+4, base+5

	entryA := "mr-entry-a-" + sfx
	entryB := "mr-entry-b-" + sfx
	entryC := "mr-entry-c-" + sfx
	publishCollectionEntryOffer(t, srv, entryA, "entryApplied", "neq", entryA, "when_required")
	// B also requires a dimension the P9 host does not report: an unknown value
	// must keep the host on B with a reason, never satisfy it or skip to C.
	body := map[string]any{
		"entryId": entryB, "rev": 0, "family": "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": "entryApplied", "op": "neq", "value": entryB}, map[string]any{"dim": "windowsVersion", "op": "gte", "value": "10.0"}}},
		"requiresDoc": map[string]any{},
		"offerMode":   "when_required",
		"startMode":   "unattended",
		"priority":    1000 + int(uuid.New().ID()%900000),
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"publishedBy": "http-integration",
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body); rr.Code != http.StatusCreated {
		t.Fatalf("publish %s: code=%d body=%s", entryB, rr.Code, rr.Body.String())
	}
	t.Cleanup(func() { _ = srv.DB.DisableCatalogEntry(context.Background(), entryB, 0) })
	publishCollectionEntryOffer(t, srv, entryC, "entryApplied", "neq", entryC, "when_required")

	relA := mrOpenRelease(t, srv, []string{entryA}, nil, mrCohortPredicate("sql.shared", cohortA, cohortBoth))
	relB := mrOpenRelease(t, srv, []string{entryB}, nil, mrCohortPredicate("sql.shared", cohortB, cohortBoth))
	relC := mrOpenRelease(t, srv, []string{entryC}, nil, mrCohortPredicate("sql.shared", cohortC, cohortBoth))
	mrPinReleaseOrder(t, srv, relA, relB, relC)
	mrDeleteEntries(t, srv, entryA, entryB, entryC)
	mrDeleteReleases(t, srv, relA, relB, relC)

	hostA := "mr-host-a-" + sfx
	hostB := "mr-host-b-" + sfx
	hostC := "mr-host-c-" + sfx
	hostAll := "mr-host-all-" + sfx
	hostNone := "mr-host-none-" + sfx
	hostUnknown := "mr-host-unknown-" + sfx
	hostSatBlocked := "mr-host-satblocked-" + sfx
	mrPutState(t, srv, hostA, map[string]any{"sql.shared": cohortA, "windowsVersion": "10.0.22631"}, nil, false)
	mrPutState(t, srv, hostB, map[string]any{"sql.shared": cohortB, "windowsVersion": "10.0.22631"}, nil, false)
	mrPutState(t, srv, hostC, map[string]any{"sql.shared": cohortC, "windowsVersion": "10.0.22631"}, nil, false)
	mrPutState(t, srv, hostAll, map[string]any{"sql.shared": cohortBoth, "windowsVersion": "10.0.22631"}, nil, false)
	mrPutState(t, srv, hostNone, map[string]any{"sql.shared": cohortNone, "windowsVersion": "10.0.22631"}, nil, false)
	mrPutState(t, srv, hostUnknown, map[string]any{"sql.shared": cohortB}, nil, false)
	// A2 rule 2: A is satisfied (its entry reported applied) while B is blocked
	// (its condition is unknown). The younger blocked release is selected, not
	// skipped in favour of C.
	mrPutState(t, srv, hostSatBlocked, map[string]any{"sql.shared": cohortBoth}, []string{entryA}, false)
	mrCleanupHosts(t, srv, hostA, hostB, hostC, hostAll, hostNone, hostUnknown, hostSatBlocked)

	mrAssertPlan(t, srv, hostA, relA, []string{entryA})
	mrAssertPlan(t, srv, hostB, relB, []string{entryB})
	mrAssertPlan(t, srv, hostC, relC, []string{entryC})
	docAll := mrAssertPlan(t, srv, hostAll, relA, []string{entryA})
	mrAssertNoForeignEntries(t, docAll, entryB, entryC)

	docNone := dueDoc(t, srv, hostNone)
	if len(foreign) == 0 {
		// Clean control plane: rule 4 selects the oldest open release (ours) and
		// shows its unmet predicate reason.
		if got := mrReleaseID(t, docNone); got != relA {
			t.Fatalf("predicate-failing host releaseId = %q, want the oldest open release %q", got, relA)
		}
		reasonFound := false
		for _, item := range ineligibleItems(t, docNone) {
			if reason, _ := item["reason"].(string); strings.Contains(reason, "release requirement predicate not satisfied") {
				reasonFound = true
			}
		}
		if !reasonFound {
			t.Fatalf("predicate-failing host ineligible = %v, want the release requirement reason", docNone["ineligible"])
		}
	}
	// A foreign open release (the lab is shared) can be predicate-true for this
	// host, so the exact rule-4 identity is only asserted on a clean control
	// plane. What always holds: none of this test's entries is planned for it.
	if steps := planEntryIDs(t, docNone); len(steps) != 0 {
		t.Fatalf("predicate-failing host plan = %v, want none", steps)
	}
	mrAssertNoForeignEntries(t, docNone, entryA, entryB, entryC)

	docUnknown := dueDoc(t, srv, hostUnknown)
	if got := mrReleaseID(t, docUnknown); got != relB {
		t.Fatalf("blocked host releaseId = %q, want %q (a blocked release is never skipped)", got, relB)
	}
	if steps := planEntryIDs(t, docUnknown); len(steps) != 0 {
		t.Fatalf("blocked host plan = %v, want none", steps)
	}
	unknownFound := false
	for _, item := range ineligibleItems(t, docUnknown) {
		reason, _ := item["reason"].(string)
		if item["entryId"] == entryB && strings.Contains(reason, "unknown dimension") {
			unknownFound = true
		}
	}
	if !unknownFound {
		t.Fatalf("blocked host ineligible = %v, want unknown dimension for %s", docUnknown["ineligible"], entryB)
	}

	docSatBlocked := dueDoc(t, srv, hostSatBlocked)
	if got := mrReleaseID(t, docSatBlocked); got != relB {
		t.Fatalf("satisfied-A/blocked-B host releaseId = %q, want the younger blocked release %q", got, relB)
	}
	if steps := planEntryIDs(t, docSatBlocked); len(steps) != 0 {
		t.Fatalf("satisfied-A/blocked-B host plan = %v, want none", steps)
	}
	satBlockedFound := false
	for _, item := range ineligibleItems(t, docSatBlocked) {
		reason, _ := item["reason"].(string)
		if item["entryId"] == entryB && strings.Contains(reason, "unknown dimension") {
			satBlockedFound = true
		}
	}
	if !satBlockedFound {
		t.Fatalf("satisfied-A/blocked-B host ineligible = %v, want unknown dimension for %s", docSatBlocked["ineligible"], entryB)
	}

	// The all-matching host finishes release A (its entry is reported applied):
	// the queue advances to B while A stays open, and the plan carries B's entry
	// only.
	mrPutState(t, srv, hostAll, map[string]any{"sql.shared": cohortBoth, "windowsVersion": "10.0.22631"}, []string{entryA}, false)
	mrAssertPlan(t, srv, hostAll, relB, []string{entryB})

	// Fleet rows expose the per-host selection (additive field).
	srv.invalidateFleetCache()
	row := fleetRowFor(t, fleetDoc(t, srv), hostAll)
	if got, _ := row["releaseId"].(string); got != relB {
		t.Fatalf("fleet row releaseId = %v, want %q", row["releaseId"], relB)
	}
	// A release-filtered view is release-scoped, not the per-host selection, so
	// it must not report a releaseId.
	filteredRow := fleetRowFor(t, fleetDocQuery(t, srv, "releaseId="+relC), hostAll)
	if value, ok := filteredRow["releaseId"]; ok {
		t.Fatalf("release-filtered fleet row reported releaseId %v", value)
	}

	// Closing A does not move the host that already finished it; a host that
	// never matched B now shows B's unmet reason with B's identity.
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/"+relA+"/close", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("close release A: code=%d body=%s", rr.Code, rr.Body.String())
	}
	mrAssertPlan(t, srv, hostAll, relB, []string{entryB})
	docA := dueDoc(t, srv, hostA)
	if got := mrReleaseID(t, docA); got != relB {
		t.Fatalf("host A after release A closed: releaseId = %q, want %q", got, relB)
	}
	if steps := planEntryIDs(t, docA); len(steps) != 0 {
		t.Fatalf("host A after release A closed: plan = %v, want none", steps)
	}

	// Closing B advances the queue to C.
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/"+relB+"/close", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("close release B: code=%d body=%s", rr.Code, rr.Body.String())
	}
	mrAssertPlan(t, srv, hostAll, relC, []string{entryC})
}

// A2: the explicit `?release=` override wins when it names an open release and
// fails closed (400) for an unknown or closed release; the Agent never sends it.
func TestMultiReleaseOverride(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	sfx := uuid.NewString()[:8]
	base := mrCohortBase()
	cohort := base + 1

	entryA := "mr-ovr-a-" + sfx
	entryB := "mr-ovr-b-" + sfx
	publishCollectionEntryOffer(t, srv, entryA, "entryApplied", "neq", entryA, "when_required")
	publishCollectionEntryOffer(t, srv, entryB, "entryApplied", "neq", entryB, "when_required")
	relA := mrOpenRelease(t, srv, []string{entryA}, nil, mrCohortPredicate("sql.shared", cohort))
	relB := mrOpenRelease(t, srv, []string{entryB}, nil, mrCohortPredicate("sql.shared", cohort))
	mrPinReleaseOrder(t, srv, relA, relB)
	mrDeleteEntries(t, srv, entryA, entryB)
	mrDeleteReleases(t, srv, relA, relB)

	hostID := "mr-ovr-host-" + sfx
	mrPutState(t, srv, hostID, map[string]any{"sql.shared": cohort}, nil, false)
	mrCleanupHosts(t, srv, hostID)
	mrAssertPlan(t, srv, hostID, relA, []string{entryA})

	// Drill down into the younger release: the identity and plan follow the
	// override even though the queue still selects A.
	doc := mrDue(t, srv, hostID, "?release="+relB)
	if got := mrReleaseID(t, doc); got != relB {
		t.Fatalf("override releaseId = %q, want %q", got, relB)
	}
	if got := planEntryIDs(t, doc); !reflect.DeepEqual(got, []string{entryB}) {
		t.Fatalf("override plan = %v, want [%s]", got, entryB)
	}

	// GET /parameters accepts the same override and exposes the identity.
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/parameters?release="+relB, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("parameters override: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var params map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &params); err != nil {
		t.Fatal(err)
	}
	if got, _ := params["releaseId"].(string); got != relB {
		t.Fatalf("parameters releaseId = %v, want %q", params["releaseId"], relB)
	}

	// Unknown and malformed selectors are client errors, never a silent
	// fallback to the per-host selection; the same contract holds on the
	// parameters read model.
	for _, query := range []string{"?release=" + uuid.NewString(), "?release=not-a-uuid"} {
		rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due"+query, nil)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("due %s: code=%d, want 400 (body=%s)", query, rr.Code, rr.Body.String())
		}
		rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/parameters"+query, nil)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("parameters %s: code=%d, want 400 (body=%s)", query, rr.Code, rr.Body.String())
		}
	}
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/releases/"+relB+"/close", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("close release B: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due?release="+relB, nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("closed release override: code=%d, want 400 (body=%s)", rr.Code, rr.Body.String())
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/parameters?release="+relB, nil)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("closed release parameters override: code=%d, want 400 (body=%s)", rr.Code, rr.Body.String())
	}
}

// A2/R3: canary/fleetCap admission is per release and scoped to the hosts
// selected for it. A host campaigning release A never consumes release B's wave
// slot, and the admission is deterministic across snapshot rebuilds.
func TestMultiReleaseFleetCapScopedPerRelease(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	sfx := uuid.NewString()[:8]
	base := mrCohortBase()
	cohortA, cohortB, cohortBoth := base+1, base+2, base+3

	entryA := "mr-cap-a-" + sfx
	entryB := "mr-cap-b-" + sfx
	publishCollectionEntryOffer(t, srv, entryA, "entryApplied", "neq", entryA, "when_required")
	publishCollectionEntryOffer(t, srv, entryB, "entryApplied", "neq", entryB, "when_required")
	relA := mrOpenRelease(t, srv, []string{entryA},
		map[string]any{"canaryPercent": 100, "fleetCap": 1}, mrCohortPredicate("sql.shared", cohortA, cohortBoth))
	relB := mrOpenRelease(t, srv, []string{entryB},
		map[string]any{"canaryPercent": 100, "fleetCap": 1}, mrCohortPredicate("sql.shared", cohortB, cohortBoth))
	mrPinReleaseOrder(t, srv, relA, relB)
	mrDeleteEntries(t, srv, entryA, entryB)
	mrDeleteReleases(t, srv, relA, relB)

	hostsA := []string{"mr-cap-a1-" + sfx, "mr-cap-a2-" + sfx}
	hostsB := []string{"mr-cap-b1-" + sfx, "mr-cap-b2-" + sfx}
	hostBoth := "mr-cap-both-" + sfx
	for _, id := range hostsA {
		mrPutState(t, srv, id, map[string]any{"sql.shared": cohortA}, nil, false)
	}
	for _, id := range hostsB {
		mrPutState(t, srv, id, map[string]any{"sql.shared": cohortB}, nil, false)
	}
	// The all-matching host needs both releases: it queues on A and must not
	// consume B's fleetCap slot.
	mrPutState(t, srv, hostBoth, map[string]any{"sql.shared": cohortBoth}, nil, false)
	mrCleanupHosts(t, srv, append(append(append([]string{}, hostsA...), hostsB...), hostBoth)...)

	ctx := context.Background()
	snap, err := srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	admitted := func(snap *fleetSnapshot, releaseID, entryID string) []string {
		var out []string
		for hostID, ev := range snap.evals {
			if ev.releaseID != releaseID {
				continue
			}
			for _, id := range ev.campaign {
				if id == entryID {
					out = append(out, hostID)
					break
				}
			}
		}
		return out
	}
	admittedA := mrSorted(admitted(snap, relA, entryA))
	admittedB := mrSorted(admitted(snap, relB, entryB))
	// The admitted host is the deterministic fleetCap head of each release's own
	// pool, so a leftover host with the same sql.shared cannot pass this.
	wantA := mrSorted(mrSetKeys(policy.ApplyFleetCap(policy.OrderHostsForRelease(relA, append(append([]string{}, hostsA...), hostBoth)), 1)))
	wantB := mrSorted(mrSetKeys(policy.ApplyFleetCap(policy.OrderHostsForRelease(relB, append([]string{}, hostsB...)), 1)))
	if !reflect.DeepEqual(admittedA, wantA) {
		t.Fatalf("release A fleetCap=1 admitted %v, want %v", admittedA, wantA)
	}
	if !reflect.DeepEqual(admittedB, wantB) {
		t.Fatalf("release B fleetCap=1 admitted %v, want %v", admittedB, wantB)
	}
	if containsString(admittedB, hostBoth) {
		t.Fatalf("the all-matching host (%s) consumed release B's fleetCap slot: %v", hostBoth, admittedB)
	}
	for _, id := range hostsB {
		if containsString(admittedA, id) {
			t.Fatalf("B-only host %s consumed release A's fleetCap slot: %v", id, admittedA)
		}
	}

	// The admission is deterministic across a rebuild.
	srv.invalidateFleetCache()
	snap2, err := srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("second snapshot: %v", err)
	}
	if !reflect.DeepEqual(mrSorted(admitted(snap2, relA, entryA)), admittedA) ||
		!reflect.DeepEqual(mrSorted(admitted(snap2, relB, entryB)), admittedB) {
		t.Fatalf("fleetCap admission changed across rebuild")
	}
	for hostID, ev := range snap.evals {
		ev2 := snap2.evals[hostID]
		if ev.releaseID != ev2.releaseID || !reflect.DeepEqual(ev.campaign, ev2.campaign) {
			t.Fatalf("selection/campaign for %s changed across rebuild: %v/%v vs %v/%v",
				hostID, ev.releaseID, ev.campaign, ev2.releaseID, ev2.campaign)
		}
	}
	// The all-matching host is admitted (or capped) by release A only; it never
	// receives release B's entry.
	doc := dueDoc(t, srv, hostBoth)
	if got := mrReleaseID(t, doc); got != relA {
		t.Fatalf("all-matching host releaseId = %q, want %q", got, relA)
	}
	mrAssertNoForeignEntries(t, doc, entryB)
}

// R6: collection requirements, predicates and the release lock are the selected
// release's only. A parameter that only blocks the younger release never blocks
// the older one.
func TestMultiReleaseCollectionScopedToSelectedRelease(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	packID := "ext.it.mr." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	sfx := uuid.NewString()[:8]
	base := mrCohortBase()
	cohort := base + 1

	entryA := "mr-col-a-" + sfx
	entryB := "mr-col-b-" + sfx
	publishCollectionEntryOffer(t, srv, entryA, "entryApplied", "neq", entryA, "when_required")
	publishCollectionEntryOffer(t, srv, entryB, collectionParameterID, "gte", "16.0", "when_required")
	relA := mrOpenRelease(t, srv, []string{entryA}, nil, mrCohortPredicate("sql.shared", cohort))
	relB := mrOpenRelease(t, srv, []string{entryB}, nil, mrCohortPredicate("sql.shared", cohort))
	mrPinReleaseOrder(t, srv, relA, relB)
	mrDeleteEntries(t, srv, entryA, entryB)
	mrDeleteReleases(t, srv, relA, relB)

	hostID := "mr-col-host-" + sfx
	mrPutState(t, srv, hostID, map[string]any{"sql.shared": cohort}, nil, true)
	mrCleanupHosts(t, srv, hostID)

	// Selected for A: the younger release's collectable condition must not leak
	// into A's collection block or probe plan.
	doc := mrDue(t, srv, hostID, "")
	if got := mrReleaseID(t, doc); got != relA {
		t.Fatalf("releaseId = %q, want %q", got, relA)
	}
	if got := planEntryIDs(t, doc); !reflect.DeepEqual(got, []string{entryA}) {
		t.Fatalf("plan = %v, want [%s]", got, entryA)
	}
	if requirements := collectionRequirements(t, collectionBlock(t, doc)); len(requirements) != 0 {
		t.Fatalf("collection requirements = %v, want none (release B is not selected)", requirements)
	}
	if requests := probeRequests(t, doc); len(requests) != 0 {
		t.Fatalf("probe requests = %v, want none (release B is not selected)", requests)
	}
	mrAssertNoForeignEntries(t, doc, entryB)

	// Selected for B: its collectable condition is the only requirement.
	mrPutState(t, srv, hostID, map[string]any{"sql.shared": cohort}, []string{entryA}, true)
	doc = mrDue(t, srv, hostID, "")
	if got := mrReleaseID(t, doc); got != relB {
		t.Fatalf("releaseId = %q, want %q", got, relB)
	}
	requirements := collectionRequirements(t, collectionBlock(t, doc))
	if len(requirements) != 1 || requirements[0]["parameterId"] != collectionParameterID {
		t.Fatalf("collection requirements = %v, want one %s", requirements, collectionParameterID)
	}
	if got := collectionBlock(t, doc)["state"]; got != supply.CollectionCollecting {
		t.Fatalf("collection state = %v, want collecting", got)
	}
	mrAssertNoForeignEntries(t, doc, entryA)
}

// A3: an empty plan with ObservedState keeps the selected release identity and
// the release lock, and the collecting -> executable -> collecting transition
// does not rewrite the host supply lock.
func TestMultiReleaseStableIdentityNoLockChurn(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	packID := "ext.it.mr." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	sfx := uuid.NewString()[:8]
	entryID := "mr-lock-" + sfx
	publishCollectionEntryOffer(t, srv, entryID, collectionParameterID, "gte", "16.0", "when_required")
	releaseID := openCollectionRelease(t, srv, []string{entryID})
	mrPinReleaseOrder(t, srv, releaseID)
	mrDeleteEntries(t, srv, entryID)
	mrDeleteReleases(t, srv, releaseID)
	hostID := "mr-lock-host-" + sfx
	mrPutState(t, srv, hostID, map[string]any{"agent": "8.80"}, nil, true)
	mrCleanupHosts(t, srv, hostID)

	writes := func() int64 { return cacheCounters(srv)["relando_engine_host_lock_writes_total"] }
	baseWrites := writes()

	doc := mrDue(t, srv, hostID, "")
	if got := mrReleaseID(t, doc); got != releaseID {
		t.Fatalf("collecting releaseId = %q, want %q", got, releaseID)
	}
	if got := planEntryIDs(t, doc); len(got) != 0 {
		t.Fatalf("collecting plan = %v, want none", got)
	}
	lockDigest, _ := doc["supplyLockDigest"].(string)
	if lockDigest == "" {
		t.Fatal("collecting empty plan has no supplyLockDigest; the release base is missing")
	}
	firstWrites := writes()
	if firstWrites-baseWrites > 1 {
		t.Fatalf("first /due wrote the host lock %d times, want at most 1", firstWrites-baseWrites)
	}

	ctx := context.Background()
	lock, found, err := srv.DB.GetReleaseSupplyLock(ctx, releaseID)
	if err != nil {
		t.Fatalf("release lock: %v", err)
	}
	if !found || lock.ReleaseID != releaseID || lock.Digest == "" {
		t.Fatalf("persisted release lock = %+v found=%v, want the selected release's non-empty lock", lock, found)
	}

	// Repeated empty-plan calls are stable and write nothing.
	doc = mrDue(t, srv, hostID, "")
	if got := mrReleaseID(t, doc); got != releaseID {
		t.Fatalf("repeated empty-plan releaseId = %q, want %q", got, releaseID)
	}
	if got, _ := doc["supplyLockDigest"].(string); got != lockDigest {
		t.Fatalf("repeated empty-plan supplyLockDigest = %q, want %q", got, lockDigest)
	}
	if got := writes(); got != firstWrites {
		t.Fatalf("repeated empty-plan /due churned the host lock (%d -> %d writes)", firstWrites, got)
	}

	// collecting -> executable keeps the release base; the executor is
	// contract-free, so the host binding is unchanged and nothing is rewritten.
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
	doc = mrDue(t, srv, hostID, "")
	if got := mrReleaseID(t, doc); got != releaseID {
		t.Fatalf("executable releaseId = %q, want %q", got, releaseID)
	}
	if got := planEntryIDs(t, doc); !reflect.DeepEqual(got, []string{entryID}) {
		t.Fatalf("executable plan = %v, want [%s]", got, entryID)
	}
	if got, _ := doc["supplyLockDigest"].(string); got != lockDigest {
		t.Fatalf("collecting -> executable changed supplyLockDigest: %q -> %q", lockDigest, got)
	}
	if got := writes(); got != firstWrites {
		t.Fatalf("collecting -> executable churned the host lock (%d -> %d writes)", firstWrites, got)
	}
	lock2, found, err := srv.DB.GetReleaseSupplyLock(ctx, releaseID)
	if err != nil || !found {
		t.Fatalf("release lock after transition: found=%v err=%v", found, err)
	}
	if lock2.Digest != lock.Digest {
		t.Fatalf("release lock digest changed across the transition: %q -> %q", lock.Digest, lock2.Digest)
	}

	// executable -> collecting (probe error) keeps the same identity and base.
	postCollectionObservations(t, srv, hostID, lockDigest, map[string]any{
		"observations": []any{map[string]any{
			"parameterId":   collectionParameterID,
			"schemaVersion": 2,
			"endpointId":    "ep1",
			"observedAt":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
			"status":        supply.StatusError,
			"errorCode":     "probe-failed",
			"providerRef":   packID + "@1",
		}},
	})
	doc = mrDue(t, srv, hostID, "")
	if got := mrReleaseID(t, doc); got != releaseID {
		t.Fatalf("back-to-collecting releaseId = %q, want %q", got, releaseID)
	}
	if got := planEntryIDs(t, doc); len(got) != 0 {
		t.Fatalf("back-to-collecting plan = %v, want none", got)
	}
	if got, _ := doc["supplyLockDigest"].(string); got != lockDigest {
		t.Fatalf("executable -> collecting changed supplyLockDigest: %q -> %q", lockDigest, got)
	}
	if got := writes(); got != firstWrites {
		t.Fatalf("executable -> collecting churned the host lock (%d -> %d writes)", firstWrites, got)
	}
}

// A3/A1: a host without ObservedState keeps releaseId = "" and creates no
// release lock, even when releases are open and selected for met hosts.
func TestMultiReleaseMissingHostKeepsNoIdentity(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	sfx := uuid.NewString()[:8]
	entryID := "mr-missing-" + sfx
	publishCollectionEntryOffer(t, srv, entryID, "entryApplied", "neq", entryID, "when_required")
	releaseID := openCollectionRelease(t, srv, []string{entryID})
	mrPinReleaseOrder(t, srv, releaseID)
	mrDeleteEntries(t, srv, entryID)
	mrDeleteReleases(t, srv, releaseID)

	ghost := "mr-never-" + sfx
	if _, err := srv.DB.Pool.Exec(context.Background(),
		`INSERT INTO rm.host (host_id, display_name) VALUES ($1, $2)`, ghost, ghost); err != nil {
		t.Fatalf("seed host without state: %v", err)
	}
	mrCleanupHosts(t, srv, ghost)
	doc := dueDoc(t, srv, ghost)
	if got := mrReleaseID(t, doc); got != "" {
		t.Fatalf("missing host releaseId = %q, want empty", got)
	}
	if got := planEntryIDs(t, doc); len(got) != 0 {
		t.Fatalf("missing host plan = %v, want none", got)
	}
	if _, found, err := srv.DB.GetReleaseSupplyLock(context.Background(), releaseID); err != nil {
		t.Fatalf("release lock: %v", err)
	} else if found {
		t.Fatal("a missing host wrote a release lock; only met hosts may select a release")
	}
}

// mrRequestAs performs one authenticated request narrowed to a lab role.
func mrRequestAs(t *testing.T, srv *Server, method, path, role string) *httptest.ResponseRecorder {
	t.Helper()
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+srv.Key)
	req.Header.Set("X-Relando-Lab-Role", role)
	srv.Handler().ServeHTTP(rr, req)
	return rr
}

// mrJobRows returns a host's install-job rows as deterministic strings.
func mrJobRows(t *testing.T, srv *Server, hostID string) []string {
	t.Helper()
	rows, err := srv.DB.Pool.Query(context.Background(), `
		SELECT job_id::text, entry_id, state, COALESCE(plan_digest, '')
		FROM rm.install_job WHERE host_id = $1 ORDER BY job_id`, hostID)
	if err != nil {
		t.Fatalf("read install jobs %s: %v", hostID, err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var jobID, entryID, state, digest string
		if err := rows.Scan(&jobID, &entryID, &state, &digest); err != nil {
			t.Fatalf("scan install job: %v", err)
		}
		out = append(out, jobID+"|"+entryID+"|"+state+"|"+digest)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read install jobs %s: %v", hostID, err)
	}
	return out
}

// mrJobRefs returns the /due installJobs array as deterministic entryId|state
// strings.
func mrJobRefs(t *testing.T, doc map[string]any) []string {
	t.Helper()
	items, _ := doc["installJobs"].([]any)
	out := []string{}
	for _, item := range items {
		row, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("install job is not an object: %v", item)
		}
		entryID, _ := row["entryId"].(string)
		state, _ := row["state"].(string)
		out = append(out, entryID+"|"+state)
	}
	sort.Strings(out)
	return out
}

// B1: a `?release=` drill-down is read-only. It must not write the host supply
// lock for the previewed release nor sync (cancel/re-create) the host's
// selected-release jobs, it must return the host's current jobs, and it must be
// callable by a fleet-only operator.
func TestMultiReleaseOverrideIsReadOnly(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	sfx := uuid.NewString()[:8]
	base := mrCohortBase()
	cohort := base + 1
	when := map[string]any{"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": cohort}}}

	entryA := "mr-ro-a-" + sfx
	entryB := "mr-ro-b-" + sfx
	// A is interactive, so the normal /due materializes a pending-confirm job.
	mrPublishEntry(t, srv, entryA, when, "interactive")
	mrPublishEntry(t, srv, entryB, when, "unattended")
	relA := mrOpenRelease(t, srv, []string{entryA}, nil, nil)
	relB := mrOpenRelease(t, srv, []string{entryB}, nil, nil)
	mrPinReleaseOrder(t, srv, relA, relB)
	mrDeleteEntries(t, srv, entryA, entryB)
	mrDeleteReleases(t, srv, relA, relB)

	hostID := "mr-ro-host-" + sfx
	mrPutState(t, srv, hostID, map[string]any{"sql.shared": cohort}, nil, false)
	mrCleanupHosts(t, srv, hostID)

	before := dueDoc(t, srv, hostID)
	if got := mrReleaseID(t, before); got != relA {
		t.Fatalf("normal /due releaseId = %q, want %q", got, relA)
	}
	if got := planEntryIDs(t, before); !reflect.DeepEqual(got, []string{entryA}) {
		t.Fatalf("normal /due plan = %v, want [%s]", got, entryA)
	}
	jobsBefore := mrJobRows(t, srv, hostID)
	if len(jobsBefore) != 1 || !strings.Contains(jobsBefore[0], "|"+entryA+"|pending-confirm|") {
		t.Fatalf("normal /due jobs = %v, want one pending-confirm %s job", jobsBefore, entryA)
	}
	instBefore := mrJobRefs(t, before)
	if !reflect.DeepEqual(instBefore, []string{entryA + "|pending-confirm"}) {
		t.Fatalf("normal /due installJobs = %v", instBefore)
	}
	digestBefore, _ := before["planDigest"].(string)
	writesBefore := cacheCounters(srv)["relando_engine_host_lock_writes_total"]

	// Fleet-only drill-down into the younger release.
	rr := mrRequestAs(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due?release="+relB, "fleet")
	if rr.Code != http.StatusOK {
		t.Fatalf("fleet override: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var preview map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &preview); err != nil {
		t.Fatalf("preview body: %v", err)
	}
	if got := mrReleaseID(t, preview); got != relB {
		t.Fatalf("override releaseId = %q, want %q", got, relB)
	}
	if got := planEntryIDs(t, preview); !reflect.DeepEqual(got, []string{entryB}) {
		t.Fatalf("override plan = %v, want [%s]", got, entryB)
	}

	if got := cacheCounters(srv)["relando_engine_host_lock_writes_total"]; got != writesBefore {
		t.Fatalf("override wrote the host supply lock (%d -> %d)", writesBefore, got)
	}
	if got := mrJobRows(t, srv, hostID); !reflect.DeepEqual(got, jobsBefore) {
		t.Fatalf("override changed install jobs: %v -> %v", jobsBefore, got)
	}
	if got := mrJobRefs(t, preview); !reflect.DeepEqual(got, instBefore) {
		t.Fatalf("override must return the host's current jobs %v, got %v", instBefore, got)
	}

	// The next normal /due is unchanged: same selection, digest and A job.
	after := dueDoc(t, srv, hostID)
	if got := mrReleaseID(t, after); got != relA {
		t.Fatalf("post-override /due releaseId = %q, want %q", got, relA)
	}
	if got, _ := after["planDigest"].(string); got != digestBefore {
		t.Fatalf("post-override /due planDigest = %q, want %q", got, digestBefore)
	}
	if got := mrJobRefs(t, after); !reflect.DeepEqual(got, instBefore) {
		t.Fatalf("post-override /due installJobs = %v, want %v", got, instBefore)
	}
	if got := mrJobRows(t, srv, hostID); !reflect.DeepEqual(got, jobsBefore) {
		t.Fatalf("post-override /due changed install jobs: %v -> %v", jobsBefore, got)
	}
}
