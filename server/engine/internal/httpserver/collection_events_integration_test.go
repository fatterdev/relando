package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/supply"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// collectionTransitionEvent is one host.collection.transition audit row.
type collectionTransitionEvent struct {
	At      time.Time
	Actor   string
	Action  string
	Subject string
	Payload map[string]any
}

func collectionTransitionEvents(t *testing.T, srv *Server, hostID string) []collectionTransitionEvent {
	t.Helper()
	rows, err := srv.DB.Pool.Query(context.Background(), `
		SELECT at, actor, action, COALESCE(subject,''), payload
		FROM rm.audit_event
		WHERE subject=$1 AND action='host.collection.transition'
		ORDER BY at, event_id`, hostID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []collectionTransitionEvent{}
	for rows.Next() {
		var event collectionTransitionEvent
		var payload []byte
		if err := rows.Scan(&event.At, &event.Actor, &event.Action, &event.Subject, &payload); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(payload, &event.Payload); err != nil {
			t.Fatalf("collection event payload: %v", err)
		}
		out = append(out, event)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func collectionStateRow(t *testing.T, srv *Server, hostID string) (digest, state, releaseID string, updatedAt time.Time, found bool) {
	t.Helper()
	err := srv.DB.Pool.QueryRow(context.Background(), `
		SELECT digest, state, release_id, updated_at
		FROM rm.host_collection_state WHERE host_id=$1`, hostID).Scan(&digest, &state, &releaseID, &updatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", "", "", time.Time{}, false
		}
		t.Fatal(err)
	}
	return digest, state, releaseID, updatedAt, true
}

// cleanupCollectionHost removes the host (cascading its collection row and
// jobs) and its audit events so repeated runs leave the lab clean.
func cleanupCollectionHost(t *testing.T, srv *Server, hostID string) {
	t.Helper()
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.audit_event WHERE subject=$1`, hostID)
		_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.host WHERE host_id=$1`, hostID)
	})
}

// A1/A2/A3/A4: /due writes exactly one event for the first collecting state,
// nothing in steady state, nothing from the fleet pass or GET /parameters, and
// nothing from a read-only ?release= drill-down. A concurrent pair writes one.
func TestCollectionTransitionDueOnlyWrites(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.it.collection." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	releaseID := openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)
	cleanupCollectionHost(t, srv, hostID)

	doc := getDueDoc(t, srv, hostID)
	collection := collectionBlock(t, doc)
	if collection["state"] != supply.CollectionCollecting {
		t.Fatalf("collection.state = %v, want collecting", collection["state"])
	}
	events := collectionTransitionEvents(t, srv, hostID)
	if len(events) != 1 {
		t.Fatalf("events after first /due = %d, want 1", len(events))
	}
	event := events[0]
	if event.Actor != "system:engine" || event.Action != "host.collection.transition" || event.Subject != hostID {
		t.Fatalf("event identity = %+v", event)
	}
	if _, ok := event.Payload["previousState"]; ok {
		t.Fatalf("first event must omit previousState: %v", event.Payload)
	}
	if event.Payload["previousDigest"] != "" {
		t.Fatalf("first event previousDigest = %v, want empty", event.Payload["previousDigest"])
	}
	if event.Payload["state"] != supply.CollectionCollecting || event.Payload["digest"] != collection["digest"] {
		t.Fatalf("event state/digest = %v/%v, want collecting/%v", event.Payload["state"], event.Payload["digest"], collection["digest"])
	}
	if event.Payload["trigger"] != "initial" {
		t.Fatalf("trigger = %v, want initial", event.Payload["trigger"])
	}
	if event.Payload["releaseId"] != releaseID {
		t.Fatalf("releaseId = %v, want %s", event.Payload["releaseId"], releaseID)
	}
	if count, _ := event.Payload["requirementCount"].(float64); int(count) != len(collectionRequirements(t, collection)) {
		t.Fatalf("requirementCount = %v, want %d", event.Payload["requirementCount"], len(collectionRequirements(t, collection)))
	}
	digest, state, storedRelease, updatedAt, found := collectionStateRow(t, srv, hostID)
	if !found || digest != collection["digest"] || state != supply.CollectionCollecting || storedRelease != releaseID {
		t.Fatalf("state row = %q/%q/%q (found %v), want %v/collecting/%s", digest, state, storedRelease, found, collection["digest"], releaseID)
	}

	// Steady collecting: same digest, zero writes.
	time.Sleep(10 * time.Millisecond)
	getDueDoc(t, srv, hostID)
	if got := len(collectionTransitionEvents(t, srv, hostID)); got != 1 {
		t.Fatalf("events after a steady /due = %d, want 1", got)
	}
	_, _, _, afterSteady, _ := collectionStateRow(t, srv, hostID)
	if !afterSteady.Equal(updatedAt) {
		t.Fatalf("steady /due bumped updated_at: %v -> %v", updatedAt, afterSteady)
	}

	// Read models never write: GET /parameters, the fleet pass and a ?release=
	// drill-down.
	getParametersDoc(t, srv, hostID)
	srv.invalidateFleetCache()
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/fleet", nil); rr.Code != http.StatusOK {
		t.Fatalf("fleet: code=%d body=%s", rr.Code, rr.Body.String())
	}
	drillDown := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due?release="+releaseID, nil)
	if drillDown.Code != http.StatusOK {
		t.Fatalf("due drill-down: code=%d body=%s", drillDown.Code, drillDown.Body.String())
	}
	if got := len(collectionTransitionEvents(t, srv, hostID)); got != 1 {
		t.Fatalf("read models wrote an event: %d, want 1", got)
	}
	_, _, _, afterReads, _ := collectionStateRow(t, srv, hostID)
	if !afterReads.Equal(updatedAt) {
		t.Fatalf("read models bumped updated_at: %v -> %v", updatedAt, afterReads)
	}

	// Concurrent duplicate /due on a fresh host: exactly one event. The
	// goroutines must not call testing helpers (FailNow is test-goroutine only).
	concurrentHost := "collection-host-" + uuid.NewString()
	putCollectionHostState(t, srv, concurrentHost)
	cleanupCollectionHost(t, srv, concurrentHost)
	var wg sync.WaitGroup
	codes := make([]int, 2)
	bodies := make([]string, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/rm/v1/hosts/"+concurrentHost+"/due", nil)
			req.Header.Set("Authorization", "Bearer "+srv.Key)
			srv.Handler().ServeHTTP(rr, req)
			codes[i] = rr.Code
			bodies[i] = rr.Body.String()
		}(i)
	}
	wg.Wait()
	for i, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("concurrent /due %d: code=%d body=%s", i, code, bodies[i])
		}
	}
	if got := len(collectionTransitionEvents(t, srv, concurrentHost)); got != 1 {
		t.Fatalf("concurrent /due events = %d, want 1", got)
	}
}

// A2: a host that has always been ready writes no row and no event, and stays
// at zero on every further /due.
func TestCollectionTransitionReadyHostWritesNothing(t *testing.T) {
	srv := integrationServer(t)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, "windowsVersion", "gte", "10.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)
	cleanupCollectionHost(t, srv, hostID)

	for i := 0; i < 2; i++ {
		doc := getDueDoc(t, srv, hostID)
		if state := collectionBlock(t, doc)["state"]; state != supply.CollectionReady {
			t.Fatalf("/due %d collection.state = %v, want ready", i, state)
		}
	}
	if got := len(collectionTransitionEvents(t, srv, hostID)); got != 0 {
		t.Fatalf("events for an always-ready host = %d, want 0", got)
	}
	if _, _, _, _, found := collectionStateRow(t, srv, hostID); found {
		t.Fatal("an always-ready host must not get a collection state row")
	}
}

// A5: a provider change for the same requirement id is one event per digest
// change and classifies as "provider".
func TestCollectionTransitionProviderFlap(t *testing.T) {
	srv := integrationServer(t)
	packA := "ext.it.collection.a." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packA)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)
	cleanupCollectionHost(t, srv, hostID)

	doc := getDueDoc(t, srv, hostID)
	requirements := collectionRequirements(t, collectionBlock(t, doc))
	if len(requirements) != 1 || requirements[0]["providerRef"] != packA+"@1" {
		t.Fatalf("first provider = %v, want %s@1", requirements, packA)
	}

	packB := "ext.it.collection.b." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packB)
	srv.invalidateFleetCache()
	doc = getDueDoc(t, srv, hostID)
	requirements = collectionRequirements(t, collectionBlock(t, doc))
	if len(requirements) != 1 || requirements[0]["providerRef"] != packB+"@1" {
		t.Fatalf("second provider = %v, want %s@1", requirements, packB)
	}
	events := collectionTransitionEvents(t, srv, hostID)
	if len(events) != 2 {
		t.Fatalf("events after the provider flap = %d, want 2", len(events))
	}
	if events[1].Payload["trigger"] != "provider" {
		t.Fatalf("flap trigger = %v, want provider", events[1].Payload["trigger"])
	}
	if events[1].Payload["previousState"] != supply.CollectionCollecting || events[1].Payload["state"] != supply.CollectionCollecting {
		t.Fatalf("flap states = %v -> %v, want collecting -> collecting", events[1].Payload["previousState"], events[1].Payload["state"])
	}

	// A steady tick after the flap writes nothing.
	getDueDoc(t, srv, hostID)
	if got := len(collectionTransitionEvents(t, srv, hostID)); got != 2 {
		t.Fatalf("steady tick after flap events = %d, want 2", got)
	}
}

// A1/A7: collecting -> ready is one event (trigger observation) and the P14
// fields (planDigest, supplyLockDigest, ineligible) are identical with the
// transition row present or absent.
func TestCollectionTransitionReadyAndP14Unchanged(t *testing.T) {
	srv := integrationServer(t)
	packID := "ext.it.collection." + uuid.NewString()[:8]
	seedProbeProvider(t, srv, packID)
	entryID := "collection-entry-" + uuid.NewString()
	hostID := "collection-host-" + uuid.NewString()
	publishCollectionEntry(t, srv, entryID, collectionParameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	putCollectionHostState(t, srv, hostID)
	cleanupCollectionHost(t, srv, hostID)

	collecting := getDueDoc(t, srv, hostID)
	if collectionBlock(t, collecting)["state"] != supply.CollectionCollecting {
		t.Fatalf("first /due must be collecting: %v", collecting["collection"])
	}
	lockDigest, _ := collecting["supplyLockDigest"].(string)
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

	ready := getDueDoc(t, srv, hostID)
	if collectionBlock(t, ready)["state"] != supply.CollectionReady {
		t.Fatalf("second /due must be ready: %v", ready["collection"])
	}
	events := collectionTransitionEvents(t, srv, hostID)
	if len(events) != 2 {
		t.Fatalf("events after collecting -> ready = %d, want 2", len(events))
	}
	if events[1].Payload["trigger"] != "observation" || events[1].Payload["state"] != supply.CollectionReady {
		t.Fatalf("ready transition = %v", events[1].Payload)
	}
	if events[1].Payload["previousState"] != supply.CollectionCollecting {
		t.Fatalf("ready transition previousState = %v, want collecting", events[1].Payload["previousState"])
	}

	// A7: drop the transition row (events "off") and call /due again. The
	// response gating fields must be byte-identical; the event hook cannot
	// influence planDigest, supplyLockDigest or ineligible reasons.
	if _, err := srv.DB.Pool.Exec(context.Background(), `DELETE FROM rm.host_collection_state WHERE host_id=$1`, hostID); err != nil {
		t.Fatal(err)
	}
	replay := getDueDoc(t, srv, hostID)
	for _, field := range []string{"planDigest", "supplyLockDigest", "ineligible", "plan", "campaignEntryIds", "confirmedPlanDigest", "confirmedSupplyDigest", "planNeedsConfirm"} {
		left, _ := json.Marshal(ready[field])
		right, _ := json.Marshal(replay[field])
		if string(left) != string(right) {
			t.Fatalf("%s changed with the event row removed: %s -> %s", field, left, right)
		}
	}
	if readyCollection, replayCollection := collectionBlock(t, ready), collectionBlock(t, replay); readyCollection["digest"] != replayCollection["digest"] {
		t.Fatalf("collection digest changed with the event row removed: %v -> %v", readyCollection["digest"], replayCollection["digest"])
	}
	// The replay is a first-collecting/first-ready write: a ready host with no
	// row writes nothing, so the event count stays at 2.
	if got := len(collectionTransitionEvents(t, srv, hostID)); got != 2 {
		t.Fatalf("events after the row was removed = %d, want 2 (ready first write is a no-op)", got)
	}
}
