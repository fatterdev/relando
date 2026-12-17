package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/testdb"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func mustRecordProjection(t *testing.T, ctx context.Context, db *DB, in HostProjectionInput) bool {
	t.Helper()
	transitioned, err := db.RecordHostProjection(ctx, in)
	if err != nil {
		t.Fatalf("RecordHostProjection(%+v): %v", in, err)
	}
	return transitioned
}

func countHostTransitions(t *testing.T, ctx context.Context, db *DB, hostID string) int {
	t.Helper()
	var n int
	if err := db.Pool.QueryRow(ctx,
		`SELECT count(*) FROM rm.host_state_transition WHERE host_id=$1`, hostID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func loadHostStateCurrent(t *testing.T, ctx context.Context, db *DB, hostID string) (HostStateCurrent, time.Time, bool) {
	t.Helper()
	var (
		h       HostStateCurrent
		updated time.Time
	)
	err := db.Pool.QueryRow(ctx, `
		SELECT host_id, COALESCE(release_id,''), state, COALESCE(reason,''), since, updated_at
		FROM rm.host_state_current WHERE host_id=$1`, hostID).
		Scan(&h.HostID, &h.ReleaseID, &h.State, &h.Reason, &h.Since, &updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return HostStateCurrent{}, time.Time{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	h.Since = h.Since.UTC()
	return h, updated.UTC(), true
}

func seedHostTransition(t *testing.T, ctx context.Context, db *DB, hostID, releaseID, from, to string, at time.Time, reason string) {
	t.Helper()
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.host_state_transition
			(host_id, release_id, from_state, to_state, at, reason, plan_digest, source)
		VALUES ($1,$2,$3,$4,$5,$6,NULL,'backfill')`,
		hostID, nullableText(releaseID), from, to, at, nullableText(reason)); err != nil {
		t.Fatal(err)
	}
}

func seedHostStateCurrent(t *testing.T, ctx context.Context, db *DB, hostID, releaseID, state string, since time.Time) {
	t.Helper()
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.host_state_current (host_id, release_id, state, since, updated_at)
		VALUES ($1,$2,$3,$4,$4)`,
		hostID, nullableText(releaseID), state, since); err != nil {
		t.Fatal(err)
	}
}

// O3.1: the first observation establishes `since` and creates no transition;
// a retry with the same projection writes nothing (steady /due is free).
func TestRecordHostProjectionFirstObservation(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_first")
	hostID := "it-host-state-" + uuid.NewString()
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	in := HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "satisfied",
		Reason: "aligned", PlanDigest: "sha256:d1",
		Source: HostProjectionSourceDue, At: at,
	}
	if mustRecordProjection(t, ctx, db, in) {
		t.Fatal("the first observation must not record a transition")
	}
	current, updatedAt, ok := loadHostStateCurrent(t, ctx, db, hostID)
	if !ok {
		t.Fatal("the first observation must create a current row")
	}
	if current.State != "satisfied" || current.ReleaseID != "r1" || current.Reason != "aligned" {
		t.Fatalf("current = %+v", current)
	}
	if !current.Since.Equal(at) || !updatedAt.Equal(at) {
		t.Fatalf("since/updatedAt = %v/%v, want %v", current.Since, updatedAt, at)
	}
	if n := countHostTransitions(t, ctx, db, hostID); n != 0 {
		t.Fatalf("first observation transitions = %d, want 0", n)
	}

	retry := in
	retry.At = at.Add(5 * time.Minute)
	if mustRecordProjection(t, ctx, db, retry) {
		t.Fatal("an unchanged projection must not transition")
	}
	_, updatedAt, _ = loadHostStateCurrent(t, ctx, db, hostID)
	if !updatedAt.Equal(at) {
		t.Fatalf("steady retry bumped updated_at to %v, want %v", updatedAt, at)
	}
	if n := countHostTransitions(t, ctx, db, hostID); n != 0 {
		t.Fatalf("steady retry transitions = %d, want 0", n)
	}
}

// O3.1: a state change updates the projection and appends exactly one
// transition with the previous state, the caller's time, and the source.
func TestRecordHostProjectionStateChange(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_change")
	hostID := "it-host-state-" + uuid.NewString()
	t1 := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "missing",
		Reason: "no-observation", PlanDigest: "sha256:d1",
		Source: HostProjectionSourceDue, At: t1,
	})
	if !mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "satisfied",
		Reason: "aligned", PlanDigest: "sha256:d2",
		Source: HostProjectionSourceReport, At: t2,
	}) {
		t.Fatal("a state change must record a transition")
	}
	current, updatedAt, ok := loadHostStateCurrent(t, ctx, db, hostID)
	if !ok || current.State != "satisfied" || current.ReleaseID != "r1" ||
		current.Reason != "aligned" || !current.Since.Equal(t2) || !updatedAt.Equal(t2) {
		t.Fatalf("current after change = %+v (updated %v)", current, updatedAt)
	}
	rows, err := db.ListHostTransitions(ctx, hostID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("transitions = %d, want 1", len(rows))
	}
	tr := rows[0]
	if tr.FromState != "missing" || tr.ToState != "satisfied" || tr.ReleaseID != "r1" ||
		tr.Source != HostProjectionSourceReport || tr.Reason != "aligned" ||
		tr.PlanDigest != "sha256:d2" || !tr.At.Equal(t2) {
		t.Fatalf("transition = %+v", tr)
	}
}

// O3.1/D4: a reason (or plan digest) change updates the projection in place,
// keeps `since`, and writes no transition.
func TestRecordHostProjectionReasonOnly(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_reason")
	hostID := "it-host-state-" + uuid.NewString()
	t1 := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "satisfied",
		Reason: "stale", PlanDigest: "sha256:d1",
		Source: HostProjectionSourceDue, At: t1,
	})
	if mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "satisfied",
		Reason: "fresh", PlanDigest: "sha256:d2",
		Source: HostProjectionSourceDue, At: t2,
	}) {
		t.Fatal("a reason-only change must not transition")
	}
	current, updatedAt, _ := loadHostStateCurrent(t, ctx, db, hostID)
	if current.Reason != "fresh" || !current.Since.Equal(t1) || !updatedAt.Equal(t2) {
		t.Fatalf("current after reason-only change = %+v (updated %v)", current, updatedAt)
	}
	if n := countHostTransitions(t, ctx, db, hostID); n != 0 {
		t.Fatalf("reason-only transitions = %d, want 0", n)
	}
}

// O3.1: a release change with the same state re-attributes the projection but
// keeps `since` and writes no transition.
func TestRecordHostProjectionReleaseChangeSameState(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_release_same")
	hostID := "it-host-state-" + uuid.NewString()
	t1 := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "satisfied",
		Reason: "r1-reason", PlanDigest: "sha256:d1",
		Source: HostProjectionSourceDue, At: t1,
	})
	if mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r2", State: "satisfied",
		Reason: "r2-reason", PlanDigest: "sha256:d2",
		Source: HostProjectionSourceDue, At: t2,
	}) {
		t.Fatal("a release change with the same state must not transition")
	}
	current, updatedAt, _ := loadHostStateCurrent(t, ctx, db, hostID)
	if current.ReleaseID != "r2" || current.State != "satisfied" ||
		current.Reason != "r2-reason" || !current.Since.Equal(t1) || !updatedAt.Equal(t2) {
		t.Fatalf("current after release change = %+v (updated %v)", current, updatedAt)
	}
	if n := countHostTransitions(t, ctx, db, hostID); n != 0 {
		t.Fatalf("release-change-same-state transitions = %d, want 0", n)
	}
}

// O3.1: a release change with a different state is a transition recorded
// against the new release.
func TestRecordHostProjectionReleaseChangeDifferentState(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_release_diff")
	hostID := "it-host-state-" + uuid.NewString()
	t1 := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "satisfied",
		Source: HostProjectionSourceDue, At: t1,
	})
	if !mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r2", State: "failed",
		Reason: "exec-failed", PlanDigest: "sha256:d2",
		Source: HostProjectionSourceDue, At: t2,
	}) {
		t.Fatal("a release change with a different state must transition")
	}
	current, _, _ := loadHostStateCurrent(t, ctx, db, hostID)
	if current.ReleaseID != "r2" || current.State != "failed" || !current.Since.Equal(t2) {
		t.Fatalf("current = %+v", current)
	}
	rows, err := db.ListHostTransitions(ctx, hostID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("transitions = %d, want 1", len(rows))
	}
	if rows[0].ReleaseID != "r2" || rows[0].FromState != "satisfied" ||
		rows[0].ToState != "failed" || !rows[0].At.Equal(t2) {
		t.Fatalf("transition = %+v", rows[0])
	}
}

// A stale observation must not regress a newer projection or its metadata.
func TestRecordHostProjectionStaleObservationIsNoop(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_stale")
	hostID := "it-host-state-" + uuid.NewString()
	t2 := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	t1 := t2.Add(-time.Hour)
	mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "missing",
		Source: HostProjectionSourceDue, At: t2,
	})
	if mustRecordProjection(t, ctx, db, HostProjectionInput{
		HostID: hostID, ReleaseID: "r1", State: "satisfied",
		Reason: "stale-evaluation", Source: HostProjectionSourceDue, At: t1,
	}) {
		t.Fatal("a stale observation must not transition")
	}
	current, updatedAt, _ := loadHostStateCurrent(t, ctx, db, hostID)
	if current.State != "missing" || current.Reason != "" || !updatedAt.Equal(t2) {
		t.Fatalf("stale observation changed the projection: %+v (updated %v)", current, updatedAt)
	}
	if n := countHostTransitions(t, ctx, db, hostID); n != 0 {
		t.Fatalf("stale observation transitions = %d, want 0", n)
	}
}

// O3.1: concurrent writers for one host serialize; the first observation
// creates one row and no transition, and a concurrent state change records
// exactly one transition.
func TestRecordHostProjectionConcurrent(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_concurrent")
	hostID := "it-host-state-" + uuid.NewString()
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)

	const writers = 8
	var wg sync.WaitGroup
	errs := make([]error, writers)
	transitioned := make([]bool, writers)
	record := func(i int, state string, when time.Time) {
		defer wg.Done()
		transitioned[i], errs[i] = db.RecordHostProjection(ctx, HostProjectionInput{
			HostID: hostID, ReleaseID: "r1", State: state,
			Reason: "concurrent", Source: HostProjectionSourceDue, At: when,
		})
	}

	for i := 0; i < writers; i++ {
		wg.Add(1)
		go record(i, "missing", at)
	}
	wg.Wait()
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("first-observation writer %d: %v", i, errs[i])
		}
		if transitioned[i] {
			t.Fatalf("first-observation writer %d reported a transition", i)
		}
	}
	if n := countHostTransitions(t, ctx, db, hostID); n != 0 {
		t.Fatalf("concurrent first observations transitions = %d, want 0", n)
	}
	current, _, ok := loadHostStateCurrent(t, ctx, db, hostID)
	if !ok || current.State != "missing" {
		t.Fatalf("current after concurrent first observations = %+v", current)
	}

	changedAt := at.Add(time.Minute)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go record(i, "satisfied", changedAt)
	}
	wg.Wait()
	transitions := 0
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("state-change writer %d: %v", i, errs[i])
		}
		if transitioned[i] {
			transitions++
		}
	}
	if transitions != 1 {
		t.Fatalf("concurrent state-change writers reporting a transition = %d, want 1", transitions)
	}
	if n := countHostTransitions(t, ctx, db, hostID); n != 1 {
		t.Fatalf("concurrent state-change transitions = %d, want 1", n)
	}
	current, _, _ = loadHostStateCurrent(t, ctx, db, hostID)
	if current.State != "satisfied" {
		t.Fatalf("current after concurrent change = %+v", current)
	}
}

// Newest-first ordering with an id tie-break, the default limit, and the cap.
func TestListHostTransitionsOrderingAndLimit(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_list")
	hostID := "it-host-state-" + uuid.NewString()
	t1 := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	seedHostTransition(t, ctx, db, hostID, "r1", "missing", "queued", t1, "first")
	seedHostTransition(t, ctx, db, hostID, "r1", "queued", "installing", t2, "second")
	seedHostTransition(t, ctx, db, hostID, "r1", "installing", "failed", t2, "third")

	rows, err := db.ListHostTransitions(ctx, hostID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("len = %d, want 2", len(rows))
	}
	if rows[0].ToState != "failed" || rows[1].ToState != "installing" {
		t.Fatalf("order = %q,%q, want failed,installing (id DESC tie-break)",
			rows[0].ToState, rows[1].ToState)
	}

	bulkHost := "it-host-state-bulk-" + uuid.NewString()
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.host_state_transition
			(host_id, release_id, from_state, to_state, at, source)
		SELECT $1, 'r1', 'missing', 'satisfied', $2::timestamptz + make_interval(secs => g), 'backfill'
		FROM generate_series(1, 205) AS g`, bulkHost, t1); err != nil {
		t.Fatal(err)
	}
	rows, err = db.ListHostTransitions(ctx, bulkHost, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != DefaultHostTransitionLimit {
		t.Fatalf("default limit = %d, want %d", len(rows), DefaultHostTransitionLimit)
	}
	rows, err = db.ListHostTransitions(ctx, bulkHost, 999)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != MaxHostTransitionLimit {
		t.Fatalf("cap = %d, want %d", len(rows), MaxHostTransitionLimit)
	}
	if !rows[0].At.Equal(t1.Add(205 * time.Second)) {
		t.Fatalf("newest row at = %v, want %v", rows[0].At, t1.Add(205*time.Second))
	}
}

// O3.2: stock, dense daily flow, regression list, re-entry, and the release
// filter. The window is UTC and includes zero-activity days.
func TestReleaseFlowCountsRegressionsAndReentry(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_flow")
	day1 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	day2 := day1.AddDate(0, 0, 1)
	day3 := day2.AddDate(0, 0, 1)

	hostA := "it-flow-a-" + uuid.NewString()
	hostB := "it-flow-b-" + uuid.NewString()
	hostC := "it-flow-c-" + uuid.NewString()
	hostD := "it-flow-d-" + uuid.NewString()
	hostE := "it-flow-e-" + uuid.NewString()

	// A: entered day1, satisfied, failed and re-satisfied day2, regressed day3.
	seedHostTransition(t, ctx, db, hostA, "r1", "missing", "installing", day1.Add(10*time.Hour), "collecting-done")
	seedHostTransition(t, ctx, db, hostA, "r1", "installing", "satisfied", day1.Add(11*time.Hour), "aligned")
	seedHostTransition(t, ctx, db, hostA, "r1", "satisfied", "failed", day2.Add(10*time.Hour), "exec-failed")
	seedHostTransition(t, ctx, db, hostA, "r1", "failed", "installing", day2.Add(11*time.Hour), "retry")
	seedHostTransition(t, ctx, db, hostA, "r1", "installing", "satisfied", day2.Add(12*time.Hour), "aligned")
	seedHostTransition(t, ctx, db, hostA, "r1", "satisfied", "missing", day3.Add(10*time.Hour), "stale")

	// B: entered day1, regressed and re-satisfied day2.
	seedHostTransition(t, ctx, db, hostB, "r1", "missing", "satisfied", day1.Add(10*time.Hour+30*time.Minute), "aligned")
	seedHostTransition(t, ctx, db, hostB, "r1", "satisfied", "failed", day2.Add(10*time.Hour+30*time.Minute), "exec-failed")
	seedHostTransition(t, ctx, db, hostB, "r1", "failed", "satisfied", day2.Add(11*time.Hour+30*time.Minute), "aligned")

	// C: entered day2 failed, satisfied day3.
	seedHostTransition(t, ctx, db, hostC, "r1", "missing", "failed", day2.Add(9*time.Hour), "exec-failed")
	seedHostTransition(t, ctx, db, hostC, "r1", "failed", "satisfied", day3.Add(9*time.Hour), "aligned")

	// D is another release and must not contribute to r1 stock or flow.
	seedHostTransition(t, ctx, db, hostD, "r2", "missing", "satisfied", day2.Add(10*time.Hour), "aligned")

	seedHostStateCurrent(t, ctx, db, hostA, "r1", "missing", day3.Add(10*time.Hour))
	seedHostStateCurrent(t, ctx, db, hostB, "r1", "satisfied", day2.Add(11*time.Hour+30*time.Minute))
	seedHostStateCurrent(t, ctx, db, hostC, "r1", "satisfied", day3.Add(9*time.Hour))
	seedHostStateCurrent(t, ctx, db, hostD, "r2", "satisfied", day2.Add(10*time.Hour))
	seedHostStateCurrent(t, ctx, db, hostE, "r1", "queued", day1)

	flow, err := db.ReleaseFlow(ctx, "r1", 3, day3.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !flow.From.Equal(day1) || !flow.To.Equal(day1.AddDate(0, 0, 3)) {
		t.Fatalf("window = [%v,%v), want [%v,%v)", flow.From, flow.To, day1, day1.AddDate(0, 0, 3))
	}
	wantStock := map[string]int{"missing": 1, "satisfied": 2, "queued": 1}
	if len(flow.Stock) != len(wantStock) {
		t.Fatalf("stock = %v, want %v", flow.Stock, wantStock)
	}
	for state, want := range wantStock {
		if flow.Stock[state] != want {
			t.Fatalf("stock[%q] = %d, want %d (all: %v)", state, flow.Stock[state], want, flow.Stock)
		}
	}
	wantFlow := []ReleaseFlowDay{
		{Day: day1, Entered: 2, Satisfied: 2, Failed: 0, Reentered: 0},
		{Day: day2, Entered: 1, Satisfied: 2, Failed: 3, Reentered: 2},
		{Day: day3, Entered: 0, Satisfied: 1, Failed: 0, Reentered: 1},
	}
	if len(flow.Flow) != len(wantFlow) {
		t.Fatalf("flow len = %d, want %d", len(flow.Flow), len(wantFlow))
	}
	for i := range wantFlow {
		if flow.Flow[i] != wantFlow[i] {
			t.Fatalf("flow[%d] = %+v, want %+v", i, flow.Flow[i], wantFlow[i])
		}
	}
	if len(flow.Regressions) != 3 {
		t.Fatalf("regressions = %+v, want 3", flow.Regressions)
	}
	wantRegressions := []ReleaseRegression{
		{HostID: hostA, At: day3.Add(10 * time.Hour), FromState: "satisfied", ToState: "missing", Reason: "stale"},
		{HostID: hostB, At: day2.Add(10*time.Hour + 30*time.Minute), FromState: "satisfied", ToState: "failed", Reason: "exec-failed"},
		{HostID: hostA, At: day2.Add(10 * time.Hour), FromState: "satisfied", ToState: "failed", Reason: "exec-failed"},
	}
	for i := range wantRegressions {
		got, want := flow.Regressions[i], wantRegressions[i]
		if got.HostID != want.HostID || !got.At.Equal(want.At) ||
			got.FromState != want.FromState || got.ToState != want.ToState || got.Reason != want.Reason {
			t.Fatalf("regression[%d] = %+v, want %+v", i, got, want)
		}
	}

	// days=1 is today only; `entered` still uses the release's first-ever
	// transition, so C's day2 entry is not recounted on day3.
	today, err := db.ReleaseFlow(ctx, "r1", 1, day3.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(today.Flow) != 1 || today.Flow[0] != (ReleaseFlowDay{Day: day3, Satisfied: 1, Reentered: 1}) {
		t.Fatalf("days=1 flow = %+v", today.Flow)
	}
	if len(today.Regressions) != 1 || today.Regressions[0].HostID != hostA {
		t.Fatalf("days=1 regressions = %+v", today.Regressions)
	}

	// A longer window is dense: 14 rows ending today, with the first 11 empty.
	long, err := db.ReleaseFlow(ctx, "r1", 14, day3.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(long.Flow) != 14 {
		t.Fatalf("days=14 flow len = %d, want 14", len(long.Flow))
	}
	if !long.Flow[13].Day.Equal(day3) || !long.Flow[0].Day.Equal(day3.AddDate(0, 0, -13)) {
		t.Fatalf("days=14 bounds = %v..%v", long.Flow[0].Day, long.Flow[13].Day)
	}
	if long.Flow[0] != (ReleaseFlowDay{Day: day3.AddDate(0, 0, -13)}) {
		t.Fatalf("empty day is not zero: %+v", long.Flow[0])
	}
}

// The flow window is [from, to): a transition at exactly `from` is counted, a
// transition at exactly `to` (the next UTC midnight) is not.
func TestReleaseFlowWindowBoundaries(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_flow_bounds")
	day1 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	day3 := day1.AddDate(0, 0, 2)
	day4 := day1.AddDate(0, 0, 3)
	hostIn := "it-flow-in-" + uuid.NewString()
	hostOut := "it-flow-out-" + uuid.NewString()
	seedHostTransition(t, ctx, db, hostIn, "r1", "missing", "satisfied", day1, "aligned")
	seedHostTransition(t, ctx, db, hostOut, "r1", "missing", "satisfied", day4, "aligned")

	flow, err := db.ReleaseFlow(ctx, "r1", 3, day3.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !flow.From.Equal(day1) || !flow.To.Equal(day4) {
		t.Fatalf("window = [%v,%v), want [%v,%v)", flow.From, flow.To, day1, day4)
	}
	want := []ReleaseFlowDay{
		{Day: day1, Entered: 1, Satisfied: 1},
		{Day: day1.AddDate(0, 0, 1)},
		{Day: day3},
	}
	for i := range want {
		if flow.Flow[i] != want[i] {
			t.Fatalf("flow[%d] = %+v, want %+v", i, flow.Flow[i], want[i])
		}
	}
	if len(flow.Regressions) != 0 {
		t.Fatalf("regressions = %+v, want none", flow.Regressions)
	}
}

// The store is release-agnostic: an unknown or closed release has no rows, and
// the HTTP layer maps that to 400. The response is still dense and non-nil.
func TestReleaseFlowEmptyRelease(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_flow_empty")
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	flow, err := db.ReleaseFlow(ctx, "r-unknown", 3, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(flow.Stock) != 0 {
		t.Fatalf("stock = %v, want empty", flow.Stock)
	}
	if len(flow.Flow) != 3 {
		t.Fatalf("flow len = %d, want 3", len(flow.Flow))
	}
	for i, day := range flow.Flow {
		if day != (ReleaseFlowDay{Day: time.Date(2026, 11, 19+i, 0, 0, 0, 0, time.UTC)}) {
			t.Fatalf("flow[%d] = %+v, want zero day", i, day)
		}
	}
	if flow.Regressions == nil || len(flow.Regressions) != 0 {
		t.Fatalf("regressions = %v, want a non-nil empty slice", flow.Regressions)
	}
}

func TestBulkHostStateCurrent(t *testing.T) {
	db, ctx := scratchDB(t, "host_state_bulk")
	hostA := "it-bulk-a-" + uuid.NewString()
	hostB := "it-bulk-b-" + uuid.NewString()
	since := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	seedHostStateCurrent(t, ctx, db, hostA, "r1", "satisfied", since)
	seedHostStateCurrent(t, ctx, db, hostB, "", "missing", since.Add(time.Hour))

	got, err := db.BulkHostStateCurrent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("bulk rows = %d, want 2", len(got))
	}
	if h := got[hostA]; h.State != "satisfied" || h.ReleaseID != "r1" || !h.Since.Equal(since) {
		t.Fatalf("hostA = %+v", h)
	}
	if h := got[hostB]; h.State != "missing" || h.ReleaseID != "" || !h.Since.Equal(since.Add(time.Hour)) {
		t.Fatalf("hostB = %+v", h)
	}
}

// scratchDBWithoutHostState applies every migration except 018 so the reader's
// rollback/DR degradation can be tested without touching a shared database.
func scratchDBWithoutHostState(t *testing.T) (*DB, context.Context) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL unset; skipping scratch-database regression test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	t.Cleanup(cancel)
	pool, cleanup, err := testdb.NewScratch(ctx, dsn, "host_state_missing_table")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	if err := testdb.ApplyMigrations(ctx, pool, filepath.Join("..", "..", "migrations"), "018_"); err != nil {
		t.Fatal(err)
	}
	return &DB{Pool: pool}, ctx
}

func TestBulkHostStateCurrentDegradesWithoutTable(t *testing.T) {
	db, ctx := scratchDBWithoutHostState(t)
	got, err := db.BulkHostStateCurrent(ctx)
	if err != nil {
		t.Fatalf("a missing host_state_current table must degrade, got %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("degraded read = %v, want empty", got)
	}
}
