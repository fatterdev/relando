package httpserver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

// cacheTestRig is a Server with a fake snapshot builder: the cache contract
// (TTL, stale-while-revalidate, single-flight, invalidation, fail-closed
// errors, generation) is tested without a database.
type cacheTestRig struct {
	srv *Server

	mu       sync.Mutex
	builds   int
	fail     error
	panicMsg string
	// gate, when non-nil, blocks a build until it is closed or the build
	// context is cancelled; it makes "a build is in flight" deterministic.
	gate chan struct{}
	// delay slows every build down (a stand-in for a real fleet pass).
	delay time.Duration
}

func newCacheTestRig(t *testing.T, ttl, maxAge time.Duration) *cacheTestRig {
	t.Helper()
	s := &Server{Metrics: NewMetrics()}
	c := s.ensureFleetCache()
	c.ttl = ttl
	c.maxAge = maxAge
	rig := &cacheTestRig{srv: s}
	c.build = func(ctx context.Context, filter *uuid.UUID) (*fleetSnapshot, error) {
		rig.mu.Lock()
		rig.builds++
		n := rig.builds
		fail := rig.fail
		panicMsg := rig.panicMsg
		gate := rig.gate
		delay := rig.delay
		rig.mu.Unlock()
		if panicMsg != "" {
			panic(panicMsg)
		}
		if gate != nil {
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if fail != nil {
			return nil, fail
		}
		key := ""
		if filter != nil {
			key = filter.String()
		}
		return &fleetSnapshot{
			builtAt: time.Now(),
			filter:  key,
			hosts:   []store.HostSnapshotRow{{HostID: fmt.Sprintf("build-%d", n)}},
			evals:   map[string]hostReleaseEval{"h1": {campaign: []string{"e1"}}},
		}, nil
	}
	return rig
}

func (r *cacheTestRig) buildCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.builds
}

func (r *cacheTestRig) setFail(err error) {
	r.mu.Lock()
	r.fail = err
	r.mu.Unlock()
}

func (r *cacheTestRig) setPanic(msg string) {
	r.mu.Lock()
	r.panicMsg = msg
	r.mu.Unlock()
}

func (r *cacheTestRig) setGate(gate chan struct{}) {
	r.mu.Lock()
	r.gate = gate
	r.mu.Unlock()
}

func (r *cacheTestRig) setDelay(d time.Duration) {
	r.mu.Lock()
	r.delay = d
	r.mu.Unlock()
}

// setErrorWindow overrides how long a failed build is reused by the waiters.
// 0 disables the fan-out, which keeps tests that assert a rebuild on the very
// next read independent of the wall clock.
func (r *cacheTestRig) setErrorWindow(d time.Duration) {
	c := r.srv.ensureFleetCache()
	c.mu.Lock()
	c.errorWindow = d
	c.mu.Unlock()
}

func (r *cacheTestRig) counters() map[string]int64 {
	counters, _ := r.srv.Metrics.Snapshot()
	return counters
}

// isBuilding reports whether any slot has a build in flight.
func (r *cacheTestRig) isBuilding() bool {
	c := r.srv.ensureFleetCache()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, entry := range c.entries {
		if entry.building != nil {
			return true
		}
	}
	return false
}

// waitForBuilds waits until at least want builds have started.
func (r *cacheTestRig) waitForBuilds(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for r.buildCount() < want {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %d builds (have %d)", want, r.buildCount())
		}
		time.Sleep(time.Millisecond)
	}
}

// waitIdle waits until no build is in flight.
func (r *cacheTestRig) waitIdle(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for r.isBuilding() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for the build to finish")
		}
		time.Sleep(time.Millisecond)
	}
}

// published returns the snapshot currently published in the whole-fleet slot.
func (r *cacheTestRig) published() *fleetSnapshot {
	c := r.srv.ensureFleetCache()
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry := c.entries[""]; entry != nil {
		return entry.snap
	}
	return nil
}

// entry returns the cache slot for key (nil when it was never created).
func (r *cacheTestRig) entry(key string) *fleetCacheEntry {
	c := r.srv.ensureFleetCache()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries[key]
}

// A fresh snapshot is served within the TTL. Past it the stale snapshot is
// served immediately and one background rebuild refreshes it.
func TestFleetCacheTTL(t *testing.T) {
	rig := newCacheTestRig(t, 60*time.Millisecond, time.Second)
	ctx := context.Background()

	first, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("first snapshot: %v", err)
	}
	second, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("second snapshot: %v", err)
	}
	if first != second {
		t.Fatalf("within TTL the cached snapshot must be reused")
	}
	if got := rig.buildCount(); got != 1 {
		t.Fatalf("builds within TTL = %d, want 1", got)
	}

	time.Sleep(90 * time.Millisecond)
	stale, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("stale snapshot: %v", err)
	}
	if stale != first {
		t.Fatalf("past the TTL the stale snapshot must be served while the rebuild runs")
	}
	rig.waitForBuilds(t, 2)
	rig.waitIdle(t)
	if published := rig.published(); published == nil || published == first {
		t.Fatalf("the background rebuild must publish a new snapshot")
	}

	counters := rig.counters()
	if got := counters[metricFleetCacheHits]; got != 1 {
		t.Fatalf("%s = %d, want 1", metricFleetCacheHits, got)
	}
	if got := counters[metricFleetCacheStaleServes]; got != 1 {
		t.Fatalf("%s = %d, want 1", metricFleetCacheStaleServes, got)
	}
	if got := counters[metricFleetCacheMisses]; got != 1 {
		t.Fatalf("%s = %d, want 1", metricFleetCacheMisses, got)
	}
	if got := counters[metricFleetCacheRecomputes]; got != 2 {
		t.Fatalf("%s = %d, want 2", metricFleetCacheRecomputes, got)
	}
}

// A stale serve never waits for the refresh: a slow builder does not block the
// request that triggered it, nor a request that arrives while it runs.
func TestFleetCacheStaleServeDoesNotBlock(t *testing.T) {
	rig := newCacheTestRig(t, 20*time.Millisecond, 10*time.Second)
	ctx := context.Background()

	first, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	gate := make(chan struct{})
	rig.setGate(gate)
	time.Sleep(40 * time.Millisecond) // past the TTL, the builder now blocks

	start := time.Now()
	firstStale, err := rig.srv.fleetSnapshotFor(ctx, nil)
	firstElapsed := time.Since(start)
	if err != nil {
		t.Fatalf("stale serve: %v", err)
	}
	start = time.Now()
	secondStale, err := rig.srv.fleetSnapshotFor(ctx, nil)
	secondElapsed := time.Since(start)
	if err != nil {
		t.Fatalf("second stale serve: %v", err)
	}

	if firstElapsed > 20*time.Millisecond || secondElapsed > 20*time.Millisecond {
		t.Fatalf("stale serves blocked: %s then %s, want < 20ms", firstElapsed, secondElapsed)
	}
	if firstStale != first || secondStale != first {
		t.Fatalf("stale serves must return the published snapshot")
	}
	rig.waitForBuilds(t, 2)
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds = %d, want 2 (seed + one background rebuild)", got)
	}
	if !rig.isBuilding() {
		t.Fatalf("the background rebuild must still be running while the gate is closed")
	}
	close(gate)
	rig.waitIdle(t)
}

// N concurrent stale reads start exactly one background rebuild.
func TestFleetCacheStaleSingleFlight(t *testing.T) {
	rig := newCacheTestRig(t, 20*time.Millisecond, 10*time.Second)
	ctx := context.Background()

	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	gate := make(chan struct{})
	rig.setGate(gate)
	time.Sleep(40 * time.Millisecond) // stale

	const readers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	snaps := make([]*fleetSnapshot, readers)
	errs := make([]error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			snaps[i], errs[i] = rig.srv.fleetSnapshotFor(ctx, nil)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < readers; i++ {
		if errs[i] != nil {
			t.Fatalf("reader %d: %v", i, errs[i])
		}
		if snaps[i] != snaps[0] {
			t.Fatalf("reader %d got a different snapshot than reader 0", i)
		}
	}
	rig.waitForBuilds(t, 2)
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds = %d, want 2 (seed + exactly one background rebuild)", got)
	}
	if got := rig.counters()[metricFleetCacheStaleServes]; got != readers {
		t.Fatalf("%s = %d, want %d", metricFleetCacheStaleServes, got, readers)
	}
	close(gate)
	rig.waitIdle(t)
}

// The background rebuild publishes, so the next read is a fresh hit again.
func TestFleetCacheBackgroundRebuildPublishes(t *testing.T) {
	rig := newCacheTestRig(t, 30*time.Millisecond, 10*time.Second)
	ctx := context.Background()

	first, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	time.Sleep(50 * time.Millisecond) // stale
	if stale, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil || stale != first {
		t.Fatalf("stale serve = %v, %v", stale, err)
	}
	rig.waitForBuilds(t, 2)
	rig.waitIdle(t)

	refreshed, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("refreshed snapshot: %v", err)
	}
	if refreshed == first {
		t.Fatalf("the next read must see the refreshed snapshot")
	}
	if age := time.Since(refreshed.builtAt); age >= 30*time.Millisecond {
		t.Fatalf("refreshed snapshot age = %s, want a reset age", age)
	}
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds = %d, want 2", got)
	}
}

// A failed background rebuild keeps the stale snapshot servable until maxAge;
// past maxAge the blocking path returns the error (fail-closed).
func TestFleetCacheBackgroundErrorKeepsStaleUntilMaxAge(t *testing.T) {
	rig := newCacheTestRig(t, 30*time.Millisecond, 200*time.Millisecond)
	ctx := context.Background()

	first, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	boom := errors.New("closed pool")
	rig.setFail(boom)
	time.Sleep(50 * time.Millisecond) // stale

	stale, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("stale serve during a failing rebuild: %v", err)
	}
	if stale != first {
		t.Fatalf("a failed background rebuild must keep the previous snapshot")
	}
	rig.waitForBuilds(t, 2)
	rig.waitIdle(t)
	if got := rig.counters()[metricFleetCacheBuildErrors]; got != 1 {
		t.Fatalf("%s = %d, want 1", metricFleetCacheBuildErrors, got)
	}

	// Still inside maxAge: the stale snapshot is served and the build retried.
	again, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("second stale serve: %v", err)
	}
	if again != first {
		t.Fatalf("stale reads must continue until maxAge")
	}

	// Past maxAge the blocking path fails closed.
	time.Sleep(220 * time.Millisecond)
	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); !errors.Is(err, boom) {
		t.Fatalf("past maxAge error = %v, want %v", err, boom)
	}
	if published := rig.published(); published != nil {
		t.Fatalf("an expired snapshot must not stay published after a failed rebuild")
	}
}

// A control-plane mutation during a background rebuild discards that build.
func TestFleetCacheGenerationDiscardsBackgroundBuild(t *testing.T) {
	rig := newCacheTestRig(t, 20*time.Millisecond, 10*time.Second)
	ctx := context.Background()

	first, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	gate := make(chan struct{})
	rig.setGate(gate)
	time.Sleep(40 * time.Millisecond) // stale

	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
		t.Fatalf("stale serve: %v", err)
	}
	rig.waitForBuilds(t, 2)

	rig.srv.invalidateFleetCache()
	close(gate)
	rig.waitIdle(t)
	if published := rig.published(); published != nil {
		t.Fatalf("a build that started before a mutation must not be published")
	}

	// The next read blocks on a fresh build and serves it.
	rig.setGate(nil)
	rebuilt, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("rebuilt snapshot: %v", err)
	}
	if rebuilt == first {
		t.Fatalf("expected a new snapshot after the mutation")
	}
	if got := rig.buildCount(); got != 3 {
		t.Fatalf("builds = %d, want 3 (seed, discarded, rebuilt)", got)
	}
}

// 16 concurrent cold-cache reads must trigger exactly one fleet pass.
func TestFleetCacheSingleFlight(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	ctx := context.Background()

	const readers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	snaps := make([]*fleetSnapshot, readers)
	errs := make([]error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			snaps[i], errs[i] = rig.srv.fleetSnapshotFor(ctx, nil)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < readers; i++ {
		if errs[i] != nil {
			t.Fatalf("reader %d: %v", i, errs[i])
		}
		if snaps[i] == nil {
			t.Fatalf("reader %d got no snapshot", i)
		}
		if snaps[i] != snaps[0] {
			t.Fatalf("reader %d got a different snapshot than reader 0", i)
		}
	}
	if got := rig.buildCount(); got != 1 {
		t.Fatalf("concurrent cold-cache builds = %d, want 1", got)
	}
	if got := rig.counters()[metricFleetCacheRecomputes]; got != 1 {
		t.Fatalf("%s = %d, want 1", metricFleetCacheRecomputes, got)
	}
}

// A control-plane mutation drops the snapshot and the next read rebuilds.
func TestFleetCacheInvalidation(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	ctx := context.Background()

	first, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("first snapshot: %v", err)
	}
	rig.srv.invalidateFleetCache()
	second, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("second snapshot: %v", err)
	}
	if second == first {
		t.Fatalf("invalidation must drop the snapshot")
	}
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds after invalidation = %d, want 2", got)
	}
	if got := rig.counters()[metricFleetCacheRecomputes]; got != 2 {
		t.Fatalf("%s = %d, want 2", metricFleetCacheRecomputes, got)
	}
}

// A failed rebuild is returned to the caller and the previous snapshot is never
// served as if it were current.
func TestFleetCacheErrorFailsClosed(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	ctx := context.Background()

	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
		t.Fatalf("first snapshot: %v", err)
	}
	boom := errors.New("closed pool")
	rig.setFail(boom)
	rig.srv.invalidateFleetCache()

	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); !errors.Is(err, boom) {
		t.Fatalf("build error = %v, want %v", err, boom)
	}
	c := rig.srv.ensureFleetCache()
	c.mu.Lock()
	var stale *fleetSnapshot
	if entry := c.entries[""]; entry != nil {
		stale = entry.snap
	}
	lastErr := c.lastErr
	c.mu.Unlock()
	if stale != nil {
		t.Fatalf("a failed rebuild must not leave a servable snapshot")
	}
	if !errors.Is(lastErr, boom) {
		t.Fatalf("recorded build error = %v, want %v", lastErr, boom)
	}

	// Recovery: a later read rebuilds and serves the new snapshot. The
	// generation bump stands in for the operator fixing the cause: it clears
	// the per-slot error that the fan-out window would otherwise replay.
	rig.setFail(nil)
	rig.srv.invalidateFleetCache()
	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
		t.Fatalf("snapshot after recovery: %v", err)
	}
	if got := rig.buildCount(); got != 3 {
		t.Fatalf("builds = %d, want 3 (initial, failed, recovered)", got)
	}
	if entry := rig.entry(""); entry == nil || entry.lastErr != nil {
		t.Fatalf("a successful build must clear the slot error")
	}
}

// The absolute maximum age forces a rebuild even when the TTL is larger.
func TestFleetCacheMaxAgeCeiling(t *testing.T) {
	rig := newCacheTestRig(t, time.Hour, time.Hour)
	c := rig.srv.ensureFleetCache()
	c.mu.Lock()
	c.maxAge = 20 * time.Millisecond
	c.mu.Unlock()

	ctx := context.Background()
	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
		t.Fatalf("first snapshot: %v", err)
	}
	time.Sleep(40 * time.Millisecond)
	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
		t.Fatalf("second snapshot: %v", err)
	}
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds past the maximum age = %d, want 2", got)
	}
}

// TTL 0 disables the cache: every read rebuilds.
func TestFleetCacheDisabledByZeroTTL(t *testing.T) {
	rig := newCacheTestRig(t, 0, time.Minute)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
			t.Fatalf("snapshot %d: %v", i, err)
		}
	}
	if got := rig.buildCount(); got != 3 {
		t.Fatalf("builds with TTL 0 = %d, want 3", got)
	}
}

// Snapshots are keyed by the release filter.
func TestFleetCacheFilterKey(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	ctx := context.Background()
	id := uuid.New()

	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.srv.fleetSnapshotFor(ctx, &id); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.srv.fleetSnapshotFor(ctx, &id); err != nil {
		t.Fatal(err)
	}
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds for two filter keys = %d, want 2", got)
	}
}

// A mutation that lands during a build discards that build's result.
func TestFleetCacheGenerationDiscardsInFlightBuild(t *testing.T) {
	s := &Server{Metrics: NewMetrics()}
	c := s.ensureFleetCache()
	c.ttl = time.Minute
	c.maxAge = time.Minute

	var mu sync.Mutex
	builds := 0
	started := make(chan struct{})
	release := make(chan struct{})
	c.build = func(context.Context, *uuid.UUID) (*fleetSnapshot, error) {
		mu.Lock()
		builds++
		n := builds
		mu.Unlock()
		if n == 1 {
			close(started)
			<-release
		}
		return &fleetSnapshot{
			builtAt: time.Now(),
			hosts:   []store.HostSnapshotRow{{HostID: fmt.Sprintf("build-%d", n)}},
		}, nil
	}

	done := make(chan *fleetSnapshot, 1)
	errCh := make(chan error, 1)
	go func() {
		snap, err := s.fleetSnapshotFor(context.Background(), nil)
		if err != nil {
			errCh <- err
			return
		}
		done <- snap
	}()

	<-started
	s.invalidateFleetCache()
	close(release)

	select {
	case err := <-errCh:
		t.Fatalf("snapshot: %v", err)
	case snap := <-done:
		if got := snap.hosts[0].HostID; got != "build-2" {
			t.Fatalf("served %s, want the post-mutation build", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the snapshot")
	}
	mu.Lock()
	defer mu.Unlock()
	if builds != 2 {
		t.Fatalf("builds = %d, want 2", builds)
	}
}

// A host registered after the snapshot was built does not invalidate the
// cache: the per-host pass adds it from the cached wave pool, so 800 hosts
// coming online do not trigger 800 fleet rebuilds.
func TestFleetCacheNewHostDoesNotInvalidate(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	ctx := context.Background()

	first, err := rig.srv.fleetSnapshotForHost(ctx, "h1")
	if err != nil {
		t.Fatalf("known host: %v", err)
	}
	if got := rig.buildCount(); got != 1 {
		t.Fatalf("builds = %d, want 1", got)
	}
	second, err := rig.srv.fleetSnapshotForHost(ctx, "brand-new-host")
	if err != nil {
		t.Fatalf("new host: %v", err)
	}
	if second != first {
		t.Fatalf("a new host must reuse the cached fleet pass")
	}
	if got := rig.buildCount(); got != 1 {
		t.Fatalf("builds after a new host = %d, want 1", got)
	}
	if got := rig.counters()[metricFleetCacheRecomputes]; got != 1 {
		t.Fatalf("%s after a new host = %d, want 1", metricFleetCacheRecomputes, got)
	}
}

// A panicking blocking build is contained: the read fails, the slot is
// released, and the next read rebuilds instead of hanging on a closed channel.
func TestFleetCacheForegroundPanicDoesNotWedge(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	rig.setErrorWindow(0) // assert the rebuild, not the fan-out window
	rig.setPanic("boom")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("panicking build error = %v, want a panic error", err)
	}
	if rig.isBuilding() {
		t.Fatalf("a panic must release the single-flight slot")
	}
	if got := rig.counters()[metricFleetCacheBuildErrors]; got != 1 {
		t.Fatalf("%s = %d, want 1", metricFleetCacheBuildErrors, got)
	}

	rig.setPanic("")
	snap, err := rig.srv.fleetSnapshotFor(ctx, nil)
	if err != nil {
		t.Fatalf("read after the panic: %v", err)
	}
	if snap == nil {
		t.Fatalf("read after the panic returned no snapshot")
	}
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds = %d, want 2 (panicked, rebuilt)", got)
	}
}

// A herd that wakes on a failed build receives the same error instead of each
// waiter starting a build of its own.
func TestFleetCacheFailedBuildFanOut(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	boom := errors.New("closed pool")
	rig.setFail(boom)
	gate := make(chan struct{})
	rig.setGate(gate)

	const readers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = rig.srv.fleetSnapshotFor(context.Background(), nil)
		}(i)
	}
	close(start)
	rig.waitForBuilds(t, 1)
	close(gate)
	wg.Wait()

	for i, err := range errs {
		if !errors.Is(err, boom) {
			t.Fatalf("reader %d error = %v, want %v", i, err, boom)
		}
	}
	if got := rig.buildCount(); got != 1 {
		t.Fatalf("builds = %d, want 1 (waiters must reuse the error)", got)
	}
	if got := rig.counters()[metricFleetCacheBuildErrors]; got != 1 {
		t.Fatalf("%s = %d, want 1", metricFleetCacheBuildErrors, got)
	}

	// The window is not permanent: once it closes, the next read rebuilds.
	rig.setGate(nil)
	rig.setFail(nil)
	rig.setErrorWindow(0)
	snap, err := rig.srv.fleetSnapshotFor(context.Background(), nil)
	if err != nil || snap == nil {
		t.Fatalf("read after the error window = %v, %v", snap, err)
	}
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds after the error window = %d, want 2", got)
	}
}

// A build cancelled by the store is not a fleet failure: it keeps the
// published snapshot and does not count a build error.
func TestFleetCacheCanceledBuildKeepsSnapshot(t *testing.T) {
	rig := newCacheTestRig(t, 0, time.Minute) // TTL 0: every read rebuilds
	ctx := context.Background()

	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}
	rig.setErrorWindow(0)
	rig.setFail(context.Canceled)
	if _, err := rig.srv.fleetSnapshotFor(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled build error = %v, want context.Canceled", err)
	}
	if got := rig.counters()[metricFleetCacheBuildErrors]; got != 0 {
		t.Fatalf("%s = %d, want 0 for a cancelled build", metricFleetCacheBuildErrors, got)
	}
	if entry := rig.entry(""); entry == nil || entry.snap == nil {
		t.Fatalf("a cancelled build must not drop the published snapshot")
	}
}

// Two release filters alternate under concurrent load: each filter builds once
// instead of the single slot rebuilding the whole fleet on every request.
func TestFleetCachePerFilterSingleFlight(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	rig.setDelay(5 * time.Millisecond)
	idA, idB := uuid.New(), uuid.New()
	keyA, keyB := idA.String(), idB.String()

	const readers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	snaps := make([]*fleetSnapshot, readers)
	errs := make([]error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			filter := &idA
			if i%2 == 1 {
				filter = &idB
			}
			snaps[i], errs[i] = rig.srv.fleetSnapshotFor(context.Background(), filter)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < readers; i++ {
		if errs[i] != nil {
			t.Fatalf("reader %d: %v", i, errs[i])
		}
		want := keyA
		if i%2 == 1 {
			want = keyB
		}
		if snaps[i] == nil || snaps[i].filter != want {
			t.Fatalf("reader %d got %v, want filter %q", i, snaps[i], want)
		}
	}
	if got := rig.buildCount(); got != 2 {
		t.Fatalf("builds for two alternating filters = %d, want 2", got)
	}
	if got := rig.counters()[metricFleetCacheRecomputes]; got != 2 {
		t.Fatalf("%s = %d, want 2", metricFleetCacheRecomputes, got)
	}
}

// The filter map is bounded: the least recently used idle slot is evicted and
// rebuilt on its next read.
func TestFleetCacheBoundedFilters(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	ctx := context.Background()

	ids := make([]uuid.UUID, fleetCacheMaxEntries+1)
	for i := range ids {
		ids[i] = uuid.New()
		if _, err := rig.srv.fleetSnapshotFor(ctx, &ids[i]); err != nil {
			t.Fatalf("filter %d: %v", i, err)
		}
	}
	if got := rig.buildCount(); got != fleetCacheMaxEntries+1 {
		t.Fatalf("builds = %d, want %d", got, fleetCacheMaxEntries+1)
	}
	c := rig.srv.ensureFleetCache()
	c.mu.Lock()
	size := len(c.entries)
	c.mu.Unlock()
	if size != fleetCacheMaxEntries {
		t.Fatalf("cached filters = %d, want %d", size, fleetCacheMaxEntries)
	}

	// The first filter was the least recently used slot: it is gone.
	if entry := rig.entry(ids[0].String()); entry != nil {
		t.Fatalf("the oldest filter slot must be evicted")
	}
	if _, err := rig.srv.fleetSnapshotFor(ctx, &ids[0]); err != nil {
		t.Fatalf("evicted filter: %v", err)
	}
	if got := rig.buildCount(); got != fleetCacheMaxEntries+2 {
		t.Fatalf("builds after re-reading the evicted filter = %d, want %d", got, fleetCacheMaxEntries+2)
	}
}

// Cache age and last build time are published as gauges, including at scrape.
func TestFleetCacheGauges(t *testing.T) {
	rig := newCacheTestRig(t, time.Minute, time.Minute)
	if _, err := rig.srv.fleetSnapshotFor(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	rig.srv.refreshFleetCacheGauges()

	floats := rig.srv.Metrics.FloatSnapshot()
	if age, ok := floats[metricFleetCacheAge]; !ok || age < 0 {
		t.Fatalf("%s = %v (present %v), want >= 0", metricFleetCacheAge, age, ok)
	}
	_, gauges := rig.srv.Metrics.Snapshot()
	if _, ok := gauges[metricFleetCacheBuild]; !ok {
		t.Fatalf("%s missing from gauges", metricFleetCacheBuild)
	}
	var buf bytes.Buffer
	rig.srv.Metrics.WritePrometheus(&buf)
	for _, want := range []string{metricFleetCacheAge + " ", metricFleetCacheBuild + " "} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("metrics output missing %q:\n%s", want, buf.String())
		}
	}
}

// A panicking builder is contained and reported as a build error, so a
// background refresh cannot crash the Engine or wedge the single-flight slot.
func TestRunFleetBuildRecoversPanic(t *testing.T) {
	snap, err := runFleetBuild(func(context.Context, *uuid.UUID) (*fleetSnapshot, error) {
		panic("boom")
	}, context.Background(), nil)
	if snap != nil {
		t.Fatalf("snapshot = %v, want nil", snap)
	}
	if err == nil || !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("error = %v, want a panic error", err)
	}
}

// The cache durations accept a Go duration, bare seconds and 0 (disabled).
func TestFleetCacheDurationParsing(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", fleetCacheTTLDefault},
		{"2s", 2 * time.Second},
		{"1500ms", 1500 * time.Millisecond},
		{"0", 0},
		{"3", 3 * time.Second},
		{"abc", fleetCacheTTLDefault},
		{"-1", fleetCacheTTLDefault},
	}
	for _, tc := range cases {
		t.Setenv("ENGINE_FLEET_CACHE_TTL", tc.raw)
		s := &Server{}
		if got := s.ensureFleetCache().ttl; got != tc.want {
			t.Fatalf("ENGINE_FLEET_CACHE_TTL=%q: got %v want %v", tc.raw, got, tc.want)
		}
	}
}

// A maximum age below the TTL is raised to the TTL instead of silently
// disabling the cache.
func TestFleetCacheMaxAgeBelowTTL(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "5s")
	t.Setenv("ENGINE_FLEET_CACHE_MAX_AGE", "1s")
	s := &Server{}
	c := s.ensureFleetCache()
	if c.ttl != 5*time.Second || c.maxAge != 5*time.Second {
		t.Fatalf("ttl=%v maxAge=%v, want 5s/5s", c.ttl, c.maxAge)
	}
}
