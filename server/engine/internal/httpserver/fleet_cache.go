package httpserver

// Fleet snapshot cache (C6b).
//
// /due, GET /hosts/{id}/parameters, /fleet and /fleet/stream used to run the
// whole fleet evaluation (hosts x releases x entries) on every request. The
// cache splits that work in two:
//
//   - the fleet pass (this file) is computed at most once per TTL and release
//     filter, or once per control-plane mutation, and is shared by every
//     request and every FleetView stream;
//   - the per-host pass (hostPlanInputsForState) always reads the current host
//     state, applied set and observations, so an Agent that reports and
//     immediately polls /due sees its own report.
//
// Refreshes are stale-while-revalidate: once a snapshot exists, a request is
// never blocked on a rebuild. Past the TTL the stale snapshot is served
// immediately and exactly one background rebuild runs; the blocking path is
// reserved for a cold cache and for a snapshot that reached the absolute
// maximum age (where a build error is returned, fail-closed).
//
// The cache keeps one small slot per release filter (?releaseId on /fleet and
// /fleet/stream) because the Portal toggles between "whole fleet" and "one
// release" views while /due always reads the whole fleet. A single slot would
// alternate keys and rebuild the whole fleet on every request. Each slot has
// its own single-flight build; a control-plane mutation bumps the global
// generation, which invalidates every slot at once.
//
// A failed build is reported to every reader of the same slot and generation
// for a short window, so a herd that wakes on a failed build does not run one
// build per waiter; the first successful build clears the error.
//
// The fleet pass is matcher-only, exactly like /fleet: the wave pool (who
// competes for the canary/fleetCap slots) and the policy reasons depend on the
// fleet state and the control plane, never on which host asks. Predicate-only
// observation pinning is preserved in the per-host pass, which also
// re-evaluates the requesting host's own release facts against fresh dims, so a
// report is visible on that host's next request. A stale wave pool can
// therefore never execute an unconfirmed plan: P14 planDigest/supplyLockDigest
// remain the execution gate.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

const (
	// fleetCacheTTLDefault bounds how long another host's campaign assignment
	// may lag behind its report. 0 disables the cache (always rebuild).
	fleetCacheTTLDefault = time.Second
	// fleetCacheMaxAgeDefault is the absolute ceiling: a snapshot older than
	// this is never served, whatever the TTL says.
	fleetCacheMaxAgeDefault = 10 * time.Second
	// fleetCacheMaxEntries bounds the number of cached release filters. The
	// Portal uses at most a handful of them (whole fleet plus one release
	// view), so the bound only protects against a client that invents release
	// IDs.
	fleetCacheMaxEntries = 16
	// fleetCacheErrorWindowDefault is how long a failed build is reported to
	// every reader of the same filter and generation, instead of each waiter
	// starting a build of its own.
	fleetCacheErrorWindowDefault = time.Second
	// fleetCacheBuildTimeoutDefault caps one build when maxAge is unset.
	fleetCacheBuildTimeoutDefault = 30 * time.Second
)

const (
	metricFleetCacheHits        = "relando_engine_fleet_cache_hits_total"
	metricFleetCacheMisses      = "relando_engine_fleet_cache_misses_total"
	metricFleetCacheRecomputes  = "relando_engine_fleet_cache_recomputes_total"
	metricFleetCacheStaleServes = "relando_engine_fleet_cache_stale_serves_total"
	metricFleetCacheBuildErrors = "relando_engine_fleet_cache_build_errors_total"
	metricFleetCacheAge         = "relando_engine_fleet_cache_age_seconds"
	metricFleetCacheBuild       = "relando_engine_fleet_cache_build_millis"
)

// Serving catalog sources reported by /parameters and the revision API. The
// active control-plane revision is served as a whole; a missing, unreadable or
// corrupt revision serves the embedded floor as a whole (I4) and never a
// partial merge.
const (
	catalogSourceControlPlane = "control-plane"
	catalogSourceFloor        = "floor"
)

// fleetSnapshot is one immutable fleet pass plus the read-only control-plane
// inputs every request needs. A published snapshot is never mutated.
type fleetSnapshot struct {
	builtAt time.Time
	// generation is the cache generation the pass was built at; a snapshot
	// from an older generation is never served (a mutation landed mid-build).
	generation uint64
	// filter is the release filter key ("" for none) the pass was built with.
	filter   string
	hosts    []store.HostSnapshotRow
	catRows  []store.CatalogRow
	entries  []matcher.Entry
	releases []store.OpenRelease
	packs    []store.EnabledPack
	// catalog is the serving parameter catalog (C5/M2): the active
	// control-plane revision, or the embedded floor as a whole. catalogDigest
	// is its identity and catalogSource is "control-plane" or "floor".
	catalog       *paramcatalog.Catalog
	catalogDigest string
	catalogSource string
	// catalogVocab is the evaluation vocabulary built from catalog. The
	// pre-v3 compatibility fence stays the floor (matcher.VocabularyVersion):
	// only predicate evaluation and publish validation follow the revision.
	catalogVocab *matcher.Vocabulary
	// admission is the read-only admission projection (C5/M4) and
	// providerStates maps supply.ProviderAdmissionKey to the provider edge
	// state. They are loaded once per rebuild, so resolution and the
	// observation ingress name admission reasons without a per-host read.
	admission      *supply.AdmissionView
	providerStates map[string]string
	applied        map[string]map[string]struct{}
	observations   map[string][]supply.Observation
	evals          map[string]hostReleaseEval
	// collection is the read-only collection phase per host (D11). It is
	// projected once per rebuild from the same inputs /due resolves, so a host
	// blocked only by missing/stale/error observations reads `collecting`.
	collection map[string]supply.CollectionState
	// health is the latest Agent health row per host (O5). Read-only: the
	// snapshot never writes; heartbeats arrive on the per-host endpoint.
	health map[string]store.HostHealth
	// releaseLocks holds the persisted release-wide supply lock per open
	// release (rebuilt in memory when /due has not persisted one yet). The
	// collection projection reuses it instead of writing.
	releaseLocks map[string]supply.ReleaseSupplyLock
	// waves is the per-release canary-admitted wave candidate list. The
	// per-host pass re-applies the fleet-wide admission to a host whose own
	// dims changed, so a report is visible on that host's next request.
	waves map[string][]string
	// selections is the per-host release choice and the dims fingerprint it
	// was derived from. The per-host pass keeps a hint only while its fresh
	// dims hash matches, so steady hosts pay one release's facts instead of
	// O(R) per request.
	selections map[string]releaseSelectionHint
	// pacing is the read-only O4 admission projection (day/hour counts, retry
	// rows and active overrides) loaded once per rebuild. nil when the
	// ENGINE_PACING kill switch is off.
	pacing *fleetPacing
}

// servingCatalog returns the catalog the snapshot serves. A snapshot built
// without one (test fixtures that predate M2) falls back to the embedded floor,
// so every read path keeps a total function.
func (snap *fleetSnapshot) servingCatalog() (*paramcatalog.Catalog, error) {
	if snap != nil && snap.catalog != nil {
		return snap.catalog, nil
	}
	return paramcatalog.Load()
}

// servingVocabulary returns the snapshot's evaluation vocabulary. A snapshot
// built without one evaluates against the floor.
func (snap *fleetSnapshot) servingVocabulary() *matcher.Vocabulary {
	if snap != nil && snap.catalogVocab != nil {
		return snap.catalogVocab
	}
	return matcher.DefaultVocabulary()
}

// catalogIdentity returns the serving revision identity and source. A snapshot
// without a catalog reports the embedded floor.
func (snap *fleetSnapshot) catalogIdentity() (revision, source string) {
	if snap != nil && snap.catalog != nil {
		source = snap.catalogSource
		if source == "" {
			source = catalogSourceControlPlane
		}
		return snap.catalogDigest, source
	}
	return paramcatalog.EmbeddedVersion(), catalogSourceFloor
}

// loadServingCatalog reads the catalog the Engine serves: the active
// control-plane revision when one exists and validates, otherwise the embedded
// floor as a whole (I4). It never merges a partial document. A revision the
// store reports as invalid (ErrCatalogRevisionInvalid) or a document that fails
// to parse or build a vocabulary falls back to the floor and is logged; only a
// broken embedded floor is an error.
//
// The floor fallback is evaluated on every fleet-snapshot rebuild (1s TTL by
// default), so the fallback reason is logged once per Server and repeats are
// suppressed: the returned catalog is the floor on every call regardless.
func (s *Server) loadServingCatalog(ctx context.Context) (*paramcatalog.Catalog, string, string, *matcher.Vocabulary, error) {
	floor := func() (*paramcatalog.Catalog, string, string, *matcher.Vocabulary, error) {
		catalog, err := paramcatalog.Load()
		if err != nil {
			return nil, "", "", nil, err
		}
		return catalog, paramcatalog.EmbeddedVersion(), catalogSourceFloor, matcher.DefaultVocabulary(), nil
	}
	if s == nil || s.DB == nil {
		return floor()
	}
	rev, found, err := s.DB.ActiveCatalogRevision(ctx)
	if err != nil {
		s.noteCatalogFloorFallback(fmt.Sprintf("active catalog revision is unusable: %v", err))
		return floor()
	}
	if !found {
		s.noteCatalogFloorFallback("no active catalog revision")
		return floor()
	}
	catalog, err := paramcatalog.Parse(rev.DocumentJSON)
	if err != nil {
		s.noteCatalogFloorFallback(fmt.Sprintf("active catalog revision %s does not parse: %v", rev.Digest, err))
		return floor()
	}
	vocab, err := matcher.NewVocabulary(rev.Digest, catalog.Dims(), catalog.Aliases())
	if err != nil {
		s.noteCatalogFloorFallback(fmt.Sprintf("active catalog revision %s has an invalid vocabulary: %v", rev.Digest, err))
		return floor()
	}
	return catalog, rev.Digest, catalogSourceControlPlane, vocab, nil
}

// noteCatalogFloorFallback reports the first embedded-floor fallback of this
// Server and suppresses later ones. A database that predates the catalog
// revision table would otherwise log on every snapshot rebuild. The caller
// guards a nil Server (loadServingCatalog returns the floor without logging).
func (s *Server) noteCatalogFloorFallback(reason string) {
	s.catalogFloorLog.Do(func() {
		log.Printf("engine: serving the embedded floor %s: %s", paramcatalog.EmbeddedVersion(), reason)
	})
}

// servingSnapshot returns the fleet snapshot that carries the serving catalog.
// A Server without a database (unit tests of the read models) has no snapshot;
// callers fall back to the floor through the nil-safe snapshot accessors.
func (s *Server) servingSnapshot(ctx context.Context) (*fleetSnapshot, error) {
	if s == nil || s.DB == nil {
		return nil, nil
	}
	return s.fleetSnapshotFor(ctx, nil)
}

// fleetCacheEntry is one release-filter slot: the published snapshot, the
// single-flight build channel and the last failure. An entry that is building
// is never evicted, so its build always completes against the slot it started
// in.
type fleetCacheEntry struct {
	snap     *fleetSnapshot
	building chan struct{}
	lastErr  error
	failedAt time.Time
	// errGeneration is the cache generation the failed build read; a later
	// control-plane mutation makes the recorded error stale.
	errGeneration uint64
	// usedSeq is the cache access counter at the last read of this slot. It
	// orders the LRU eviction without relying on the wall clock.
	usedSeq uint64
}

// fleetCache holds the cached fleet passes, one slot per release filter.
// Concurrent misses on the same slot are single-flighted through building:
// exactly one builder runs per slot and the waiters re-check the published
// snapshot when it closes. A control-plane mutation bumps the global
// generation, which invalidates every slot at once.
type fleetCache struct {
	initOnce sync.Once

	mu          sync.Mutex
	entries     map[string]*fleetCacheEntry
	generation  uint64
	accessSeq   uint64
	ttl         time.Duration
	maxAge      time.Duration
	errorWindow time.Duration
	lastErr     error
	lastBuild   time.Duration

	// build is the snapshot builder. nil means the DB-backed
	// buildFleetSnapshot; tests use it to pin the TTL/single-flight/error
	// contract without a database.
	build func(context.Context, *uuid.UUID) (*fleetSnapshot, error)
}

// ensureFleetCache lazily initialises the cache so tests that construct
// &Server{DB: db} keep working. The environment is parsed once per Server.
func (s *Server) ensureFleetCache() *fleetCache {
	c := &s.fleetCache
	c.initOnce.Do(func() {
		c.ttl = fleetCacheDuration("ENGINE_FLEET_CACHE_TTL", fleetCacheTTLDefault)
		c.maxAge = fleetCacheDuration("ENGINE_FLEET_CACHE_MAX_AGE", fleetCacheMaxAgeDefault)
		c.errorWindow = fleetCacheErrorWindowDefault
		if c.maxAge < c.ttl {
			log.Printf("engine: ENGINE_FLEET_CACHE_MAX_AGE=%s is below ENGINE_FLEET_CACHE_TTL=%s; raising the maximum age to the TTL",
				c.maxAge, c.ttl)
			c.maxAge = c.ttl
		}
	})
	return c
}

// fleetCacheDuration parses a cache duration. A bare integer means seconds so
// the lab can use ENGINE_FLEET_CACHE_TTL=0; unparsable values fall back to the
// default and are logged.
func fleetCacheDuration(key string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	if d, err := time.ParseDuration(raw); err == nil && d >= 0 {
		return d
	}
	if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	log.Printf("engine: %s=%q is not a duration (want e.g. 1s or 2); using %s", key, raw, def)
	return def
}

// fleetCacheAge is time.Since(t) clamped at zero: a backwards clock jump must
// not make a snapshot look expired, and the clamp keeps the freshness checks
// monotonic across a forward jump as well.
func fleetCacheAge(t time.Time) time.Duration {
	age := time.Since(t)
	if age < 0 {
		return 0
	}
	return age
}

// freshLocked reports whether the snapshot may be served without a refresh.
// TTL 0 disables the cache (every read rebuilds synchronously); maxAge is an
// absolute ceiling even if the TTL is configured higher.
func (c *fleetCache) freshLocked(snap *fleetSnapshot) bool {
	if c.ttl <= 0 {
		return false
	}
	age := fleetCacheAge(snap.builtAt)
	return age < c.ttl && age < c.maxAge
}

// staleLocked reports whether the snapshot may be served while a background
// refresh runs: past the TTL but still inside the absolute maximum age.
func (c *fleetCache) staleLocked(snap *fleetSnapshot) bool {
	if c.ttl <= 0 {
		return false
	}
	age := fleetCacheAge(snap.builtAt)
	return age >= c.ttl && age < c.maxAge
}

// entryLocked returns the cache slot for key, creating it when absent. When the
// cache is full the least recently used slot that is not building is evicted;
// if every slot is building, the caller gets an uncached entry so the build
// still runs and its result is returned without being stored.
func (c *fleetCache) entryLocked(key string) *fleetCacheEntry {
	if c.entries == nil {
		c.entries = make(map[string]*fleetCacheEntry, fleetCacheMaxEntries)
	}
	c.accessSeq++
	if e, ok := c.entries[key]; ok {
		e.usedSeq = c.accessSeq
		return e
	}
	if len(c.entries) >= fleetCacheMaxEntries {
		var victimKey string
		var victimSeq uint64
		for k, e := range c.entries {
			if e.building != nil {
				continue
			}
			if victimKey == "" || e.usedSeq < victimSeq {
				victimKey, victimSeq = k, e.usedSeq
			}
		}
		if victimKey == "" {
			return &fleetCacheEntry{usedSeq: c.accessSeq}
		}
		delete(c.entries, victimKey)
	}
	e := &fleetCacheEntry{usedSeq: c.accessSeq}
	c.entries[key] = e
	return e
}

// recentErrorLocked returns the entry's last build error while it is still
// inside the fan-out window and no control-plane mutation intervened. Every
// waiter that wakes from a failed build gets the same error instead of starting
// a build of its own.
func (c *fleetCache) recentErrorLocked(e *fleetCacheEntry) error {
	if e.lastErr == nil || c.errorWindow <= 0 {
		return nil
	}
	if e.errGeneration != c.generation {
		return nil
	}
	if fleetCacheAge(e.failedAt) >= c.errorWindow {
		return nil
	}
	return e.lastErr
}

// buildTimeoutLocked caps one build. A build is detached from the request
// context (a client disconnect must not cancel a pass shared by the whole
// fleet), so the absolute maximum age is the natural ceiling.
func (c *fleetCache) buildTimeoutLocked() time.Duration {
	if c.maxAge > 0 {
		return c.maxAge
	}
	return fleetCacheBuildTimeoutDefault
}

// fleetSnapshotFor returns the cached fleet pass for filter.
//
// Once a snapshot exists for the filter and generation, the caller never blocks
// on a refresh: a fresh snapshot is returned directly, and a snapshot past the
// TTL is returned immediately while exactly one background rebuild runs
// (stale-while-revalidate). Only a cold slot or a snapshot at the absolute
// maximum age blocks on a rebuild; a build error there is returned to the
// caller and never masked by the expired snapshot (fail-closed).
func (s *Server) fleetSnapshotFor(ctx context.Context, filter *uuid.UUID) (*fleetSnapshot, error) {
	c := s.ensureFleetCache()
	key := ""
	if filter != nil {
		key = filter.String()
	}
	blocked := false
	for {
		c.mu.Lock()
		entry := c.entryLocked(key)
		if snap := entry.snap; snap != nil && snap.generation == c.generation {
			if c.freshLocked(snap) {
				c.mu.Unlock()
				s.incFleetCache(metricFleetCacheHits)
				s.observeFleetCacheAge(snap)
				return snap, nil
			}
			if c.staleLocked(snap) {
				s.startBackgroundRebuildLocked(ctx, entry, key, filter)
				c.mu.Unlock()
				s.incFleetCache(metricFleetCacheStaleServes)
				s.observeFleetCacheAge(snap)
				return snap, nil
			}
		}
		if !blocked {
			blocked = true
			s.incFleetCache(metricFleetCacheMisses)
		}
		if entry.building != nil {
			wait := entry.building
			c.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if err := c.recentErrorLocked(entry); err != nil {
			// The slot has no servable snapshot and a build for this
			// generation just failed: fail closed with the same error for every
			// reader instead of starting a build per waiter.
			entry.snap = nil
			c.mu.Unlock()
			return nil, err
		}
		build := c.build
		if build == nil {
			build = s.buildFleetSnapshot
		}
		attempt := fleetBuildAttempt{
			ctx:        ctx,
			entry:      entry,
			key:        key,
			generation: c.generation,
			done:       make(chan struct{}),
			build:      build,
			filter:     filter,
			timeout:    c.buildTimeoutLocked(),
		}
		entry.building = attempt.done
		c.mu.Unlock()

		snap, err := s.runFleetBuildAttempt(attempt)
		if err != nil {
			return nil, err
		}
		if snap != nil {
			s.observeFleetCacheAge(snap)
			return snap, nil
		}
		// The pass was discarded because a control-plane mutation landed while
		// it was reading: rebuild against the current generation.
	}
}

// startBackgroundRebuildLocked starts the single-flight background refresh for
// one slot when none is running. The caller holds c.mu, so a concurrent stale
// read cannot start a second build. The build is detached from the request
// context by the attempt: a client disconnect must not cancel a pass shared by
// the whole fleet.
func (s *Server) startBackgroundRebuildLocked(ctx context.Context, entry *fleetCacheEntry, key string, filter *uuid.UUID) {
	c := s.ensureFleetCache()
	if entry.building != nil {
		return
	}
	build := c.build
	if build == nil {
		build = s.buildFleetSnapshot
	}
	done := make(chan struct{})
	entry.building = done
	attempt := fleetBuildAttempt{
		ctx:        ctx,
		entry:      entry,
		key:        key,
		generation: c.generation,
		done:       done,
		build:      build,
		filter:     filter,
		timeout:    c.buildTimeoutLocked(),
		background: true,
	}
	go func() { _, _ = s.runFleetBuildAttempt(attempt) }()
}

// fleetBuildAttempt is one in-flight build for one cache slot. The blocking
// path runs it on the request goroutine, the stale path on a background
// goroutine; both share the same completion contract.
type fleetBuildAttempt struct {
	ctx        context.Context
	entry      *fleetCacheEntry
	key        string
	generation uint64
	done       chan struct{}
	build      func(context.Context, *uuid.UUID) (*fleetSnapshot, error)
	filter     *uuid.UUID
	timeout    time.Duration
	// background keeps the previous snapshot when the build fails, so stale
	// reads continue until maxAge. The blocking path fails closed instead.
	background bool
}

// errFleetBuildNoSnapshot turns a builder that returns nothing into a build
// error instead of a nil dereference at publish time.
var errFleetBuildNoSnapshot = errors.New("fleet snapshot build returned no snapshot")

// runFleetBuildAttempt runs one attempt and publishes its result. The build is
// detached from the caller's cancellation and capped by the attempt timeout, so
// a client disconnect cannot cancel a pass shared by the whole fleet. The
// single-flight slot is released and the done channel closed by a defer, so a
// panic or an error can never wedge the slot.
func (s *Server) runFleetBuildAttempt(a fleetBuildAttempt) (snap *fleetSnapshot, err error) {
	buildCtx, cancel := context.WithTimeout(context.WithoutCancel(a.ctx), a.timeout)
	defer cancel()

	started := time.Now()
	var buildErr error
	defer func() {
		if r := recover(); r != nil {
			snap, buildErr = nil, fmt.Errorf("fleet snapshot build panicked: %v", r)
		}
		if buildErr == nil && snap == nil {
			buildErr = errFleetBuildNoSnapshot
		}
		snap = s.completeFleetBuild(a, time.Since(started), snap, buildErr)
		err = buildErr
	}()

	s.incFleetCache(metricFleetCacheRecomputes)
	snap, buildErr = runFleetBuild(a.build, buildCtx, a.filter)
	return snap, buildErr
}

// completeFleetBuild records one attempt's outcome. It always releases the
// single-flight slot and closes the done channel exactly once, stamps the
// snapshot when it is published (so the TTL is not shortened by the build
// itself), and records a failure for the per-slot error fan-out window.
func (s *Server) completeFleetBuild(a fleetBuildAttempt, elapsed time.Duration, snap *fleetSnapshot, buildErr error) *fleetSnapshot {
	c := s.ensureFleetCache()
	c.mu.Lock()
	a.entry.building = nil
	close(a.done)
	c.lastBuild = elapsed

	if buildErr != nil {
		if errors.Is(buildErr, context.Canceled) {
			// A cancelled build is not a fleet failure: the build is detached
			// from the request context, so this only happens when the store
			// itself gives up. Keep whatever is published and retry later.
			c.mu.Unlock()
			s.setFleetCacheBuildMillis(elapsed)
			return nil
		}
		c.lastErr = buildErr
		a.entry.lastErr = buildErr
		a.entry.failedAt = time.Now()
		a.entry.errGeneration = a.generation
		if !a.background {
			// Fail closed: the blocking path only builds when nothing servable
			// is published, so the previous snapshot must not be served as if
			// it were current.
			a.entry.snap = nil
		}
		c.mu.Unlock()
		s.incFleetCache(metricFleetCacheBuildErrors)
		s.setFleetCacheBuildMillis(elapsed)
		return nil
	}

	c.lastErr = nil
	if c.generation != a.generation {
		// A control-plane mutation landed while this pass was reading: the
		// result may predate it, so it must not be published.
		c.mu.Unlock()
		s.setFleetCacheBuildMillis(elapsed)
		return nil
	}
	if c.entries[a.key] != a.entry {
		// Every slot was building, so this entry was not cached: return the
		// pass to this caller without publishing it.
		c.mu.Unlock()
		s.setFleetCacheBuildMillis(elapsed)
		return snap
	}
	snap.builtAt = time.Now()
	snap.generation = a.generation
	a.entry.snap = snap
	a.entry.lastErr = nil
	a.entry.failedAt = time.Time{}
	a.entry.errGeneration = 0
	c.mu.Unlock()
	s.setFleetCacheBuildMillis(elapsed)
	return snap
}

// fleetSnapshotPeek returns the currently published default-filter fleet pass
// without building, refreshing, or publishing one. It is for additive per-host
// writers (the O3 report projection) that must not make a cold Engine publish a
// pass while other hosts are still registering: a pass built before a host
// exists omits it from /fleet until the TTL. A snapshot past its absolute
// maximum age is not returned (fail closed); the next /due rebuilds it.
func (s *Server) fleetSnapshotPeek() *fleetSnapshot {
	if s == nil {
		return nil
	}
	c := s.ensureFleetCache()
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.entries[""]
	if entry == nil || entry.snap == nil || entry.snap.generation != c.generation {
		return nil
	}
	if !c.freshLocked(entry.snap) && !c.staleLocked(entry.snap) {
		return nil
	}
	return entry.snap
}

// fleetSnapshotForHost returns the fleet pass for a host read.
//
// A host registered after the snapshot was built does not invalidate the cache:
// the per-host pass recomputes the host's own facts from snap.waves and adds it
// through wavePoolWithHost, so its first /due still receives a campaign. The
// other hosts' wave pool catches up within the TTL, and a fleetCap wave may
// briefly admit one extra host; that is cheaper than rebuilding the whole fleet
// once per host that comes online.
func (s *Server) fleetSnapshotForHost(ctx context.Context, hostID string) (*fleetSnapshot, error) {
	return s.fleetSnapshotFor(ctx, nil)
}

// invalidateFleetCache drops every cached fleet pass after a control-plane
// mutation. The generation bump makes an in-flight build publish nothing, so a
// request that started before the mutation can never observe its result as
// current. A spurious rebuild is always safe.
func (s *Server) invalidateFleetCache() {
	if s == nil {
		return
	}
	c := s.ensureFleetCache()
	c.mu.Lock()
	c.generation++
	for _, entry := range c.entries {
		entry.snap = nil
		entry.lastErr = nil
		entry.failedAt = time.Time{}
		entry.errGeneration = 0
	}
	c.mu.Unlock()
}

// buildFleetSnapshot reads the fleet and the control plane once and runs the
// matcher-only fleet pass. Host state and observation writes are covered by the
// TTL and by the per-host pass, which re-evaluates the host's own release facts,
// so they do not invalidate the cache. builtAt is stamped when the cache
// publishes the pass, not when the read starts, so the build time does not
// shorten the TTL.
func (s *Server) buildFleetSnapshot(ctx context.Context, filter *uuid.UUID) (*fleetSnapshot, error) {
	catalog, catalogDigest, catalogSource, catalogVocab, err := s.loadServingCatalog(ctx)
	if err != nil {
		return nil, err
	}
	// The admission projection is part of the control plane the snapshot
	// serves (C5/M4 decision 10). A missing admission table is a real error:
	// serving the catalog without its projection would fail open.
	projection, err := s.DB.AdmissionProjection(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := s.DB.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	s.noteFleetEval(len(hosts))
	catRows, err := s.DB.ListCatalog(ctx, "")
	if err != nil {
		return nil, err
	}
	entries, err := store.EntriesAsMatcher(store.LatestActiveCatalog(catRows))
	if err != nil {
		return nil, err
	}
	releases, err := s.DB.ListOpenReleases(ctx)
	if err != nil {
		return nil, err
	}
	releases = filterOpenReleases(releases, filter)
	applied, err := s.DB.ListAppliedEntriesByHost(ctx)
	if err != nil {
		return nil, err
	}
	observations, err := s.DB.ListAllParameterObservations(ctx)
	if err != nil {
		return nil, err
	}
	packs, err := s.DB.ListEnabledPacks(ctx)
	if err != nil {
		return nil, err
	}
	// The fleet pass applies the same provider-filtered observation overlay as
	// the per-host pass. That keeps the fleet plan identical to /due in the
	// predicate-only pinning case and makes the per-host selection hint
	// (dimsHash) comparable without an O(R) walk on every request.
	allowedByHost := make(map[string]map[string]supply.ProviderIdentity, len(hosts))
	_, providers := supplyContracts(packs, projection.Providers)
	for _, h := range hosts {
		allowed, err := hostObservationFilterWithProviders(h.State, providers, catalog)
		if err != nil {
			return nil, err
		}
		allowedByHost[h.HostID] = allowed
	}
	// O4 pacing is a read-only projection loaded once per rebuild. The pure
	// pacer takes the captured instant; the build never calls time.Now again.
	pacingByRelease, err := s.loadFleetPacing(ctx, releases, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	pass, err := evaluateReleasesAcrossFleetWithPacing(hosts, entries, releases, applied, observations, allowedByHost, catalogVocab, pacingByRelease)
	if err != nil {
		return nil, err
	}
	health, err := s.DB.ListHostHealth(ctx)
	if err != nil {
		return nil, err
	}
	key := ""
	if filter != nil {
		key = filter.String()
	}
	snap := &fleetSnapshot{
		filter:         key,
		hosts:          hosts,
		catRows:        catRows,
		entries:        entries,
		releases:       releases,
		packs:          packs,
		catalog:        catalog,
		catalogDigest:  catalogDigest,
		catalogSource:  catalogSource,
		catalogVocab:   catalogVocab,
		admission:      projection.View(),
		providerStates: projection.Providers,
		applied:        applied,
		observations:   observations,
		evals:          pass.evals,
		waves:          pass.waves,
		selections:     pass.selections,
		health:         health,
		pacing:         pacingByRelease,
	}
	releaseLocks, err := s.loadReleaseSupplyLocks(ctx, snap)
	if err != nil {
		return nil, err
	}
	snap.releaseLocks = releaseLocks
	if err := s.buildFleetCollection(snap); err != nil {
		return nil, err
	}
	return snap, nil
}

// loadReleaseSupplyLocks reads the persisted release-wide supply lock for every
// open release in the snapshot. A release whose lock /due has not persisted yet
// gets the same in-memory lock the read model builds (persist=false); the
// snapshot build never writes.
func (s *Server) loadReleaseSupplyLocks(ctx context.Context, snap *fleetSnapshot) (map[string]supply.ReleaseSupplyLock, error) {
	if snap == nil || len(snap.releases) == 0 {
		return nil, nil
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		return nil, err
	}
	contracts, providers := supplyContracts(snap.packs, snap.providerStates)
	locks := make(map[string]supply.ReleaseSupplyLock, len(snap.releases))
	for _, release := range snap.releases {
		lock, found, err := s.DB.GetReleaseSupplyLock(ctx, release.ReleaseID)
		if err != nil {
			return nil, err
		}
		if !found {
			built, _ := supply.BuildReleaseLock(release.ReleaseID, catalog, releaseSteps(release.ReleaseID, snap.releases, snap.catRows), contracts, providers)
			lock = built
		}
		locks[release.ReleaseID] = lock
	}
	return locks, nil
}

// filterOpenReleases keeps only the requested release when a filter is set.
func filterOpenReleases(releases []store.OpenRelease, filter *uuid.UUID) []store.OpenRelease {
	if filter == nil {
		return releases
	}
	filtered := make([]store.OpenRelease, 0, 1)
	for _, rel := range releases {
		if rel.ReleaseID == filter.String() {
			filtered = append(filtered, rel)
		}
	}
	return filtered
}

// hasObservedState reports whether a host has reported an ObservedState. The
// fleet pass treats such a host as missing and plans nothing for it.
func hasObservedState(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed != "" && trimmed != "null" && trimmed != "{}"
}

// finalizeHostPlan assembles one host's plan from its dims and campaign
// assignment. The fleet pass and the per-host pass share it so the plan,
// digest and ineligible reasons are structurally identical in both.
func finalizeHostPlan(
	vocab *matcher.Vocabulary,
	dims matcher.DimMap,
	entries []matcher.Entry,
	campaign []string,
	unmetPredReason string,
	policyReason string,
	blockedIneligible *matcher.Ineligible,
) matcher.PlanResult {
	plan, err := matcher.BuildPlanVocab(vocab, dims, entries, campaign)
	if err != nil {
		plan = matcher.PlanResult{
			Ineligible: []matcher.Ineligible{{Reason: "matcher error: " + err.Error()}},
		}
	}
	if unmetPredReason != "" && len(plan.Steps) == 0 {
		plan.Ineligible = append(plan.Ineligible, matcher.Ineligible{Reason: unmetPredReason})
	}
	if policyReason != "" && len(plan.Steps) == 0 && len(plan.Ineligible) == 0 {
		plan.Ineligible = append(plan.Ineligible, matcher.Ineligible{
			Reason: "release policy: " + policyReason,
		})
	}
	if blockedIneligible != nil {
		already := false
		for _, inel := range plan.Ineligible {
			if inel == *blockedIneligible {
				already = true
				break
			}
		}
		if !already {
			plan.Ineligible = append(plan.Ineligible, *blockedIneligible)
		}
	}
	return plan
}

// errReleaseOverrideNotFound is the fail-closed answer to an explicit
// `?release=` selector that names no open release: the Engine never silently
// falls back to the per-host selection.
var errReleaseOverrideNotFound = errors.New("release override is not an open release")

// hostCampaign is one host's campaign assignment, recomputed from its fresh
// dims and the snapshot's fleet-wide wave candidates.
type hostCampaign struct {
	releaseID       string
	entries         []string
	policyReason    string
	unmetPredReason string
	blocked         *matcher.Ineligible
	// releaseEntryIDs is the selected release's campaign (independent of the
	// admission decision); Fleet uses it to keep a failure visible under a
	// policy gate.
	releaseEntryIDs []string
	// overrideKind/Reason/ExpiresAt expose an applied operator override (O4).
	// An admitted override leaves policyReason empty.
	overrideKind      string
	overrideReason    string
	overrideExpiresAt *time.Time
	// walked is true when the per-host pass could not reuse the snapshot
	// selection hint and had to evaluate every open release (O(R)).
	walked bool
}

// hostPlanInputs is the current per-host read model: the plan plus the dims,
// observations and state the supply resolver needs. The state document may be
// supplied by the caller (hostPlanInputsForState) or read here.
type hostPlanInputs struct {
	stateRaw     json.RawMessage
	observations []supply.Observation
	applied      map[string]struct{}
	allowed      map[string]supply.ProviderIdentity
	dims         matcher.DimMap
	// releaseID is the selected release ("" for a host without ObservedState
	// or a fleet with no open release). The supply resolver scopes the release
	// lock, predicates and collection candidates to it.
	releaseID string
	campaign  []string
	plan      matcher.PlanResult
	// policyReason is the release policy limit that kept the host out of the
	// campaign (canary, fleetCap, pacing, backoff, retry-exhausted; "" when no
	// limit applies). The O7 notification transition needs the exact reason:
	// only retry-exhausted is an operator alert.
	policyReason string
	// releaseEntryIDs is the selected release's campaign before admission; the
	// report projection needs it to classify a failure under a policy gate.
	releaseEntryIDs []string
}

// hostPlanFromSnapshot returns one host's plan from the cached fleet pass and
// the current host inputs. This is the plan-only entry point; the HTTP read
// paths use hostPlanInputsForState because they also need the same dims and
// observations for supply resolution.
func (s *Server) hostPlanFromSnapshot(ctx context.Context, hostID string, snap *fleetSnapshot) (matcher.PlanResult, error) {
	in, err := s.hostPlanInputsFromSnapshot(ctx, hostID, snap)
	if err != nil {
		return matcher.PlanResult{}, err
	}
	return in.plan, nil
}

// hostPlanInputsFromSnapshot reads the current per-host inputs and assembles the
// plan from the host's fresh release facts and the snapshot's wave candidates.
func (s *Server) hostPlanInputsFromSnapshot(ctx context.Context, hostID string, snap *fleetSnapshot) (hostPlanInputs, error) {
	stateRaw, err := s.DB.GetHostState(ctx, hostID)
	if err != nil {
		return hostPlanInputs{}, err
	}
	return s.hostPlanInputsForState(ctx, hostID, stateRaw, snap)
}

// hostPlanInputsForState is hostPlanInputsFromSnapshot with the state document
// already read by the caller. The HTTP read paths use hostPlanInputsForDue
// with a single LoadHostDueInputs read instead.
func (s *Server) hostPlanInputsForState(ctx context.Context, hostID string, stateRaw json.RawMessage, snap *fleetSnapshot) (hostPlanInputs, error) {
	observations, err := s.DB.ListParameterObservations(ctx, hostID)
	if err != nil {
		return hostPlanInputs{}, err
	}
	applied, err := s.DB.ListAppliedEntriesForHost(ctx, hostID)
	if err != nil {
		return hostPlanInputs{}, err
	}
	return s.hostPlanInputsForDue(ctx, hostID, store.HostDueInputs{
		State:        stateRaw,
		Observations: observations,
		Applied:      applied,
	}, snap, nil)
}

// hostCampaignFromSnapshot recomputes one host's campaign assignment from its
// fresh dims and the snapshot's per-release wave candidates. The selection is
// the deterministic per-host release queue: an explicit override wins when it
// names an open release, otherwise the snapshot hint is kept while the host's
// fresh dims hash still matches (one release's facts), and only a host whose
// inputs changed walks the ordered release list. The wave pool (who competes for
// a release's canary/fleetCap slots) is per release and cached; the host's own
// release predicates, needed steps and applied set are fresh, so a report that
// changes them is visible on that host's next request.
func hostCampaignFromSnapshot(
	dims matcher.DimMap,
	applied map[string]struct{},
	entries []matcher.Entry,
	releases []store.OpenRelease,
	waves map[string][]string,
	hostID string,
	override *uuid.UUID,
	hint releaseSelectionHint,
	vocab *matcher.Vocabulary,
	admission func(releaseID string) (*pacing.Input, error),
) (hostCampaign, error) {
	if len(releases) == 0 {
		return hostCampaign{entries: []string{}}, nil
	}

	idx := -1
	walked := false
	var facts hostReleaseFacts
	var pol policy.ReleasePolicy
	switch {
	case override != nil:
		idx = indexOfRelease(releases, override.String())
		if idx < 0 {
			return hostCampaign{}, errReleaseOverrideNotFound
		}
	case hint.releaseID != "" && hint.dimsHash != "" && hint.dimsHash == dimsHash(dims):
		// The fleet pass selected this release for these exact inputs.
		idx = indexOfRelease(releases, hint.releaseID)
	}
	if idx >= 0 {
		var err error
		facts, pol, err = hostReleaseFactsAndPolicy(dims, applied, entries, releases[idx], hostID, vocab)
		if err != nil {
			return hostCampaign{}, err
		}
	} else {
		// The host's inputs changed (or there is no hint): walk the ordered
		// release list once and apply the same rule as the fleet pass.
		walk := make([]hostReleaseFacts, len(releases))
		for ri := range releases {
			f, _, err := hostReleaseFactsAndPolicy(dims, applied, entries, releases[ri], hostID, vocab)
			if err != nil {
				return hostCampaign{}, err
			}
			walk[ri] = f
		}
		idx = selectReleaseIndex(walk)
		if idx < 0 {
			return hostCampaign{entries: []string{}}, nil
		}
		// Reuse the walk's facts: re-evaluating the selected release would pay
		// two more BuildPlan calls for nothing.
		facts = walk[idx]
		var err error
		pol, err = policy.ParseReleasePolicy(releases[idx].Policy)
		if err != nil {
			return hostCampaign{}, err
		}
		walked = true
	}

	rel := releases[idx]
	out := hostCampaign{releaseID: rel.ReleaseID, releaseEntryIDs: append([]string{}, rel.EntryIDs...), walked: walked}
	if !facts.predsOK {
		out.unmetPredReason = facts.predReason
	}
	if facts.blocked != nil {
		out.blocked = facts.blocked
	}
	capAdmitted := true
	if pol.FleetCap > 0 {
		pool := wavePoolWithHost(waves[rel.ReleaseID], hostID, facts.inWavePool())
		allowed := policy.ApplyFleetCap(policy.OrderHostsForRelease(rel.ReleaseID, pool), pol.FleetCap)
		_, capAdmitted = allowed[hostID]
	}
	var pacingInput *pacing.Input
	if admission != nil {
		loaded, err := admission(rel.ReleaseID)
		if err != nil {
			return hostCampaign{}, err
		}
		pacingInput = loaded
	}
	campaign, policyReason, admitted := releaseCampaign(facts, rel, facts.inCanary, capAdmitted, pacingInput)
	out.entries = campaign
	out.policyReason = policyReason
	if admitted != nil {
		out.overrideKind = admitted.Kind
		out.overrideReason = admitted.Reason
		out.overrideExpiresAt = admitted.ExpiresAt
	}
	if out.entries == nil {
		out.entries = []string{}
	}
	return out, nil
}

// hostReleaseFactsAndPolicy evaluates one release for one host and returns its
// parsed policy. The fleet pass and the per-host pass share it so both agree on
// selection and campaign membership.
func hostReleaseFactsAndPolicy(
	dims matcher.DimMap,
	applied map[string]struct{},
	entries []matcher.Entry,
	rel store.OpenRelease,
	hostID string,
	vocab *matcher.Vocabulary,
) (hostReleaseFacts, policy.ReleasePolicy, error) {
	pol, err := policy.ParseReleasePolicy(rel.Policy)
	if err != nil {
		return hostReleaseFacts{}, policy.ReleasePolicy{}, err
	}
	facts, err := hostReleaseFactsFor(dims, entries, rel, releaseEntrySet(rel), pol, applied, hostID, vocab)
	if err != nil {
		return hostReleaseFacts{}, policy.ReleasePolicy{}, err
	}
	return facts, pol, nil
}

// wavePoolWithHost applies the host's fresh wave membership to the cached
// candidate list before the fleet cap is re-applied.
func wavePoolWithHost(cached []string, hostID string, inPool bool) []string {
	out := make([]string, 0, len(cached)+1)
	for _, id := range cached {
		if id == hostID {
			continue
		}
		out = append(out, id)
	}
	if inPool {
		out = append(out, hostID)
	}
	return out
}

// runFleetBuild runs one build and turns a panic into an error: a background
// build has no request goroutine to recover it, and it must not crash the
// Engine or leave the single-flight channel closed forever.
func runFleetBuild(
	build func(context.Context, *uuid.UUID) (*fleetSnapshot, error),
	ctx context.Context,
	filter *uuid.UUID,
) (snap *fleetSnapshot, err error) {
	defer func() {
		if r := recover(); r != nil {
			snap = nil
			err = fmt.Errorf("fleet snapshot build panicked: %v", r)
		}
	}()
	return build(ctx, filter)
}

// refreshFleetCacheGauges publishes the cache age and last build time. It runs
// at scrape time so the gauges do not need a background loop. The age is the
// oldest published pass across every release filter: that is the worst-case
// staleness a reader can observe.
func (s *Server) refreshFleetCacheGauges() {
	if s == nil || s.Metrics == nil {
		return
	}
	c := s.ensureFleetCache()
	c.mu.Lock()
	oldest := time.Time{}
	for _, entry := range c.entries {
		if entry.snap == nil {
			continue
		}
		if oldest.IsZero() || entry.snap.builtAt.Before(oldest) {
			oldest = entry.snap.builtAt
		}
	}
	lastBuild := c.lastBuild
	c.mu.Unlock()
	age := 0.0
	if !oldest.IsZero() {
		age = fleetCacheAge(oldest).Seconds()
	}
	s.Metrics.SetGaugeFloat(metricFleetCacheAge, age)
	s.Metrics.SetGauge(metricFleetCacheBuild, lastBuild.Milliseconds())
}

func (s *Server) incFleetCache(name string) {
	if s == nil || s.Metrics == nil {
		return
	}
	s.Metrics.Inc(name)
}

func (s *Server) observeFleetCacheAge(snap *fleetSnapshot) {
	if s == nil || s.Metrics == nil || snap == nil {
		return
	}
	s.Metrics.SetGaugeFloat(metricFleetCacheAge, fleetCacheAge(snap.builtAt).Seconds())
}

func (s *Server) setFleetCacheBuildMillis(d time.Duration) {
	if s == nil || s.Metrics == nil {
		return
	}
	s.Metrics.SetGauge(metricFleetCacheBuild, d.Milliseconds())
}
