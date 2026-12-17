package supply_test

import (
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
)

func conditionEntry(id string, doc matcher.PredicateDoc) matcher.Entry {
	return matcher.Entry{ID: id, Family: "sql", Rev: 1, Offer: "always", Start: "unattended", When: doc}
}

func clause(dim, op string, value any) matcher.PredicateDoc {
	return matcher.AllOf(matcher.ClauseExpr(matcher.Clause{Dim: dim, Op: op, Value: value}))
}

func collectionInput(t *testing.T, entries []matcher.Entry, providers []supply.ProviderCandidate, observations []supply.Observation, h supply.HostContext) supply.ResolverInput {
	t.Helper()
	return supply.ResolverInput{
		ReleaseID:         "rel-collection",
		Catalog:           testCatalog(t),
		Entries:           entries,
		Providers:         providers,
		Host:              h,
		Observations:      observations,
		Now:               time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC),
		CurrentVocabulary: matcher.VocabularyVersion,
	}
}

// T1: a never-observed catalogued counter with an admitted provider becomes a
// collection requirement instead of an ineligible entry.
func TestCollectionConditionDrivenMissing(t *testing.T) {
	entry := conditionEntry("track", clause("db.engine.version", "gte", "15.0"))
	res, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.State != supply.CollectionCollecting {
		t.Fatalf("collection state = %q, want collecting (%+v)", res.Collection.State, res.Collection)
	}
	if len(res.Collection.Requirements) != 1 {
		t.Fatalf("requirements = %+v, want 1", res.Collection.Requirements)
	}
	requirement := res.Collection.Requirements[0]
	if requirement.ParameterID != "db.engine.version" || requirement.EndpointID != "ep1" ||
		requirement.ProviderRef != "ext.demo.probe@1" || requirement.Reason != supply.CollectionReasonMissing {
		t.Fatalf("requirement = %+v", requirement)
	}
	if len(requirement.Blocks) != 1 || requirement.Blocks[0] != "track" {
		t.Fatalf("blocks = %+v, want [track]", requirement.Blocks)
	}
	if len(res.Collection.Entries) != 1 || res.Collection.Entries[0].EntryID != "track" ||
		res.Collection.Entries[0].Status != supply.CollectionCollecting {
		t.Fatalf("entries = %+v", res.Collection.Entries)
	}
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].Reason != supply.CollectionReasonMissing {
		t.Fatalf("probe requests = %+v", res.ProbePlan.Requests)
	}
	for _, reason := range res.Ineligible {
		if reason.EntryID == "track" {
			t.Fatalf("collecting entry must not be ineligible: %+v", reason)
		}
	}
}

// T2: a fresh observation makes the entry executable and stops the probe.
func TestCollectionFreshObservationPlansEntry(t *testing.T) {
	entry := conditionEntry("track", clause("db.engine.version", "gte", "15.0"))
	obs := supply.Observation{
		HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: time.Date(2026, 11, 12, 11, 30, 0, 0, time.UTC),
		Status: supply.StatusOK, ProviderRef: "ext.demo.probe@1",
	}
	h := host()
	h.Dimensions = map[string]any{"db.engine.version": "16.0.4125.3"}
	in := collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, []supply.Observation{obs}, h)
	in.Steps = []supply.StepContract{{EntryID: "track"}}
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.State != supply.CollectionReady {
		t.Fatalf("collection state = %q, want ready (%+v)", res.Collection.State, res.Collection)
	}
	if res.Collection.Requirements == nil || res.Collection.Entries == nil {
		t.Fatalf("ready collection must expose empty arrays, not nil: %+v", res.Collection)
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("fresh observation must not be re-probed: %+v", res.ProbePlan.Requests)
	}
	if _, ok := res.EligibleEntryIDs["track"]; !ok {
		t.Fatalf("entry must be eligible; reasons = %+v", res.Ineligible)
	}
}

// T3: an unresolved dim without a provider path stays ineligible (matcher
// reason) and never creates a requirement.
func TestCollectionNonCollectableUnknown(t *testing.T) {
	entry := conditionEntry("legacy", clause("windowsVersion", "gte", "10.0"))
	res, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.State != supply.CollectionReady || len(res.Collection.Requirements) != 0 {
		t.Fatalf("collection = %+v, want ready with no requirements", res.Collection)
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("non-collectable dim must not be probed: %+v", res.ProbePlan.Requests)
	}
}

// T4: no admitted provider is an ineligible reason, never collecting, and no
// probe request.
func TestCollectionNoProvider(t *testing.T) {
	entry := conditionEntry("track", clause("db.engine.version", "gte", "15.0"))
	res, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, nil, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.State != supply.CollectionReady || len(res.Collection.Requirements) != 0 {
		t.Fatalf("collection = %+v, want ready with no requirements", res.Collection)
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("no provider must not emit requests: %+v", res.ProbePlan.Requests)
	}
	assertReason(t, res.Ineligible, supply.ReasonNoProvider)
	found := false
	for _, reason := range res.Ineligible {
		if reason.Code == supply.ReasonNoProvider && reason.EntryID == "track" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no-provider reason must name the entry: %+v", res.Ineligible)
	}
}

// T5: stale and error observations remain collecting with the matching reason
// and a retry request.
func TestCollectionStaleAndError(t *testing.T) {
	entry := conditionEntry("track", clause("db.engine.version", "gte", "15.0"))
	cases := []struct {
		name   string
		obs    supply.Observation
		reason string
	}{
		{
			name: "stale",
			obs: supply.Observation{
				HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
				Value: "16.0.4125.3", ObservedAt: time.Date(2026, 11, 12, 9, 0, 0, 0, time.UTC),
				Status: supply.StatusOK, ProviderRef: "ext.demo.probe@1",
			},
			reason: supply.CollectionReasonStale,
		},
		{
			name: "error",
			obs: supply.Observation{
				HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
				ObservedAt: time.Date(2026, 11, 12, 11, 30, 0, 0, time.UTC),
				Status:     supply.StatusError, ProviderRef: "ext.demo.probe@1", ErrorCode: "probe-timeout",
			},
			reason: supply.CollectionReasonError,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, []supply.Observation{tc.obs}, host()))
			if err != nil {
				t.Fatal(err)
			}
			if res.Collection.State != supply.CollectionCollecting {
				t.Fatalf("collection state = %q, want collecting", res.Collection.State)
			}
			if len(res.Collection.Requirements) != 1 || res.Collection.Requirements[0].Reason != tc.reason {
				t.Fatalf("requirements = %+v, want reason %s", res.Collection.Requirements, tc.reason)
			}
			if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].Reason != tc.reason {
				t.Fatalf("probe requests = %+v, want reason %s", res.ProbePlan.Requests, tc.reason)
			}
		})
	}
}

// A release-level predicate on a collectable parameter blocks the release even
// before any entry is planned; the requirement has no entry blocks.
func TestCollectionReleasePredicate(t *testing.T) {
	in := collectionInput(t, nil, []supply.ProviderCandidate{provider()}, nil, host())
	in.ReleasePredicates = []matcher.PredicateDoc{clause("db.engine.version", "gte", "15.0")}
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.State != supply.CollectionCollecting {
		t.Fatalf("collection state = %q, want collecting (%+v)", res.Collection.State, res.Collection)
	}
	if len(res.Collection.Requirements) != 1 || res.Collection.Requirements[0].ParameterID != "db.engine.version" {
		t.Fatalf("requirements = %+v", res.Collection.Requirements)
	}
	if len(res.Collection.Requirements[0].Blocks) != 0 {
		t.Fatalf("release requirement must not claim entry blocks: %+v", res.Collection.Requirements[0])
	}
	if len(res.Collection.Entries) != 0 {
		t.Fatalf("release requirement must not invent collecting entries: %+v", res.Collection.Entries)
	}
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ParameterID != "db.engine.version" {
		t.Fatalf("probe requests = %+v", res.ProbePlan.Requests)
	}
}

// Unknown clauses in a branch that is already false cannot flip the outcome
// and must not become requirements.
func TestCollectionPrunesIrrelevantClauses(t *testing.T) {
	entry := conditionEntry("track", matcher.AnyOf(
		matcher.AllOf(
			matcher.ClauseExpr(matcher.Clause{Dim: "windowsVersion", Op: "eq", Value: "10.0"}),
			matcher.ClauseExpr(matcher.Clause{Dim: "licenseModule", Op: "eq", Value: "legacy"}),
		),
		matcher.ClauseExpr(matcher.Clause{Dim: "db.engine.version", Op: "gte", Value: "15.0"}),
	))
	h := host()
	h.Dimensions = map[string]any{"licenseModule": "current"}
	res, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, nil, h))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Collection.Requirements) != 1 || res.Collection.Requirements[0].ParameterID != "db.engine.version" {
		t.Fatalf("requirements = %+v, want only db.engine.version", res.Collection.Requirements)
	}
}

// An entry with an invalid start/offer/schema stays ineligible with its
// fail-closed reason; collection must not hide it.
func TestCollectionInvalidEntryStaysIneligible(t *testing.T) {
	entry := conditionEntry("track", clause("db.engine.version", "gte", "15.0"))
	entry.Start = "bogus"
	res, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.State != supply.CollectionReady || len(res.Collection.Requirements) != 0 {
		t.Fatalf("invalid entry must not collect: %+v", res.Collection)
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("invalid entry must not emit probe requests: %+v", res.ProbePlan.Requests)
	}
}

// T6: the digest is stable for identical inputs, changes when the requirement
// identity/provider/reason/blocks change, and never feeds execution gating. The
// display-only detail is excluded.
func TestCollectionDigest(t *testing.T) {
	entry := conditionEntry("track", clause("db.engine.version", "gte", "15.0"))
	in := collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, nil, host())
	a, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if a.Collection.Digest == "" || a.Collection.Digest != b.Collection.Digest {
		t.Fatalf("collection digest not stable: %q != %q", a.Collection.Digest, b.Collection.Digest)
	}
	if a.EffectiveLockDigest != b.EffectiveLockDigest || a.ProbePlan.Digest != b.ProbePlan.Digest {
		t.Fatal("collection projection must not change the P14 lock/probe digests")
	}

	// A second blocked entry changes the blocks set, hence the digest.
	second := conditionEntry("track2", clause("db.engine.version", "gte", "15.0"))
	changed, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry, second}, []supply.ProviderCandidate{provider()}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	if changed.Collection.Digest == a.Collection.Digest {
		t.Fatal("digest must change when the requirement set changes")
	}
	if changed.EffectiveLockDigest != a.EffectiveLockDigest {
		t.Fatalf("collection must not enter the supply lock: %s != %s", changed.EffectiveLockDigest, a.EffectiveLockDigest)
	}

	// A stale observation changes the reason, hence the digest.
	stale := supply.Observation{
		HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: time.Date(2026, 11, 12, 9, 0, 0, 0, time.UTC),
		Status: supply.StatusOK, ProviderRef: "ext.demo.probe@1",
	}
	staleRes, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, []supply.Observation{stale}, host()))
	if err != nil {
		t.Fatal(err)
	}
	if staleRes.Collection.Digest == a.Collection.Digest {
		t.Fatal("digest must change when the requirement reason changes")
	}
	if staleRes.EffectiveLockDigest != a.EffectiveLockDigest {
		t.Fatalf("collection must not enter the supply lock: %s != %s", staleRes.EffectiveLockDigest, a.EffectiveLockDigest)
	}
}

// The requirement detail is display-only: a stale age tick or an error-detail
// change must not change the digest, while identity/provider/reason/blocks must.
func TestCollectionDigestIgnoresDetail(t *testing.T) {
	entry := conditionEntry("track", clause("db.engine.version", "gte", "15.0"))
	res, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	base := res.Collection
	if len(base.Requirements) != 1 {
		t.Fatalf("requirements = %+v, want 1", base.Requirements)
	}
	base.Digest = base.ComputeDigest("h1", matcher.VocabularyVersion)

	clone := func() supply.CollectionState {
		copied := base
		copied.Requirements = append([]supply.CollectionRequirement(nil), base.Requirements...)
		for i := range copied.Requirements {
			copied.Requirements[i].Blocks = append([]string(nil), base.Requirements[i].Blocks...)
		}
		return copied
	}

	withDetail := clone()
	withDetail.Requirements[0].Detail = "observed 2h0m3s ago, freshness 5m0s"
	if got := withDetail.ComputeDigest("h1", matcher.VocabularyVersion); got != base.Digest {
		t.Fatalf("detail-only change changed the digest: %s != %s", got, base.Digest)
	}

	withProvider := clone()
	withProvider.Requirements[0].ProviderRef = "ext.other.probe@1"
	if got := withProvider.ComputeDigest("h1", matcher.VocabularyVersion); got == base.Digest {
		t.Fatal("provider change must change the digest")
	}

	withReason := clone()
	withReason.Requirements[0].Reason = supply.CollectionReasonStale
	if got := withReason.ComputeDigest("h1", matcher.VocabularyVersion); got == base.Digest {
		t.Fatal("reason change must change the digest")
	}

	withBlocks := clone()
	withBlocks.Requirements[0].Blocks = []string{"other-entry"}
	if got := withBlocks.ComputeDigest("h1", matcher.VocabularyVersion); got == base.Digest {
		t.Fatal("blocks change must change the digest")
	}

	added := clone()
	added.Requirements = append(added.Requirements, supply.CollectionRequirement{
		ID: "app.counter", ParameterID: "app.config.counter", ProviderRef: "ext.other.probe@1",
		Reason: supply.CollectionReasonMissing,
	})
	if got := added.ComputeDigest("h1", matcher.VocabularyVersion); got == base.Digest {
		t.Fatal("adding a requirement must change the digest")
	}

	removed := clone()
	removed.Requirements = nil
	if got := removed.ComputeDigest("h1", matcher.VocabularyVersion); got == base.Digest {
		t.Fatal("removing every requirement must change the digest")
	}
}

// The vocabulary version is not part of the digest: an Engine vocabulary/build
// bump must not emit a one-time transition per collecting host.
func TestCollectionDigestIgnoresVocabulary(t *testing.T) {
	state := supply.CollectionState{Requirements: []supply.CollectionRequirement{{
		ParameterID: "db.engine.version", EndpointID: "ep1",
		ProviderRef: "ext.demo.probe@1", Reason: supply.CollectionReasonMissing,
	}}}
	state.Normalize("h1", "vocabulary-a")
	first := state.Digest
	state.Normalize("h1", "vocabulary-b")
	if state.Digest != first {
		t.Fatalf("vocabulary change changed the digest: %s != %s", state.Digest, first)
	}
}

// The legacy dbEngineVersion spelling resolves to the canonical catalogued
// parameter for collection purposes.
func TestCollectionLegacyAliasDim(t *testing.T) {
	entry := conditionEntry("track", clause("dbEngineVersion", "gte", "15.0"))
	res, err := supply.Resolve(collectionInput(t, []matcher.Entry{entry}, []supply.ProviderCandidate{provider()}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Collection.Requirements) != 1 || res.Collection.Requirements[0].ParameterID != "db.engine.version" {
		t.Fatalf("requirements = %+v, want db.engine.version", res.Collection.Requirements)
	}
}

// An entry blocked only by executor-contract requirements is collecting too,
// with the same requirement shape.
func TestCollectionExecutorRequirement(t *testing.T) {
	in := input(t, []supply.ProviderCandidate{provider()}, nil, host())
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.State != supply.CollectionCollecting {
		t.Fatalf("collection state = %q, want collecting (%+v)", res.Collection.State, res.Collection)
	}
	if len(res.Collection.Requirements) != 1 || res.Collection.Requirements[0].ParameterID != "db.engine.version" {
		t.Fatalf("requirements = %+v", res.Collection.Requirements)
	}
	if len(res.Collection.Requirements[0].Blocks) != 1 || res.Collection.Requirements[0].Blocks[0] != "track" {
		t.Fatalf("blocks = %+v, want [track]", res.Collection.Requirements[0].Blocks)
	}
}
