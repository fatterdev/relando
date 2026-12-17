package supply_test

import (
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

// multiVersionCatalog is a synthetic catalog with a deprecated x.param v1
// (replacedBy 2) and an active v2. Both are host-scoped observed parameters, so
// the admission tests do not need endpoints.
func multiVersionCatalog(t *testing.T) *paramcatalog.Catalog {
	t.Helper()
	return parseTestCatalog(t, `{
	  "schemaVersion": 1,
	  "parameters": [
	    {"id":"x.param","displayName":"X","description":"test","schemaVersion":1,"type":"string","scope":"host","cardinality":"one","kind":"observed","sensitivity":"internal","owner":"seat:catalog-owner","freshness":"1h","lifecycle":"deprecated","replacedBy":2,"writeAuthority":"probe-only"},
	    {"id":"x.param","displayName":"X","description":"test","schemaVersion":2,"type":"string","scope":"host","cardinality":"one","kind":"observed","sensitivity":"internal","owner":"seat:catalog-owner","freshness":"1h","lifecycle":"active","writeAuthority":"probe-only"}
	  ],
	  "legacyDims": []
	}`)
}

// deprecatedActiveCatalog models a projection that lags the document: x.param v1
// is still the active document version while admission already says deprecated.
func deprecatedActiveCatalog(t *testing.T) *paramcatalog.Catalog {
	t.Helper()
	return parseTestCatalog(t, `{
	  "schemaVersion": 1,
	  "parameters": [
	    {"id":"x.param","displayName":"X","description":"test","schemaVersion":1,"type":"string","scope":"host","cardinality":"one","kind":"observed","sensitivity":"internal","owner":"seat:catalog-owner","freshness":"1h","lifecycle":"active","writeAuthority":"probe-only"}
	  ],
	  "legacyDims": []
	}`)
}

func parseTestCatalog(t *testing.T, doc string) *paramcatalog.Catalog {
	t.Helper()
	catalog, err := paramcatalog.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("parse test catalog: %v", err)
	}
	return catalog
}

func xProvider() supply.ProviderCandidate {
	return supply.ProviderCandidate{
		ParameterID: "x.param", ProviderRef: "ext.demo.xprobe@1",
		ContentHash: "xh", Trust: "lab", Placement: supply.PlacementHost,
	}
}

func xObservation(schemaVersion int, observedAt time.Time) supply.Observation {
	return supply.Observation{
		HostID: "h1", ParameterID: "x.param", SchemaVersion: schemaVersion, Value: "value",
		ObservedAt: observedAt, Status: supply.StatusOK, ProviderRef: "ext.demo.xprobe@1",
	}
}

// admissionInput is a one-step plan requiring the given parameter edges.
func admissionInput(t *testing.T, catalog *paramcatalog.Catalog, requires ...supply.ParameterRequirement) supply.ResolverInput {
	t.Helper()
	contract := supply.ExecutorContract{
		ID: "ext.demo.track:engine", Rev: 1, ContentHash: "hash",
		Requires: requires,
	}
	known := supply.KnownParametersFromCatalog(catalog)
	return supply.ResolverInput{
		ReleaseID: "rel1",
		Catalog:   catalog,
		Steps:     []supply.StepContract{{EntryID: "track", ExecutorID: contract.ID, ExecutorRev: 1}},
		Contracts: map[string]supply.ExecutorContract{contract.ID: contract},
		Providers: []supply.ProviderCandidate{xProvider()},
		Host: supply.HostContext{
			HostID: "h1", ProbeAPI: supply.ProbeAPI, VocabularyVersion: matcher.VocabularyVersion,
			KnownParameters: &known,
		},
		Now:               time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
		CurrentVocabulary: matcher.VocabularyVersion,
	}
}

func resolveInput(t *testing.T, in supply.ResolverInput) supply.Resolution {
	t.Helper()
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func reasonFor(t *testing.T, res supply.Resolution, code, parameterID string) supply.IneligibleReason {
	t.Helper()
	for _, reason := range res.Ineligible {
		if reason.Code == code && reason.ParameterID == parameterID {
			return reason
		}
	}
	t.Fatalf("reason %s for %s not found in %+v", code, parameterID, res.Ineligible)
	return supply.IneligibleReason{}
}

func assertNoReason(t *testing.T, res supply.Resolution, code string) {
	t.Helper()
	for _, reason := range res.Ineligible {
		if reason.Code == code {
			t.Fatalf("unexpected reason %s: %+v", code, reason)
		}
	}
}

// TestResolveAdmittedParameterProceeds proves an admitted projection entry does
// not change resolution: the catalog and the probe path decide.
func TestResolveAdmittedParameterProceeds(t *testing.T) {
	in := admissionInput(t, multiVersionCatalog(t), supply.ParameterRequirement{ID: "x.param", SchemaVersion: 2})
	in.Admission = &supply.AdmissionView{
		Parameters: []supply.ParameterAdmission{{ID: "x.param", SchemaVersion: 2, State: supply.ParameterStateAdmitted}},
	}
	res := resolveInput(t, in)
	assertNoReason(t, res, supply.ReasonParameterNotAdmitted)
	assertNoReason(t, res, supply.ReasonParameterDeprecated)
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ParameterID != "x.param" {
		t.Fatalf("probe requests = %+v, want x.param", res.ProbePlan.Requests)
	}
	_ = reasonFor(t, res, supply.ReasonProbeRequired, "x.param")
}

func TestResolveRetiredParameter(t *testing.T) {
	in := admissionInput(t, multiVersionCatalog(t), supply.ParameterRequirement{ID: "x.param", SchemaVersion: 2})
	in.Admission = &supply.AdmissionView{
		Parameters: []supply.ParameterAdmission{{ID: "x.param", SchemaVersion: 2, State: supply.ParameterStateRetired}},
	}
	res := resolveInput(t, in)
	reason := reasonFor(t, res, supply.ReasonParameterRetired, "x.param")
	if reason.Detail != "contract retired (fail-closed)" {
		t.Fatalf("retired detail = %q", reason.Detail)
	}
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("a retired contract must block the step")
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("a retired contract must not be probed: %+v", res.ProbePlan.Requests)
	}
}

// TestResolveRetiredVersionAbsentFromDocument covers the projection-only case:
// a retired version is omitted from the document, so only the retired set can
// tell "retired" apart from "never existed" (decision 10).
func TestResolveRetiredVersionAbsentFromDocument(t *testing.T) {
	in := admissionInput(t, multiVersionCatalog(t), supply.ParameterRequirement{ID: "x.param", SchemaVersion: 1})
	in.Admission = &supply.AdmissionView{
		Retired: map[string]struct{}{supply.AdmissionKey("x.param", 1): {}},
	}
	res := resolveInput(t, in)
	_ = reasonFor(t, res, supply.ReasonParameterRetired, "x.param")
	assertNoReason(t, res, supply.ReasonSchemaMismatch)
	assertNoReason(t, res, supply.ReasonParameterMissing)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("a retired contract must not be probed: %+v", res.ProbePlan.Requests)
	}
}

func TestResolveProposedParameterNotAdmitted(t *testing.T) {
	in := admissionInput(t, multiVersionCatalog(t), supply.ParameterRequirement{ID: "x.param", SchemaVersion: 2})
	in.Admission = &supply.AdmissionView{
		Parameters: []supply.ParameterAdmission{{ID: "x.param", SchemaVersion: 2, State: supply.ParameterStateProposed}},
	}
	res := resolveInput(t, in)
	reason := reasonFor(t, res, supply.ReasonParameterNotAdmitted, "x.param")
	if !strings.Contains(reason.Detail, "proposed") {
		t.Fatalf("not-admitted detail = %q, want the state", reason.Detail)
	}
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("a proposed contract must block the step")
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("a proposed contract must not be probed: %+v", res.ProbePlan.Requests)
	}
}

func TestResolveInReviewParameterNotAdmitted(t *testing.T) {
	for _, state := range []string{
		supply.ParameterStateInReview, supply.ParameterStateRejected, supply.ParameterStateWithdrawn,
	} {
		t.Run(state, func(t *testing.T) {
			in := admissionInput(t, multiVersionCatalog(t), supply.ParameterRequirement{ID: "x.param", SchemaVersion: 2})
			in.Admission = &supply.AdmissionView{
				Parameters: []supply.ParameterAdmission{{ID: "x.param", SchemaVersion: 2, State: state}},
			}
			res := resolveInput(t, in)
			_ = reasonFor(t, res, supply.ReasonParameterNotAdmitted, "x.param")
			if _, ok := res.EligibleEntryIDs["track"]; ok {
				t.Fatal("a non-admitted contract must block the step")
			}
		})
	}
}

// TestResolveDeprecatedParameterWithLockResolves proves the lock is the
// compatibility mechanism: a lock that pins the exact deprecated version keeps
// resolving, and the observation is accepted.
func TestResolveDeprecatedParameterWithLockResolves(t *testing.T) {
	in := admissionInput(t, multiVersionCatalog(t), supply.ParameterRequirement{ID: "x.param", SchemaVersion: 1})
	lock := supply.ReleaseSupplyLock{
		ReleaseID: "rel1", PolicyVersion: supply.PolicyVersion,
		Parameters: []supply.LockParameter{{ID: "x.param", SchemaVersion: 1, Scope: "host", Freshness: "1h"}},
	}
	lock.Normalize()
	in.ReleaseLock = &lock
	in.Admission = &supply.AdmissionView{
		Parameters: []supply.ParameterAdmission{{ID: "x.param", SchemaVersion: 1, State: supply.ParameterStateDeprecated}},
	}
	in.Observations = []supply.Observation{xObservation(1, in.Now.Add(-30*time.Minute))}
	res := resolveInput(t, in)
	if _, ok := res.EligibleEntryIDs["track"]; !ok {
		t.Fatalf("a locked deprecated version must resolve; reasons = %+v", res.Ineligible)
	}
	assertNoReason(t, res, supply.ReasonParameterDeprecated)
	if res.ReleaseLock.Digest != lock.Digest {
		t.Fatalf("release lock digest changed: %s != %s", res.ReleaseLock.Digest, lock.Digest)
	}
}

// TestResolveDeprecatedParameterWithoutLockFailsClosed covers a new plan: the
// deprecated version fails with the replacement in the detail.
func TestResolveDeprecatedParameterWithoutLockFailsClosed(t *testing.T) {
	in := admissionInput(t, multiVersionCatalog(t), supply.ParameterRequirement{ID: "x.param", SchemaVersion: 1})
	in.Admission = &supply.AdmissionView{
		Parameters: []supply.ParameterAdmission{{ID: "x.param", SchemaVersion: 1, State: supply.ParameterStateDeprecated}},
	}
	in.Observations = []supply.Observation{xObservation(1, in.Now.Add(-30*time.Minute))}
	res := resolveInput(t, in)
	reason := reasonFor(t, res, supply.ReasonParameterDeprecated, "x.param")
	if !strings.Contains(reason.Detail, "replacedBy schemaVersion 2") {
		t.Fatalf("deprecated detail = %q, want the replacement", reason.Detail)
	}
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("a deprecated version without a lock must block the step")
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("a deprecated version must not be probed: %+v", res.ProbePlan.Requests)
	}
}

// TestResolveDeprecatedParameterLockPinsOtherVersion proves the pin is exact: a
// lock for the active v2 does not unlock the deprecated v1.
func TestResolveDeprecatedParameterLockPinsOtherVersion(t *testing.T) {
	in := admissionInput(t, multiVersionCatalog(t), supply.ParameterRequirement{ID: "x.param", SchemaVersion: 1})
	lock := supply.ReleaseSupplyLock{
		ReleaseID: "rel1", PolicyVersion: supply.PolicyVersion,
		Parameters: []supply.LockParameter{{ID: "x.param", SchemaVersion: 2, Scope: "host", Freshness: "1h"}},
	}
	lock.Normalize()
	in.ReleaseLock = &lock
	in.Admission = &supply.AdmissionView{
		Parameters: []supply.ParameterAdmission{{ID: "x.param", SchemaVersion: 1, State: supply.ParameterStateDeprecated}},
	}
	res := resolveInput(t, in)
	_ = reasonFor(t, res, supply.ReasonParameterDeprecated, "x.param")
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("a lock for another version must not unlock the deprecated contract")
	}
}

// TestResolveUnprojectedContractKeepsParameterMissing proves the resolver never
// invents an admission reason for a contract the projection does not know.
func TestResolveUnprojectedContractKeepsParameterMissing(t *testing.T) {
	in := admissionInput(t, testCatalog(t), supply.ParameterRequirement{ID: "not.a.parameter", SchemaVersion: 1})
	in.Admission = &supply.AdmissionView{}
	res := resolveInput(t, in)
	_ = reasonFor(t, res, supply.ReasonParameterMissing, "not.a.parameter")
	assertNoReason(t, res, supply.ReasonParameterNotAdmitted)
	assertNoReason(t, res, supply.ReasonParameterRetired)
	assertNoReason(t, res, supply.ReasonParameterDeprecated)
}

// TestResolveProposedProviderInert proves a proposed provider edge is never
// selected and, when it is the only edge, produces provider-not-admitted.
func TestResolveProposedProviderInert(t *testing.T) {
	proposed := provider()
	proposed.AdmissionState = supply.ProviderStateProposed
	in := input(t, []supply.ProviderCandidate{proposed}, nil, host())
	res := resolveInput(t, in)
	_ = reasonFor(t, res, supply.ReasonProviderNotAdmitted, "db.engine.version")
	assertNoReason(t, res, supply.ReasonNoProvider)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("a proposed provider must not be probed: %+v", res.ProbePlan.Requests)
	}
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("a proposed provider must block the step")
	}

	// A proposed edge next to an admitted edge stays inert.
	admitted := provider()
	admitted.AdmissionState = supply.ProviderStateAdmitted
	admitted.ProviderRef = "ext.demo.probe2@1"
	res = resolveInput(t, input(t, []supply.ProviderCandidate{proposed, admitted}, nil, host()))
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ProviderRef != admitted.ProviderRef {
		t.Fatalf("probe requests = %+v, want the admitted provider", res.ProbePlan.Requests)
	}
	assertNoReason(t, res, supply.ReasonProviderNotAdmitted)
}

// TestResolveRevokedProviderFailsClosed proves a revoked edge fails closed and
// is reported as provider-revoked, not no-provider.
func TestResolveRevokedProviderFailsClosed(t *testing.T) {
	revoked := provider()
	revoked.AdmissionState = supply.ProviderStateRevoked
	res := resolveInput(t, input(t, []supply.ProviderCandidate{revoked}, nil, host()))
	_ = reasonFor(t, res, supply.ReasonProviderRevoked, "db.engine.version")
	assertNoReason(t, res, supply.ReasonNoProvider)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("a revoked provider must not be probed: %+v", res.ProbePlan.Requests)
	}
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("a revoked provider must block the step")
	}

	// A revoked edge next to an admitted edge is not selected.
	admitted := provider()
	admitted.AdmissionState = supply.ProviderStateAdmitted
	admitted.ProviderRef = "ext.demo.probe2@1"
	res = resolveInput(t, input(t, []supply.ProviderCandidate{revoked, admitted}, nil, host()))
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ProviderRef != admitted.ProviderRef {
		t.Fatalf("probe requests = %+v, want the admitted provider", res.ProbePlan.Requests)
	}
}

// TestBuildReleaseLockSkipsNonAdmittedProviders proves a release lock never
// pins a proposed or revoked edge.
func TestBuildReleaseLockSkipsNonAdmittedProviders(t *testing.T) {
	catalog := testCatalog(t)
	steps := []supply.StepContract{{EntryID: "track", ExecutorID: "ext.demo.track:engine", ExecutorRev: 1}}
	contracts := map[string]supply.ExecutorContract{"ext.demo.track:engine": executorContract()}

	proposed := provider()
	proposed.AdmissionState = supply.ProviderStateProposed
	lock, reasons := supply.BuildReleaseLock("rel1", catalog, steps, contracts, []supply.ProviderCandidate{proposed})
	if len(lock.Providers) != 0 {
		t.Fatalf("a proposed edge must not be locked: %+v", lock.Providers)
	}
	if len(reasons) == 0 || reasons[0].Code != supply.ReasonProviderNotAdmitted {
		t.Fatalf("build reasons = %+v, want provider-not-admitted", reasons)
	}

	revoked := provider()
	revoked.AdmissionState = supply.ProviderStateRevoked
	lock, reasons = supply.BuildReleaseLock("rel1", catalog, steps, contracts, []supply.ProviderCandidate{revoked})
	if len(lock.Providers) != 0 {
		t.Fatalf("a revoked edge must not be locked: %+v", lock.Providers)
	}
	if len(reasons) == 0 || reasons[0].Code != supply.ReasonProviderRevoked {
		t.Fatalf("build reasons = %+v, want provider-revoked", reasons)
	}
}

// TestResolveDeprecatedPredicateDimStillCollects proves deprecation is a
// versioned-edge gate: a bare predicate dim resolves the active version and is
// not blocked by a deprecated admission state (C5 §1.4).
func TestResolveDeprecatedPredicateDimStillCollects(t *testing.T) {
	vocab, err := matcher.NewVocabulary("test-x-vocab", []string{"x.param"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	entry := conditionEntry("track", clause("x.param", "gte", "value"))
	catalog := deprecatedActiveCatalog(t)
	known := supply.KnownParametersFromCatalog(catalog)
	in := supply.ResolverInput{
		ReleaseID: "rel1",
		Catalog:   catalog,
		Entries:   []matcher.Entry{entry},
		Providers: []supply.ProviderCandidate{func() supply.ProviderCandidate {
			p := xProvider()
			p.AdmissionState = supply.ProviderStateAdmitted
			return p
		}()},
		Host: supply.HostContext{
			HostID: "h1", ProbeAPI: supply.ProbeAPI, VocabularyVersion: "test-x-vocab",
			KnownParameters: &known,
		},
		Now:               time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
		CurrentVocabulary: "test-x-vocab",
		Vocabulary:        vocab,
		Admission: &supply.AdmissionView{
			Parameters: []supply.ParameterAdmission{{ID: "x.param", SchemaVersion: 1, State: supply.ParameterStateDeprecated}},
		},
	}
	res := resolveInput(t, in)
	assertNoReason(t, res, supply.ReasonParameterDeprecated)
	if res.Collection.State != supply.CollectionCollecting {
		t.Fatalf("collection state = %q, want collecting (%+v)", res.Collection.State, res.Collection)
	}
	if len(res.Collection.Requirements) != 1 || res.Collection.Requirements[0].ParameterID != "x.param" {
		t.Fatalf("collection requirements = %+v, want x.param", res.Collection.Requirements)
	}
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ParameterID != "x.param" {
		t.Fatalf("probe requests = %+v, want x.param", res.ProbePlan.Requests)
	}
}

// TestSelectObservationProvidersSkipsNonAdmitted proves the observation filter
// ignores a proposed or revoked edge, so its observations cannot satisfy a
// predicate.
func TestSelectObservationProvidersSkipsNonAdmitted(t *testing.T) {
	catalog := testCatalog(t)
	proposed := provider()
	proposed.AdmissionState = supply.ProviderStateProposed
	if got := supply.SelectObservationProviders(catalog, host(), []supply.ProviderCandidate{proposed}); len(got) != 0 {
		t.Fatalf("proposed provider selected for observations: %+v", got)
	}
	revoked := provider()
	revoked.AdmissionState = supply.ProviderStateRevoked
	if got := supply.SelectObservationProviders(catalog, host(), []supply.ProviderCandidate{revoked}); len(got) != 0 {
		t.Fatalf("revoked provider selected for observations: %+v", got)
	}
	admitted := provider()
	admitted.AdmissionState = supply.ProviderStateAdmitted
	if got := supply.SelectObservationProviders(catalog, host(), []supply.ProviderCandidate{admitted}); len(got) != 1 {
		t.Fatalf("admitted provider not selected for observations: %+v", got)
	}
}
