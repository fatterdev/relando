package supply_test

import (
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

func testCatalog(t *testing.T) *paramcatalog.Catalog {
	t.Helper()
	c, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func executorContract() supply.ExecutorContract {
	return supply.ExecutorContract{
		ID: "ext.demo.track:engine", Rev: 1, ContentHash: "hash",
		Requires: []supply.ParameterRequirement{
			{ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}},
			{ID: "sql.shared", SchemaVersion: 1},
		},
		Produces: []supply.ParameterRequirement{{ID: "sql.shared", SchemaVersion: 1}},
	}
}

func provider() supply.ProviderCandidate {
	return supply.ProviderCandidate{
		ParameterID: "db.engine.version", ProviderRef: "ext.demo.probe@1",
		ContentHash: "probehash", Trust: "lab", EndpointKinds: []string{"sqlserver"},
		ProbeKind: "sql_query", Placement: "host",
	}
}

// floorKnown is the embedded floor's known set, the v1 probeApi 3 Agent report.
// Resolver tests that keep the current probeApi must report it, or the
// per-parameter fence correctly fences every observed parameter.
func floorKnown() supply.KnownParameters {
	catalog, err := paramcatalog.Load()
	if err != nil {
		panic("test catalog: " + err.Error())
	}
	return supply.KnownParametersFromCatalog(catalog)
}

func host() supply.HostContext {
	known := floorKnown()
	return supply.HostContext{
		HostID: "h1", ProbeAPI: supply.ProbeAPI, VocabularyVersion: matcher.VocabularyVersion,
		KnownParameters: &known,
		Endpoints:       []supply.Endpoint{{EndpointID: "ep1", Kind: "sqlserver", Scope: "instance"}},
		Dimensions:      map[string]any{"sql.shared": 51},
	}
}

func input(t *testing.T, providers []supply.ProviderCandidate, observations []supply.Observation, h supply.HostContext) supply.ResolverInput {
	return supply.ResolverInput{
		ReleaseID:         "rel1",
		Catalog:           testCatalog(t),
		Steps:             []supply.StepContract{{EntryID: "track", ExecutorID: "ext.demo.track:engine", ExecutorRev: 1}},
		Contracts:         map[string]supply.ExecutorContract{"ext.demo.track:engine": executorContract()},
		Providers:         providers,
		Host:              h,
		Observations:      observations,
		Now:               time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC),
		CurrentVocabulary: matcher.VocabularyVersion,
	}
}

func TestResolveNoProvider(t *testing.T) {
	res, err := supply.Resolve(input(t, nil, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("requests = %+v, want none", res.ProbePlan.Requests)
	}
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("step must be ineligible without a provider")
	}
	assertReason(t, res.Ineligible, supply.ReasonNoProvider)
}

func TestResolveProviderObservationPlan(t *testing.T) {
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ProbePlan.Requests) != 1 {
		t.Fatalf("requests = %+v, want 1", res.ProbePlan.Requests)
	}
	if res.ProbePlan.Requests[0].ParameterID != "db.engine.version" || res.ProbePlan.Requests[0].EndpointID != "ep1" {
		t.Fatalf("request = %+v", res.ProbePlan.Requests[0])
	}
	assertReason(t, res.Ineligible, supply.ReasonProbeRequired)
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("step must wait for a fresh observation")
	}

	obs := supply.Observation{
		HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: time.Date(2026, 11, 11, 11, 30, 0, 0, time.UTC),
		Status: supply.StatusOK, ProviderRef: "ext.demo.probe@1",
	}
	res, err = supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, []supply.Observation{obs}, host()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("requests = %+v, want none for a fresh observation", res.ProbePlan.Requests)
	}
	if _, ok := res.EligibleEntryIDs["track"]; !ok {
		t.Fatalf("step must be eligible; reasons = %+v", res.Ineligible)
	}
}

func TestResolveStaleAndErrorBlock(t *testing.T) {
	stale := supply.Observation{
		HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC),
		Status: supply.StatusOK, ProviderRef: "ext.demo.probe@1",
	}
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, []supply.Observation{stale}, host()))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonProbeStale)
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("stale observation must block the step")
	}
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].Reason != "stale" {
		t.Fatalf("probe requests = %+v", res.ProbePlan.Requests)
	}

	errObs := supply.Observation{
		HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
		ObservedAt: time.Date(2026, 11, 11, 11, 30, 0, 0, time.UTC),
		Status:     supply.StatusError, ProviderRef: "ext.demo.probe@1", ErrorCode: "probe-timeout",
	}
	res, err = supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, []supply.Observation{errObs}, host()))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonProbeError)
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("error observation must block the step")
	}
}

func TestResolveOldAgentFailsClosed(t *testing.T) {
	h := host()
	h.ProbeAPI = 0
	h.VocabularyVersion = ""
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, nil, h))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonAgentProbeUnsupported)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("old Agent must not receive probe requests: %+v", res.ProbePlan.Requests)
	}
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("old Agent must not be eligible for a catalogued-parameter step")
	}

	// Probe API v1 is the pre-collection runtime; it must be fenced.
	h = host()
	h.ProbeAPI = 1
	res, err = supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, nil, h))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonAgentProbeUnsupported)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("pre-collection Agent must not receive probe requests: %+v", res.ProbePlan.Requests)
	}

	h = host()
	// The global vocabulary equality fence belongs to probeApi 2. A v3 Agent
	// proves knowledge per parameter, so a stale floor identity is
	// informational (C5 M6).
	h.ProbeAPI = supply.ProbeAPICollection
	h.VocabularyVersion = "different"
	res, err = supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, nil, h))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonAgentVocabularyUnknown)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("vocabulary mismatch must not emit requests: %+v", res.ProbePlan.Requests)
	}
}

func TestResolveDeterministicDigests(t *testing.T) {
	in := input(t, []supply.ProviderCandidate{provider()}, nil, host())
	a, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	b, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if a.EffectiveLockDigest != b.EffectiveLockDigest {
		t.Fatalf("lock digest changed: %s != %s", a.EffectiveLockDigest, b.EffectiveLockDigest)
	}
	if a.ProbePlan.Digest != b.ProbePlan.Digest {
		t.Fatalf("probe plan digest changed: %s != %s", a.ProbePlan.Digest, b.ProbePlan.Digest)
	}
}

func TestResolveProviderAmbiguous(t *testing.T) {
	second := provider()
	second.ProviderRef = "ext.demo.probe2@1"
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{provider(), second}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonProviderAmbiguous)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("ambiguous provider must not emit requests: %+v", res.ProbePlan.Requests)
	}
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("ambiguous provider must block the step")
	}
}

func TestResolveForeignProviderObservationIgnored(t *testing.T) {
	obs := supply.Observation{
		HostID: "h1", EndpointID: "ep1", ParameterID: "db.engine.version", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: time.Date(2026, 11, 11, 11, 30, 0, 0, time.UTC),
		Status: supply.StatusOK, ProviderRef: "ext.other@9",
	}
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, []supply.Observation{obs}, host()))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonProbeRequired)
	if len(res.ProbePlan.Requests) != 1 {
		t.Fatalf("foreign-provider observation must trigger a re-probe: %+v", res.ProbePlan.Requests)
	}
}

func TestResolveExecutorRevMismatch(t *testing.T) {
	in := input(t, []supply.ProviderCandidate{provider()}, nil, host())
	in.Steps[0].ExecutorRev = 7
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonExecutorRevMismatch)
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("executor rev mismatch must block the step")
	}
}

func TestBuildReleaseLockIsReleaseWide(t *testing.T) {
	catalog := testCatalog(t)
	contracts := map[string]supply.ExecutorContract{
		"ext.demo.track:engine": executorContract(),
	}
	steps := []supply.StepContract{
		{EntryID: "a", ExecutorID: "ext.demo.track:engine", ExecutorRev: 1},
		{EntryID: "b", ExecutorID: "ext.demo.track:engine", ExecutorRev: 1},
	}
	lock, reasons := supply.BuildReleaseLock("rel1", catalog, steps, contracts, []supply.ProviderCandidate{provider()})
	if len(reasons) != 0 {
		t.Fatalf("build reasons = %+v", reasons)
	}
	if len(lock.Parameters) != 2 || len(lock.Providers) != 1 || len(lock.Executors) != 1 {
		t.Fatalf("release lock = %+v", lock)
	}
	noProvider, reasons := supply.BuildReleaseLock("rel1", catalog, steps, contracts, nil)
	if len(reasons) == 0 {
		t.Fatal("missing provider must produce a release-level reason")
	}
	if len(noProvider.Providers) != 0 {
		t.Fatalf("incomplete lock must not select a provider: %+v", noProvider.Providers)
	}
}
func TestResolveProviderEndpointKindMismatch(t *testing.T) {
	wrong := provider()
	wrong.EndpointKinds = []string{"postgres"}
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{wrong}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonProviderIncompatible)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("endpoint-kind mismatch must not emit requests: %+v", res.ProbePlan.Requests)
	}
}

func TestResolveWithReleaseLockKeepsReleaseDigest(t *testing.T) {
	catalog := testCatalog(t)
	releaseLock, reasons := supply.BuildReleaseLock("rel1", catalog,
		[]supply.StepContract{{EntryID: "track", ExecutorID: "ext.demo.track:engine", ExecutorRev: 1}},
		map[string]supply.ExecutorContract{"ext.demo.track:engine": executorContract()},
		[]supply.ProviderCandidate{provider()})
	if len(reasons) != 0 {
		t.Fatalf("build reasons = %+v", reasons)
	}
	in := input(t, []supply.ProviderCandidate{provider()}, nil, host())
	in.ReleaseLock = &releaseLock
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.ReleaseLock.Digest != releaseLock.Digest {
		t.Fatalf("release lock digest changed: %s != %s", res.ReleaseLock.Digest, releaseLock.Digest)
	}
	if res.EffectiveLockDigest == "" {
		t.Fatal("effective lock digest is empty")
	}
}

func TestResolveEndpointAmbiguous(t *testing.T) {
	h := host()
	h.Endpoints = append(h.Endpoints, supply.Endpoint{EndpointID: "ep2", Kind: "sqlserver", Scope: "instance"})
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{provider()}, nil, h))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonEndpointAmbiguous)
	if _, ok := res.EligibleEntryIDs["track"]; ok {
		t.Fatal("ambiguous endpoint must block the step")
	}
}

func TestResolveOptionalMissingDoesNotBlock(t *testing.T) {
	contract := executorContract()
	contract.Requires = append(contract.Requires, supply.ParameterRequirement{ID: "addon", SchemaVersion: 1, Optional: true})
	in := input(t, []supply.ProviderCandidate{provider()}, nil, host())
	in.Contracts[contract.ID] = contract
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	// db.engine.version is still missing, so the step is blocked by it; the
	// optional addon must not add a reason.
	for _, reason := range res.Ineligible {
		if reason.ParameterID == "addon" {
			t.Fatalf("optional addon must not block: %+v", reason)
		}
	}
}

func assertReason(t *testing.T, reasons []supply.IneligibleReason, code string) {
	t.Helper()
	for _, reason := range reasons {
		if reason.Code == code {
			return
		}
	}
	t.Fatalf("reason %s not found in %+v", code, reasons)
}

func TestResolvePlatformSelection(t *testing.T) {
	windows := provider()
	windows.ProviderRef = "ext.demo.probe.windows@1"
	windows.Platforms = []string{"windows"}
	linux := provider()
	linux.ProviderRef = "ext.demo.probe.linux@1"
	linux.Platforms = []string{"linux"}

	h := host()
	h.Platform = "windows"
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{windows, linux}, nil, h))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ProviderRef != windows.ProviderRef {
		t.Fatalf("windows host request = %+v, want %s", res.ProbePlan.Requests, windows.ProviderRef)
	}

	h.Platform = "linux"
	res, err = supply.Resolve(input(t, []supply.ProviderCandidate{windows, linux}, nil, h))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ProviderRef != linux.ProviderRef {
		t.Fatalf("linux host request = %+v, want %s", res.ProbePlan.Requests, linux.ProviderRef)
	}
}

func TestResolvePlatformMissingFailsClosed(t *testing.T) {
	windows := provider()
	windows.Platforms = []string{"windows"}
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{windows}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonProviderIncompatible)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("missing platform must not emit requests: %+v", res.ProbePlan.Requests)
	}
}

func TestResolveHostCapabilityMissing(t *testing.T) {
	p := provider()
	p.Capabilities = []string{"store_read"}
	h := host()
	h.Capabilities = []string{"fs_read"}
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{p}, nil, h))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonCapabilityNotGranted)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("ungranted capability must not emit requests: %+v", res.ProbePlan.Requests)
	}
}

func TestResolveUnknownProbeKindIncompatible(t *testing.T) {
	p := provider()
	p.ProbeKind = "http_get"
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{p}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonProviderIncompatible)
}

func TestReleaseLockPlatformDisjointProviders(t *testing.T) {
	windows := provider()
	windows.ProviderRef = "ext.demo.probe.windows@1"
	windows.Platforms = []string{"windows"}
	linux := provider()
	linux.ProviderRef = "ext.demo.probe.linux@1"
	linux.Platforms = []string{"linux"}

	catalog := testCatalog(t)
	steps := []supply.StepContract{{EntryID: "track", ExecutorID: "ext.demo.track:engine", ExecutorRev: 1}}
	contracts := map[string]supply.ExecutorContract{"ext.demo.track:engine": executorContract()}
	lock, reasons := supply.BuildReleaseLock("rel1", catalog, steps, contracts, []supply.ProviderCandidate{windows, linux})
	if len(reasons) != 0 {
		t.Fatalf("build reasons = %+v", reasons)
	}
	if len(lock.Providers) != 2 {
		t.Fatalf("release lock providers = %+v, want both platform providers", lock.Providers)
	}

	in := input(t, []supply.ProviderCandidate{windows, linux}, nil, host())
	in.ReleaseLock = &lock
	in.Host.Platform = "windows"
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ProviderRef != windows.ProviderRef {
		t.Fatalf("host request = %+v, want %s", res.ProbePlan.Requests, windows.ProviderRef)
	}
}

func TestResolveEndpointScopedRequiresEndpointProvider(t *testing.T) {
	p := provider()
	p.EndpointKinds = nil
	res, err := supply.Resolve(input(t, []supply.ProviderCandidate{p}, nil, host()))
	if err != nil {
		t.Fatal(err)
	}
	assertReason(t, res.Ineligible, supply.ReasonProviderIncompatible)
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("endpoint-less provider must not emit requests: %+v", res.ProbePlan.Requests)
	}
}
