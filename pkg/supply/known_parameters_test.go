package supply_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

// fenceCatalog is a two-parameter catalog: x.param and y.param, both observed
// host-scoped probe-only contracts at schemaVersion 1.
func fenceCatalog(t *testing.T) *paramcatalog.Catalog {
	t.Helper()
	catalog, err := paramcatalog.Parse([]byte(`{
	  "schemaVersion": 1,
	  "parameters": [
	    {
	      "id": "x.param", "displayName": "X", "schemaVersion": 1, "type": "string",
	      "scope": "host", "cardinality": "one", "kind": "observed", "sensitivity": "internal",
	      "owner": "seat:catalog-owner", "freshness": "1h", "lifecycle": "active",
	      "writeAuthority": "probe-only"
	    },
	    {
	      "id": "y.param", "displayName": "Y", "schemaVersion": 1, "type": "string",
	      "scope": "host", "cardinality": "one", "kind": "observed", "sensitivity": "internal",
	      "owner": "seat:catalog-owner", "freshness": "1h", "lifecycle": "active",
	      "writeAuthority": "probe-only"
	    }
	  ],
	  "legacyDims": []
	}`))
	if err != nil {
		t.Fatalf("parse fence catalog: %v", err)
	}
	return catalog
}

func fenceProvider(parameterID string) supply.ProviderCandidate {
	return supply.ProviderCandidate{
		ParameterID: parameterID, ProviderRef: "ext.demo.probe@1", ContentHash: "probehash",
		Trust: "lab", ProbeKind: "command", Placement: "host",
	}
}

// fenceInput is a two-step plan: one step requires x.param, the other y.param.
// The Y step can stay eligible while the X step is fenced.
func fenceInput(t *testing.T, host supply.HostContext, observations []supply.Observation) supply.ResolverInput {
	t.Helper()
	catalog := fenceCatalog(t)
	contracts := map[string]supply.ExecutorContract{
		"ext.demo.track.x": {
			ID: "ext.demo.track.x", Rev: 1, ContentHash: "hash",
			Requires: []supply.ParameterRequirement{{ID: "x.param", SchemaVersion: 1}},
		},
		"ext.demo.track.y": {
			ID: "ext.demo.track.y", Rev: 1, ContentHash: "hash",
			Requires: []supply.ParameterRequirement{{ID: "y.param", SchemaVersion: 1}},
		},
	}
	return supply.ResolverInput{
		ReleaseID: "rel-fence",
		Catalog:   catalog,
		Steps: []supply.StepContract{
			{EntryID: "step.x", ExecutorID: "ext.demo.track.x", ExecutorRev: 1},
			{EntryID: "step.y", ExecutorID: "ext.demo.track.y", ExecutorRev: 1},
		},
		Contracts:         contracts,
		Providers:         []supply.ProviderCandidate{fenceProvider("x.param"), fenceProvider("y.param")},
		Host:              host,
		Observations:      observations,
		Now:               time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC),
		CurrentVocabulary: matcher.VocabularyVersion,
	}
}

func freshFenceObservation(t *testing.T, parameterID string) supply.Observation {
	t.Helper()
	return supply.Observation{
		HostID: "h1", ParameterID: parameterID, SchemaVersion: 1, Value: "ok",
		ObservedAt: time.Date(2026, 11, 19, 11, 30, 0, 0, time.UTC),
		Status:     supply.StatusOK, ProviderRef: "ext.demo.probe@1",
	}
}

func fenceHost(known *supply.KnownParameters, probeAPI int, vocabulary string) supply.HostContext {
	return supply.HostContext{
		HostID: "h1", ProbeAPI: probeAPI, VocabularyVersion: vocabulary,
		KnownParameters: known,
	}
}

func fenceReasons(res supply.Resolution) []supply.IneligibleReason {
	var out []supply.IneligibleReason
	for _, reason := range res.Ineligible {
		if reason.Code == supply.ReasonAgentVocabularyUnknown {
			out = append(out, reason)
		}
	}
	return out
}

// TestPerParameterFence is A8: a probeApi 3 Agent that does not know X gets
// agent-vocabulary-unknown for X only; Y still plans; a probeApi 2 Agent gets
// the global fence.
func TestPerParameterFence(t *testing.T) {
	known := supply.NormalizeKnownParameters([]supply.KnownParameter{{ID: "y.param", SchemaVersion: 1}})
	observations := []supply.Observation{
		freshFenceObservation(t, "x.param"),
		freshFenceObservation(t, "y.param"),
	}

	res, err := supply.Resolve(fenceInput(t, fenceHost(&known, supply.ProbeAPIVocabulary, matcher.VocabularyVersion), observations))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res.EligibleEntryIDs["step.y"]; !ok {
		t.Fatalf("Y must stay eligible; reasons = %+v", res.Ineligible)
	}
	if _, ok := res.EligibleEntryIDs["step.x"]; ok {
		t.Fatal("a step requiring an unknown parameter must be fenced")
	}
	reasons := fenceReasons(res)
	if len(reasons) != 1 || reasons[0].ParameterID != "x.param" {
		t.Fatalf("fence reasons = %+v, want x.param only", res.Ineligible)
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("a fenced parameter must not receive a probe request: %+v", res.ProbePlan.Requests)
	}

	// The same Agent at probeApi 2 keeps the global fence: both parameters are
	// fenced even though it reports Y's contract, because v2 proves nothing per
	// parameter.
	res, err = supply.Resolve(fenceInput(t, fenceHost(nil, supply.ProbeAPICollection, "different"), observations))
	if err != nil {
		t.Fatal(err)
	}
	reasons = fenceReasons(res)
	if len(reasons) != 2 {
		t.Fatalf("v2 global fence reasons = %+v, want both parameters", res.Ineligible)
	}
	if len(res.EligibleEntryIDs) != 0 {
		t.Fatalf("v2 vocabulary mismatch must fence every step: %+v", res.EligibleEntryIDs)
	}
}

// TestPerParameterFenceExactVersion proves a known id at a different
// schemaVersion is fenced: the Agent knows only the exact contract it reported.
func TestPerParameterFenceExactVersion(t *testing.T) {
	known := supply.NormalizeKnownParameters([]supply.KnownParameter{{ID: "x.param", SchemaVersion: 2}})
	res, err := supply.Resolve(fenceInput(t, fenceHost(&known, supply.ProbeAPIVocabulary, matcher.VocabularyVersion), nil))
	if err != nil {
		t.Fatal(err)
	}
	reasons := fenceReasons(res)
	if len(reasons) != 2 {
		t.Fatalf("reasons = %+v, want x.param@1 (wrong version) and y.param (unreported)", res.Ineligible)
	}
	for _, reason := range reasons {
		if reason.ParameterID == "x.param" && !strings.Contains(reason.Detail, "x.param@1") {
			t.Fatalf("x.param detail = %q, want the exact contract", reason.Detail)
		}
	}
}

// TestPerParameterFenceMissingSet proves a probeApi 3 Agent that reports no
// known set is fenced entirely (fail closed), not treated as a v2 Agent.
func TestPerParameterFenceMissingSet(t *testing.T) {
	res, err := supply.Resolve(fenceInput(t, fenceHost(nil, supply.ProbeAPIVocabulary, matcher.VocabularyVersion), nil))
	if err != nil {
		t.Fatal(err)
	}
	reasons := fenceReasons(res)
	if len(reasons) != 2 {
		t.Fatalf("reasons = %+v, want both parameters fenced", res.Ineligible)
	}
	for _, reason := range reasons {
		if !strings.Contains(reason.Detail, "did not report knownParameters") {
			t.Fatalf("detail = %q, want the missing-set reason", reason.Detail)
		}
	}
	if len(res.ProbePlan.Requests) != 0 {
		t.Fatalf("no probe request may be emitted: %+v", res.ProbePlan.Requests)
	}
}

// TestKnownSetCap is M6.4: 1024 pairs are accepted; 1025 sets truncated and the
// Engine fences every parameter that was not reported.
func TestKnownSetCap(t *testing.T) {
	params := make([]supply.KnownParameter, 0, supply.KnownParametersCap+1)
	for i := 0; i < supply.KnownParametersCap; i++ {
		params = append(params, supply.KnownParameter{ID: fmt.Sprintf("p.%04d", i), SchemaVersion: 1})
	}
	atCap := supply.NormalizeKnownParameters(params)
	if atCap.Truncated || atCap.Count() != supply.KnownParametersCap {
		t.Fatalf("at cap: truncated=%t count=%d", atCap.Truncated, atCap.Count())
	}
	params = append(params, supply.KnownParameter{ID: "p.zzz", SchemaVersion: 1})
	overCap := supply.NormalizeKnownParameters(params)
	if !overCap.Truncated || overCap.Count() != supply.KnownParametersCap {
		t.Fatalf("over cap: truncated=%t count=%d", overCap.Truncated, overCap.Count())
	}
	if overCap.Has("p.zzz", 1) {
		t.Fatal("the unreported parameter must not be in the capped set")
	}

	// The Engine fences the parameter the truncated set could not report.
	known := supply.NormalizeKnownParameters([]supply.KnownParameter{{ID: "y.param", SchemaVersion: 1}})
	known.Truncated = true
	res, err := supply.Resolve(fenceInput(t, fenceHost(&known, supply.ProbeAPIVocabulary, matcher.VocabularyVersion), nil))
	if err != nil {
		t.Fatal(err)
	}
	reasons := fenceReasons(res)
	found := false
	for _, reason := range reasons {
		if reason.ParameterID == "x.param" && strings.Contains(reason.Detail, "truncated") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reasons = %+v, want x.param fenced with the truncated detail", res.Ineligible)
	}
}

// TestKnownParametersFromCatalog proves the Agent report is the sorted,
// de-duplicated catalog set.
func TestKnownParametersFromCatalog(t *testing.T) {
	known := supply.KnownParametersFromCatalog(fenceCatalog(t))
	if known.Truncated {
		t.Fatal("a two-parameter catalog must not truncate")
	}
	if len(known.Parameters) != 2 || known.Parameters[0].ID != "x.param" || known.Parameters[1].ID != "y.param" {
		t.Fatalf("known set = %+v, want sorted x.param,y.param", known.Parameters)
	}
	if !known.Has("x.param", 1) || known.Has("x.param", 2) || known.Has("z.param", 1) {
		t.Fatalf("Has must match the exact contract: %+v", known.Parameters)
	}
}
