package supply_test

import (
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

// TestResolverVocabularyInjection proves the resolver evaluates condition
// predicates against ResolverInput.Vocabulary, not a package global: the floor
// fails closed on an uncatalogued dim, the injected vocabulary collects it.
func TestResolverVocabularyInjection(t *testing.T) {
	catalog, err := paramcatalog.Parse([]byte(`{
	  "schemaVersion": 1,
	  "parameters": [{
	    "id": "sql.custom",
	    "displayName": "Custom counter",
	    "description": "test-only counter",
	    "schemaVersion": 1,
	    "type": "integer",
	    "scope": "host",
	    "cardinality": "one",
	    "kind": "observed",
	    "sensitivity": "internal",
	    "owner": "seat:catalog-owner",
	    "freshness": "5m",
	    "lifecycle": "active",
	    "writeAuthority": "probe-only"
	  }],
	  "legacyDims": []
	}`))
	if err != nil {
		t.Fatalf("parse test catalog: %v", err)
	}
	entry := conditionEntry("custom", clause("sql.custom", "eq", 3))
	provider := supply.ProviderCandidate{
		ParameterID: "sql.custom", ProviderRef: "ext.demo.custom@1", ContentHash: "hash",
		Trust: "lab", ProbeKind: "command", Placement: "host",
	}
	known := supply.KnownParametersFromCatalog(catalog)
	in := supply.ResolverInput{
		ReleaseID:         "rel-vocab",
		Catalog:           catalog,
		Entries:           []matcher.Entry{entry},
		Providers:         []supply.ProviderCandidate{provider},
		Host:              supply.HostContext{HostID: "h1", ProbeAPI: supply.ProbeAPI, VocabularyVersion: matcher.VocabularyVersion, KnownParameters: &known},
		Now:               time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC),
		CurrentVocabulary: matcher.VocabularyVersion,
	}

	floor, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if floor.Collection.State != supply.CollectionReady || len(floor.Collection.Requirements) != 0 {
		t.Fatalf("floor must not collect an unknown dim: %+v", floor.Collection)
	}

	vocab, err := matcher.NewVocabulary("test-supply", []string{"sql.custom"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	in.Vocabulary = vocab
	res, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Collection.State != supply.CollectionCollecting || len(res.Collection.Requirements) != 1 {
		t.Fatalf("injected vocabulary collection = %+v, want one requirement", res.Collection)
	}
	requirement := res.Collection.Requirements[0]
	if requirement.ParameterID != "sql.custom" || requirement.ProviderRef != "ext.demo.custom@1" {
		t.Fatalf("requirement = %+v", requirement)
	}
	if len(res.ProbePlan.Requests) != 1 || res.ProbePlan.Requests[0].ParameterID != "sql.custom" {
		t.Fatalf("probe requests = %+v", res.ProbePlan.Requests)
	}
}
