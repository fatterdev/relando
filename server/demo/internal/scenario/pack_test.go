package scenario

import (
	"bytes"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/server/demo/internal/engine"
)

func engineArtifact() engine.Artifact {
	return engine.Artifact{ContentHash: "hash", StorageURI: "s3://relando-artifacts/objects/hash", Size: 1}
}

func engineFleetRow(state string) engine.FleetRow {
	return engine.FleetRow{HostID: "demo-x-sql-fra-03", State: state, Collecting: true, CollectionState: "collecting"}
}

func TestBuildPackIsDeterministicAndValid(t *testing.T) {
	first, err := buildPack()
	if err != nil {
		t.Fatalf("buildPack: %v", err)
	}
	second, err := buildPack()
	if err != nil {
		t.Fatalf("buildPack second: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("buildPack is not deterministic")
	}
	bundle, err := packmanifest.ParseBundle(first, packID, packRev)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if bundle.Manifest.ID != packID || bundle.Manifest.Rev != packRev {
		t.Fatalf("manifest identity = %s@%d", bundle.Manifest.ID, bundle.Manifest.Rev)
	}
	if len(bundle.Manifest.Probes) != 1 || bundle.Manifest.Probes[0].Parameter != "db.engine.version" {
		t.Fatalf("probes = %+v", bundle.Manifest.Probes)
	}
	if bundle.Manifest.Probes[0].Kind != packmanifest.ProbeKindSQLQuery {
		t.Fatalf("probe kind = %q", bundle.Manifest.Probes[0].Kind)
	}
}

func TestHostSpecsShape(t *testing.T) {
	specs := hostSpecs("16.0.4315.1001")
	if len(specs) != 12 {
		t.Fatalf("hosts = %d, want 12", len(specs))
	}
	var eligible, ineligible, collecting, late, fail int
	seen := map[string]bool{}
	for _, spec := range specs {
		if seen[spec.Name] {
			t.Fatalf("duplicate host %s", spec.Name)
		}
		seen[spec.Name] = true
		switch {
		case spec.Ineligible:
			ineligible++
		default:
			eligible++
		}
		if spec.Collecting {
			collecting++
		}
		if spec.Late {
			late++
		}
		if spec.Fail {
			fail++
		}
	}
	if eligible != 10 || ineligible != 2 {
		t.Fatalf("eligible=%d ineligible=%d, want 10/2", eligible, ineligible)
	}
	if collecting != 1 || late != 1 || fail != 1 {
		t.Fatalf("collecting=%d late=%d fail=%d, want 1/1/1", collecting, late, fail)
	}
}

func TestScenarioInfoExpected(t *testing.T) {
	cycle := &Cycle{ID: "c1", Build: "16.0.4315.1001", EntryRev: 3, Label: "db-baseline-16.0.4315.1001"}
	for _, spec := range hostSpecs(cycle.Build) {
		cycle.Hosts = append(cycle.Hosts, &Host{Spec: spec, ID: "demo-x-" + spec.Name, Version: spec.Version})
	}
	info := scenarioInfo(cycle, engineArtifact())
	if info.EntryID != entryID || info.EntryRev != 3 {
		t.Fatalf("entry = %s@%d", info.EntryID, info.EntryRev)
	}
	if info.Expected.Total != 12 || info.Expected.Eligible != 10 || info.Expected.Ineligible != 2 {
		t.Fatalf("expected = %+v", info.Expected)
	}
	if info.Expected.Collecting != 1 || info.Expected.Late != 1 {
		t.Fatalf("expected = %+v", info.Expected)
	}
	if info.Artifact.ContentHash != "hash" {
		t.Fatalf("artifact = %+v", info.Artifact)
	}
}

func TestHostStateVersionRequiresObservation(t *testing.T) {
	cycle := &Cycle{Prefix: "demo-x-"}
	spec := HostSpec{Name: "sql-fra-03", Version: "16.0.4315.1001", Collecting: true}
	host := &Host{Spec: spec, ID: "demo-x-sql-fra-03", Version: spec.Version}
	state := hostState(cycle, host, engineFleetRow("collecting"))
	if state.Version != "" {
		t.Fatalf("unobserved version = %q, want empty", state.Version)
	}
	host.Mark(boolPtr(true), nil, nil, nil)
	state = hostState(cycle, host, engineFleetRow("pending-confirm"))
	if state.Version != spec.Version {
		t.Fatalf("observed version = %q", state.Version)
	}
	if !state.Collecting {
		t.Fatal("collecting flag not projected")
	}
}
