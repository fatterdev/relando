package proberuntime

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

type fakeLoader struct {
	manifest packmanifest.Manifest
	err      error
}

func (f fakeLoader) Load(context.Context, string, int) (*packmanifest.Bundle, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &packmanifest.Bundle{Manifest: f.manifest, Hash: "probehash"}, nil
}

func probeManifest(query string) packmanifest.Manifest {
	return packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: "db.engine.version", Kind: "sql_query", EndpointKind: "sqlserver",
			Query: query, Output: &packmanifest.ProbeOutput{Column: 0, Type: "version"},
			Timeout: "5s", MaxRows: 1, MaxBytes: 4096,
			Capabilities: []string{"store_read"}, Placement: "host",
		}},
	}
}

func profile(mode string, grant bool) *capability.Profile {
	grants := []string{}
	if grant {
		grants = []string{"store_read"}
	}
	return &capability.Profile{
		Grant: grants,
		Stores: map[string]capability.StorePolicy{
			"probe": {Driver: "sqlite", DSNSecret: "probe_dsn", Mode: mode, MaxRows: 10, MaxBytes: 4096, Timeout: "5s"},
		},
		Packs: map[string]capability.PackPolicy{
			"ext.demo.probe": {Grant: grants, Stores: []string{"probe"}},
		},
	}
}

func sqliteDSN(t *testing.T, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "probe.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE engine (version text)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO engine (version) VALUES (?)`, version); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// floorContractDigest is paramcatalog.ContractDigest for a floor contract. The
// probe runtime tests build probe requests the Engine would emit (C5 M4/M6).
func floorContractDigest(id string) string {
	catalog, err := paramcatalog.Load()
	if err != nil {
		panic("probe runtime test catalog: " + err.Error())
	}
	parameter, ok := catalog.Lookup(id)
	if !ok {
		panic("probe runtime test catalog: unknown parameter " + id)
	}
	return paramcatalog.ContractDigest(parameter)
}

func plan() supply.ProbePlan {
	p := supply.ProbePlan{
		SchemaVersion: 1, VocabularyVersion: matcher.VocabularyVersion,
		LockDigest: "lock", HostID: "h1",
		Requests: []supply.ProbeRequest{{
			ParameterID: "db.engine.version", SchemaVersion: 2, ProviderRef: "ext.demo.probe@1",
			ProviderContentHash: "probehash", EndpointID: "ep1", Placement: "host",
			Deadline: time.Now().Add(time.Minute).Format(time.RFC3339Nano), TTL: "1h",
			ContractDigest: floorContractDigest("db.engine.version"),
		}},
	}
	p.Normalize()
	return p
}

func engine(t *testing.T, manifest packmanifest.Manifest, prof *capability.Profile) *Engine {
	return &Engine{
		HostID:    "h1",
		Endpoints: []Endpoint{{EndpointID: "ep1", Kind: "sqlserver", StoreProfile: "probe"}},
		Profile:   prof,
		Loader:    fakeLoader{manifest: manifest},
	}
}

func TestRunSQLQueryProbe(t *testing.T) {
	dsn := sqliteDSN(t, "16.0.4125.3")
	t.Setenv("AGENT_SECRETS", fmt.Sprintf(`{"probe_dsn":%q}`, dsn))
	e := engine(t, probeManifest("SELECT version FROM engine"), profile("read-only", true))
	report, err := e.Run(context.Background(), plan())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 1 {
		t.Fatalf("observations = %+v", report.Observations)
	}
	obs := report.Observations[0]
	if obs.Status != supply.StatusOK || obs.Value != "16.0.4125.3" {
		t.Fatalf("observation = %+v", obs)
	}
	if obs.ProviderRef != "ext.demo.probe@1" || obs.ProviderContentHash != "probehash" || obs.EvidenceRef == "" {
		t.Fatalf("provenance = %+v", obs)
	}
	if report.LockDigest != "lock" || report.ProbeAPI != supply.ProbeAPI {
		t.Fatalf("report = %+v", report)
	}
}

func TestRunRejectsWriteModeAndMissingGrant(t *testing.T) {
	dsn := sqliteDSN(t, "16.0.4125.3")
	t.Setenv("AGENT_SECRETS", fmt.Sprintf(`{"probe_dsn":%q}`, dsn))
	for name, prof := range map[string]*capability.Profile{
		"no grant":   profile("read-only", false),
		"write mode": profile("read-write", true),
	} {
		report, err := engine(t, probeManifest("SELECT version FROM engine"), prof).Run(context.Background(), plan())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(report.Observations) != 1 || report.Observations[0].Status != supply.StatusError {
			t.Fatalf("%s: observations = %+v", name, report.Observations)
		}
		if report.Observations[0].ErrorCode != supply.ReasonCapabilityNotGranted {
			t.Fatalf("%s: errorCode = %q", name, report.Observations[0].ErrorCode)
		}
	}
}

func TestRunRejectsInvalidValue(t *testing.T) {
	dsn := sqliteDSN(t, "not-a-version")
	t.Setenv("AGENT_SECRETS", fmt.Sprintf(`{"probe_dsn":%q}`, dsn))
	report, err := engine(t, probeManifest("SELECT version FROM engine"), profile("read-only", true)).Run(context.Background(), plan())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 1 || report.Observations[0].Status != supply.StatusError {
		t.Fatalf("observations = %+v", report.Observations)
	}
	if report.Observations[0].ErrorCode != supply.ReasonValueInvalid {
		t.Fatalf("errorCode = %q", report.Observations[0].ErrorCode)
	}
}

func TestRunMissingEndpoint(t *testing.T) {
	p := plan()
	p.Requests[0].EndpointID = "missing"
	p.Normalize()
	report, err := engine(t, probeManifest("SELECT version FROM engine"), profile("read-only", true)).Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonEndpointMissing {
		t.Fatalf("errorCode = %q", report.Observations[0].ErrorCode)
	}
}

func TestRunRejectsExpiredDeadline(t *testing.T) {
	p := plan()
	p.Requests[0].Deadline = "2020-01-01T00:00:00Z"
	report, err := engine(t, probeManifest("SELECT version FROM engine"), profile("read-only", true)).Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonProbeExpired {
		t.Fatalf("errorCode = %q", report.Observations[0].ErrorCode)
	}
}

func TestRunRejectsPlanIntegrityMismatch(t *testing.T) {
	p := plan()
	p.Digest = "sha256:wrong"
	if _, err := engine(t, probeManifest("SELECT version FROM engine"), profile("read-only", true)).Run(context.Background(), p); err == nil {
		t.Fatal("wrong probe plan digest must fail closed")
	}
	p = plan()
	p.HostID = "other-host"
	if _, err := engine(t, probeManifest("SELECT version FROM engine"), profile("read-only", true)).Run(context.Background(), p); err == nil {
		t.Fatal("probe plan for another host must fail closed")
	}
}

// TestContractDigestVerification is M6.3: the Agent resolves the exact contract
// with LookupVersion and refuses a probe when the digest is missing or does not
// match (vocabulary-contract-mismatch, no value). An unknown schemaVersion is
// refused the same way.
func TestContractDigestVerification(t *testing.T) {
	dsn := sqliteDSN(t, "16.0.4125.3")
	t.Setenv("AGENT_SECRETS", fmt.Sprintf(`{"probe_dsn":%q}`, dsn))
	e := engine(t, probeManifest("SELECT version FROM engine"), profile("read-only", true))

	cases := map[string]func(*supply.ProbePlan){
		"digest mismatch": func(p *supply.ProbePlan) {
			p.Requests[0].ContractDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
		},
		"missing digest": func(p *supply.ProbePlan) {
			p.Requests[0].ContractDigest = ""
		},
		"unknown schemaVersion": func(p *supply.ProbePlan) {
			p.Requests[0].SchemaVersion = 3
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := plan()
			mutate(&p)
			p.Normalize()
			report, err := e.Run(context.Background(), p)
			if err != nil {
				t.Fatal(err)
			}
			if len(report.Observations) != 1 {
				t.Fatalf("observations = %+v", report.Observations)
			}
			obs := report.Observations[0]
			if obs.Status != supply.StatusError || obs.ErrorCode != supply.ReasonVocabularyContractMismatch {
				t.Fatalf("observation = %+v, want vocabulary-contract-mismatch", obs)
			}
			if obs.Value != nil {
				t.Fatalf("a refused contract must not produce a value: %+v", obs)
			}
		})
	}
}

func TestRunRedactsDSN(t *testing.T) {
	secret := "sentinel-secret-dsn"
	dsn := filepath.Join(t.TempDir(), secret, "probe.db")
	t.Setenv("AGENT_SECRETS", fmt.Sprintf(`{"probe_dsn":%q}`, dsn))
	report, err := engine(t, probeManifest("SELECT version FROM engine"), profile("read-only", true)).Run(context.Background(), plan())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 1 || report.Observations[0].Status != supply.StatusError {
		t.Fatalf("observations = %+v", report.Observations)
	}
	if strings.Contains(report.Observations[0].ErrorDetail, secret) {
		t.Fatalf("error detail leaked the DSN: %q", report.Observations[0].ErrorDetail)
	}
}

func TestProbeTimeoutFailsClosed(t *testing.T) {
	run := &probeRun{
		engine:  &Engine{HostID: "h1"},
		request: supply.ProbeRequest{ParameterID: "os.build", SchemaVersion: 1, ProviderRef: "ext.demo.probe@1"},
		probe:   packmanifest.Probe{Timeout: "10ms"},
		now:     time.Now().UTC(),
	}
	obs := run.withTimeout(context.Background(), func() supply.Observation {
		time.Sleep(100 * time.Millisecond)
		return run.ok("late")
	})
	if obs.Status != supply.StatusError || obs.ErrorCode != supply.ReasonProbeExpired {
		t.Fatalf("timeout observation = %+v", obs)
	}
}
