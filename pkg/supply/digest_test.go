package supply_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

func TestEffectiveLockDigestBindsHost(t *testing.T) {
	release := supply.ReleaseSupplyLock{
		ReleaseID: "rel1", PolicyVersion: supply.PolicyVersion,
		Parameters: []supply.LockParameter{{ID: "db.engine.version", SchemaVersion: 1, Scope: "endpoint", EndpointKinds: []string{"sqlserver"}}},
		Providers:  []supply.LockProvider{{ParameterID: "db.engine.version", ProviderRef: "ext.demo.probe@1", Trust: "lab"}},
		Executors:  []supply.LockExecutor{{ID: "ext.demo.track:engine", Rev: 1}},
	}
	release.Normalize()
	host1 := supply.HostSupplyBinding{
		HostID:    "h1",
		Endpoints: []supply.HostEndpointBinding{{EndpointID: "ep1", Kind: "sqlserver", Scope: "instance"}},
		Bindings:  []supply.ParameterBinding{{ParameterID: "db.engine.version", EndpointID: "ep1", ProviderRef: "ext.demo.probe@1"}},
	}
	host1.Normalize()
	host2 := supply.HostSupplyBinding{
		HostID:    "h1",
		Endpoints: []supply.HostEndpointBinding{{EndpointID: "ep2", Kind: "sqlserver", Scope: "instance"}},
		Bindings:  []supply.ParameterBinding{{ParameterID: "db.engine.version", EndpointID: "ep2", ProviderRef: "ext.demo.probe@1"}},
	}
	host2.Normalize()

	d1 := supply.EffectiveLockDigest(release.Digest, host1.Digest)
	if d1 == "" || d1 != supply.EffectiveLockDigest(release.Digest, host1.Digest) {
		t.Fatalf("effective digest is not stable: %q", d1)
	}
	d2 := supply.EffectiveLockDigest(release.Digest, host2.Digest)
	if d1 == d2 {
		t.Fatal("changing the host binding must change the effective lock digest (P14)")
	}
}

func TestProbePlanDigestStable(t *testing.T) {
	plan := supply.ProbePlan{
		SchemaVersion: 1, LockDigest: "sha256:lock", HostID: "h1",
		Requests: []supply.ProbeRequest{
			{ParameterID: "b", ProviderRef: "ext.b@1", Placement: supply.PlacementHost, Deadline: "2026-11-11T12:00:30Z"},
			{ParameterID: "a", ProviderRef: "ext.a@1", Placement: supply.PlacementHost, Deadline: "2026-11-11T12:00:30Z"},
		},
	}
	plan.Normalize()
	first := plan.Digest
	plan.Requests[0].Deadline = "2026-11-11T13:00:00Z"
	plan.Normalize()
	if plan.Digest != first {
		t.Fatalf("deadline must not change the probe plan digest: %s != %s", plan.Digest, first)
	}
	if plan.Requests[0].ParameterID != "a" {
		t.Fatalf("probe requests are not sorted: %+v", plan.Requests)
	}
}

// preM4LockDigest is the release-lock digest the M3 (pre-M4) implementation
// computed for preM4Lock(). It is hard-coded on purpose: adding contractDigest
// must not move a persisted pre-M4 lock's digest (C5 A9).
const preM4LockDigest = "sha256:64a8607a9f19b76bfd860bb87338c94c29472f0c519dc85ebeebdfa6124810ec"

// preM4Lock is a representative release lock as persisted before M4: no
// contractDigest anywhere.
func preM4Lock() supply.ReleaseSupplyLock {
	return supply.ReleaseSupplyLock{
		ReleaseID: "rel1", PolicyVersion: supply.PolicyVersion,
		Parameters: []supply.LockParameter{
			{ID: "db.engine.version", SchemaVersion: 1, Scope: "endpoint", EndpointKinds: []string{"sqlserver"}, Freshness: "1h"},
			{ID: "sql.shared", SchemaVersion: 1, Scope: "host", Freshness: "15m"},
		},
		Providers: []supply.LockProvider{{
			ParameterID: "db.engine.version", ProviderRef: "ext.demo.probe@1",
			ContentHash: "probehash", SigningKeyID: "key1", Trust: "lab", EndpointKinds: []string{"sqlserver"},
		}},
		Executors: []supply.LockExecutor{{
			ID: "ext.demo.track:engine", Rev: 1, ContentHash: "hash",
			Requires: []supply.LockParameter{{ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}}},
		}},
	}
}

// TestReleaseLockContractDigestCompatibility proves a persisted pre-M4 lock
// deserializes with an empty contractDigest and keeps its digest, while a new
// lock carries the digest and the lock digest covers it.
func TestReleaseLockContractDigestCompatibility(t *testing.T) {
	old := preM4Lock()
	old.Normalize()
	if old.Digest != preM4LockDigest {
		t.Fatalf("pre-M4 lock digest = %s, want %s (the compat fixture must stay frozen)", old.Digest, preM4LockDigest)
	}
	raw, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "contractDigest") {
		t.Fatalf("a lock without contract digests must not emit the field: %s", raw)
	}

	var decoded supply.ReleaseSupplyLock
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for _, p := range decoded.Parameters {
		if p.ContractDigest != "" {
			t.Fatalf("pre-M4 lock parameter %q deserialized contractDigest %q, want empty", p.ID, p.ContractDigest)
		}
	}
	if got := decoded.ComputeDigest(); got != preM4LockDigest {
		t.Fatalf("pre-M4 lock digest moved after the round trip: %s != %s", got, preM4LockDigest)
	}

	fresh := preM4Lock()
	fresh.Parameters[0].ContractDigest = "sha256:contract"
	fresh.Normalize()
	if fresh.Digest == preM4LockDigest {
		t.Fatal("a lock carrying contractDigest must not keep the pre-M4 digest")
	}
	var freshDecoded supply.ReleaseSupplyLock
	freshRaw, err := json.Marshal(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(freshRaw), `"contractDigest":"sha256:contract"`) {
		t.Fatalf("new lock JSON does not carry contractDigest: %s", freshRaw)
	}
	if err := json.Unmarshal(freshRaw, &freshDecoded); err != nil {
		t.Fatal(err)
	}
	if freshDecoded.ComputeDigest() != fresh.Digest {
		t.Fatalf("contractDigest must be part of the lock digest: %s != %s", freshDecoded.ComputeDigest(), fresh.Digest)
	}
}

// TestResolveContractDigest proves the resolver fills contractDigest on the
// probe request and the release lock parameter, that two runs are identical,
// and that the probe-plan digest covers the field (C5 A9).
func TestResolveContractDigest(t *testing.T) {
	catalog := testCatalog(t)
	p, ok := catalog.LookupVersion("db.engine.version", 1)
	if !ok {
		t.Fatal("db.engine.version v1 missing")
	}
	wantDigest := paramcatalog.ContractDigest(p)
	if wantDigest == "" {
		t.Fatal("contract digest is empty")
	}

	in := input(t, []supply.ProviderCandidate{provider()}, nil, host())
	first, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	second, err := supply.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	if first.ProbePlan.Digest != second.ProbePlan.Digest {
		t.Fatalf("probe plan digest changed between identical runs: %s != %s", first.ProbePlan.Digest, second.ProbePlan.Digest)
	}
	if len(first.ProbePlan.Requests) != 1 {
		t.Fatalf("probe requests = %+v, want 1", first.ProbePlan.Requests)
	}
	if got := first.ProbePlan.Requests[0].ContractDigest; got != wantDigest {
		t.Fatalf("probe request contractDigest = %q, want %q", got, wantDigest)
	}

	var lockParameter *supply.LockParameter
	for i := range first.ReleaseLock.Parameters {
		if first.ReleaseLock.Parameters[i].ID == "db.engine.version" {
			lockParameter = &first.ReleaseLock.Parameters[i]
		}
	}
	if lockParameter == nil {
		t.Fatalf("release lock parameters = %+v, want db.engine.version", first.ReleaseLock.Parameters)
	}
	if lockParameter.ContractDigest != wantDigest {
		t.Fatalf("lock parameter contractDigest = %q, want %q", lockParameter.ContractDigest, wantDigest)
	}

	// The probe-plan digest covers the field: a different contract digest is a
	// different request contract.
	altered := first.ProbePlan
	altered.Requests = append([]supply.ProbeRequest(nil), first.ProbePlan.Requests...)
	altered.Requests[0].ContractDigest = "sha256:other"
	if altered.ComputeDigest() == first.ProbePlan.ComputeDigest() {
		t.Fatal("probe-plan digest does not cover contractDigest")
	}
}

// TestSR2V2ContractDigestInProbeRequest proves the opaque contractDigest field
// carries the v2 contract digest and the probe-plan digest covers it. The wire
// shape is unchanged; only the digest value is new.
func TestSR2V2ContractDigestInProbeRequest(t *testing.T) {
	min := int64(0)
	max := int64(10)
	v2 := paramcatalog.Parameter{
		ID:             "sr2.digest.v2",
		DisplayName:    "SR2 v2 digest",
		Description:    "test contract",
		SchemaVersion:  2,
		DigestVersion:  paramcatalog.DigestVersionV2,
		Type:           paramcatalog.TypeInteger,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindObserved,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Freshness:      "1h",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityProbeOnly,
		Constraints:    &paramcatalog.Constraints{Min: &min, Max: &max},
		Unit:           "By",
	}
	digest := paramcatalog.ContractDigest(v2)
	if digest == "" {
		t.Fatal("v2 contract digest is empty")
	}
	plan := supply.ProbePlan{
		SchemaVersion: 1, LockDigest: "sha256:lock", HostID: "h1",
		Requests: []supply.ProbeRequest{{
			ParameterID: v2.ID, ProviderRef: "ext.sr2@1",
			Placement: supply.PlacementHost, ContractDigest: digest,
		}},
	}
	plan.Normalize()
	if plan.Requests[0].ContractDigest != digest {
		t.Fatalf("probe request contractDigest = %q, want %q", plan.Requests[0].ContractDigest, digest)
	}
	altered := plan
	altered.Requests = append([]supply.ProbeRequest(nil), plan.Requests...)
	altered.Requests[0].ContractDigest = "sha256:other"
	if altered.ComputeDigest() == plan.ComputeDigest() {
		t.Fatal("probe-plan digest does not cover the v2 contract digest")
	}
}
