package paramcatalog

// SR4: the embedded floor is v2. These tests pin the v2 floor golden (document,
// version, every contract digest) and prove the seven deprecated v1 twins stay
// resolvable with their frozen SR0 contract digests. The v1 floor bytes are
// kept in catalog_v1.json as the rollback source. The plan is
// docs/superpowers/plans/2026-12-16-parameter-catalog-semantic-contract-v2.md.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

const (
	srFloorV2File      = "sr_floor_v2.json"
	srFloorV2UpdateEnv = "SR_FLOOR_V2_UPDATE"
	srFloorV2Captured  = "SR4 embedded floor v2 (2026-12-16)"
)

// srV1FloorContractDigests are the frozen SR0 v1 contract digests (main@337f283,
// pre-SR1). SR4 keeps the v1 twins byte-identical, so a change here is a v1
// contract move, not a v2 floor change.
var srV1FloorContractDigests = map[string]string{
	"app.config.counter": "34af8e9fd6413e2fb258b2e90853cd3966cf6fe5565e4391c12fe134f07448d0",
	"app.registry.build": "71b44b438e7b4fc486f922afbfad18f27d95e6f98954d82fb90965cf1448f559",
	"app.version.line":   "e2642cb8a73922c5179d68e10da4c7ee8d75f385f5ebfef827c3193a2614df01",
	"db.engine.version":  "3e4c1249b2497dab731fc38a296fa4dd1e6e26ceec4b2afcdc0b98027eaf5da8",
	"os.build":           "decc14c9a8114f523ad20be43da5bf967aad5872576ae11b8c52f2cf4454102b",
	"os.hostname":        "c52db0eb29e4d439d9c4a245e373f44b2b6db67b1c3ae22e5bfae41f4b325609",
	"sql.shared":         "9080cab273b29d321abdaa4f4a13aabe806de561259c6f0826059d1e7c14e747",
}

// srV1FloorVersion is the frozen SR0 embedded floor digest. It is the previous
// embedded floor the store migration detects.
const srV1FloorVersion = "2525e27187eb3cca7eecb1f35f1733be96507764494b95e5833f714fa35aa520"

type srFloorV2Contract struct {
	ID            string `json:"id"`
	SchemaVersion int    `json:"schemaVersion"`
	Lifecycle     string `json:"lifecycle"`
	DigestVersion int    `json:"digestVersion"`
	ReplacedBy    int    `json:"replacedBy,omitempty"`
	Digest        string `json:"digest"`
}

type srFloorV2Golden struct {
	CapturedFrom    string              `json:"capturedFrom"`
	EmbeddedVersion string              `json:"embeddedVersion"`
	V1FloorVersion  string              `json:"v1FloorVersion"`
	Canonical       string              `json:"canonical"`
	Contracts       []srFloorV2Contract `json:"contracts"`
}

func srFloorV2Read(t *testing.T, value any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", srFloorV2File))
	if err != nil {
		t.Fatalf("read %s (run with %s=1 once): %v", srFloorV2File, srFloorV2UpdateEnv, err)
	}
	if err := json.Unmarshal(raw, value); err != nil {
		t.Fatalf("parse %s: %v", srFloorV2File, err)
	}
}

// TestFloorV2Golden is SR4.1: catalog.json parses as a v2 document, every active
// contract is v2/digestVersion 2, the deprecated v1 twins are present with
// replacedBy 2, and the canonical bytes and digests are stable.
func TestFloorV2Golden(t *testing.T) {
	floor, err := Load()
	if err != nil {
		t.Fatalf("load the embedded floor: %v", err)
	}
	if floor.SchemaVersion != SchemaVersionV2 {
		t.Fatalf("embedded floor schemaVersion = %d, want %d", floor.SchemaVersion, SchemaVersionV2)
	}
	if len(floor.Parameters) != 14 {
		t.Fatalf("embedded floor has %d contracts, want 14", len(floor.Parameters))
	}
	canonical, err := Canonical(floor)
	if err != nil {
		t.Fatalf("canonical floor: %v", err)
	}
	version := EmbeddedVersion()
	if version == "" || version == srV1FloorVersion {
		t.Fatalf("EmbeddedVersion = %q, want a new v2 floor digest", version)
	}

	contracts := make([]srFloorV2Contract, 0, len(floor.Parameters))
	active := 0
	deprecated := 0
	for _, p := range floor.Parameters {
		contracts = append(contracts, srFloorV2Contract{
			ID:            p.ID,
			SchemaVersion: p.SchemaVersion,
			Lifecycle:     p.Lifecycle,
			DigestVersion: p.DigestVersion,
			ReplacedBy:    p.ReplacedBy,
			Digest:        ContractDigest(p),
		})
		switch p.SchemaVersion {
		case 2:
			if p.Lifecycle != LifecycleActive || p.DigestVersion != DigestVersionV2 {
				t.Fatalf("%s@2 = lifecycle %q digestVersion %d, want active/digestVersion 2", p.ID, p.Lifecycle, p.DigestVersion)
			}
			if p.Constraints == nil && p.Type != TypeBoolean && p.Type != TypeJSON {
				// The floor's v2 contracts all carry at least one planned
				// constraint; a missing object is a content regression.
				t.Fatalf("%s@2 has no constraints", p.ID)
			}
			if p.Domain != "" {
				t.Fatalf("%s@2 carries the v1-only domain %q", p.ID, p.Domain)
			}
			active++
		case 1:
			if p.Lifecycle != LifecycleDeprecated || p.DigestVersion != 0 || p.ReplacedBy != 2 {
				t.Fatalf("%s@1 = lifecycle %q digestVersion %d replacedBy %d, want deprecated/0/2",
					p.ID, p.Lifecycle, p.DigestVersion, p.ReplacedBy)
			}
			if _, ok := floor.LookupVersion(p.ID, 2); !ok {
				t.Fatalf("%s@1 has no v2 twin", p.ID)
			}
			deprecated++
		default:
			t.Fatalf("%s has unexpected schemaVersion %d", p.ID, p.SchemaVersion)
		}
	}
	if active != 7 || deprecated != 7 {
		t.Fatalf("floor has %d active v2 / %d deprecated v1 contracts, want 7/7", active, deprecated)
	}
	for _, id := range []string{
		"app.config.counter", "app.registry.build", "app.version.line", "db.engine.version",
		"os.build", "os.hostname", "sql.shared",
	} {
		if _, ok := floor.LookupVersion(id, 2); !ok {
			t.Fatalf("active v2 contract %s@2 is missing", id)
		}
	}
	sort.Slice(contracts, func(i, j int) bool {
		if contracts[i].ID != contracts[j].ID {
			return contracts[i].ID < contracts[j].ID
		}
		return contracts[i].SchemaVersion < contracts[j].SchemaVersion
	})

	want := srFloorV2Golden{
		CapturedFrom:    srFloorV2Captured,
		EmbeddedVersion: version,
		V1FloorVersion:  srV1FloorVersion,
		Canonical:       string(canonical),
		Contracts:       contracts,
	}
	if os.Getenv(srFloorV2UpdateEnv) != "" {
		raw, err := json.MarshalIndent(want, "", "  ")
		if err != nil {
			t.Fatalf("marshal %s: %v", srFloorV2File, err)
		}
		raw = append(raw, '\n')
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatalf("create testdata: %v", err)
		}
		if err := os.WriteFile(filepath.Join("testdata", srFloorV2File), raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", srFloorV2File, err)
		}
		t.Logf("updated %s", srFloorV2File)
	}
	var got srFloorV2Golden
	srFloorV2Read(t, &got)
	if got.EmbeddedVersion != want.EmbeddedVersion {
		t.Fatalf("EmbeddedVersion = %q, want golden %q", want.EmbeddedVersion, got.EmbeddedVersion)
	}
	if got.V1FloorVersion != want.V1FloorVersion {
		t.Fatalf("v1FloorVersion = %q, want golden %q", want.V1FloorVersion, got.V1FloorVersion)
	}
	if got.Canonical != want.Canonical {
		t.Fatalf("canonical floor moved:\n got %s\nwant %s", want.Canonical, got.Canonical)
	}
	if len(got.Contracts) != len(want.Contracts) {
		t.Fatalf("golden has %d contracts, floor has %d", len(got.Contracts), len(want.Contracts))
	}
	for i, contract := range got.Contracts {
		if contract != want.Contracts[i] {
			t.Fatalf("contract golden[%d] = %+v, want %+v", i, contract, want.Contracts[i])
		}
	}
}

// TestFloorV1DigestsStillAvailable is SR4.2/A1: the seven v1 twins remain
// resolvable for old locks and keep their frozen SR0 contract digests, and the
// v1 floor bytes are still embedded as the rollback source.
func TestFloorV1DigestsStillAvailable(t *testing.T) {
	floor, err := Load()
	if err != nil {
		t.Fatalf("load the embedded floor: %v", err)
	}
	v1, err := LoadV1Floor()
	if err != nil {
		t.Fatalf("load the v1 floor: %v", err)
	}
	if got := V1FloorVersion(); got != srV1FloorVersion {
		t.Fatalf("V1FloorVersion = %q, want the frozen SR0 floor %q", got, srV1FloorVersion)
	}
	if v1.SchemaVersion != SchemaVersionV1 {
		t.Fatalf("v1 floor schemaVersion = %d, want %d", v1.SchemaVersion, SchemaVersionV1)
	}
	if len(v1.Parameters) != 7 {
		t.Fatalf("v1 floor has %d contracts, want 7", len(v1.Parameters))
	}
	for _, p := range v1.Parameters {
		if p.Lifecycle != LifecycleActive {
			t.Fatalf("v1 floor %s@%d is %q, want active", p.ID, p.SchemaVersion, p.Lifecycle)
		}
	}
	for id, want := range srV1FloorContractDigests {
		p, ok := floor.LookupVersion(id, 1)
		if !ok {
			t.Fatalf("v1 twin %s@1 is absent from the v2 floor", id)
		}
		if p.Lifecycle != LifecycleDeprecated || p.ReplacedBy != 2 {
			t.Fatalf("v1 twin %s@1 = %q/replacedBy %d, want deprecated/2", id, p.Lifecycle, p.ReplacedBy)
		}
		if got := ContractDigest(p); got != want {
			t.Fatalf("v1 twin %s@1 digest = %q, want the frozen SR0 digest %q", id, got, want)
		}
		frozen, ok := v1.LookupVersion(id, 1)
		if !ok {
			t.Fatalf("v1 floor %s@1 is missing", id)
		}
		if got := ContractDigest(frozen); got != want {
			t.Fatalf("v1 floor %s@1 digest = %q, want %q", id, got, want)
		}
		active, ok := floor.Lookup(id)
		if !ok || active.SchemaVersion != 2 {
			t.Fatalf("Lookup(%s) = %+v/%t, want the active v2 contract", id, active, ok)
		}
	}
}
