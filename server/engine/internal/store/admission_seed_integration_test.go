package store

// C5/M4 (M4.8): the legacy provider admission seed. A pack pinned before M4
// has no provider admission row, so the observation gate would fence it. The
// startup seeder inserts one admitted row per enabled pin whose probe contract
// is in the seeded catalog, audited with source: migration. The tests run in a
// scratch database (TEST_DATABASE_URL) and skip without it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

// seedPackAsset publishes one archive pack with its validated manifest index and
// pins it enabled, so the seeder sees a pre-M4 pin.
func seedPackAsset(t *testing.T, db *DB, ctx context.Context, packID string, manifest packmanifest.Manifest) {
	t.Helper()
	index, err := BuildExtensionManifest(packID, manifest.Rev, manifest)
	if err != nil {
		t.Fatalf("build manifest %s@%d: %v", packID, manifest.Rev, err)
	}
	sum := sha256.Sum256([]byte(packID))
	if err := db.PublishExecutorWithManifest(ctx, ExecutorAssetRow{
		ID: packID, Rev: manifest.Rev, ContentHash: hex.EncodeToString(sum[:]), Format: "archive",
	}, index); err != nil {
		t.Fatalf("publish pack %s@%d: %v", packID, manifest.Rev, err)
	}
	if _, err := db.UpsertExtensionPin(ctx, ExtensionPin{PackID: packID, PinnedRev: manifest.Rev, Enabled: true}); err != nil {
		t.Fatalf("pin pack %s@%d: %v", packID, manifest.Rev, err)
	}
}

// probePackManifest is a v2 probe pack with one provides edge and one probe.
func probePackManifest(packID string, contract packmanifest.ParameterContract, probe packmanifest.Probe, capabilities []string) packmanifest.Manifest {
	return packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersionV2,
		ID:           packID,
		Rev:          1,
		Kind:         "probe",
		Capabilities: capabilities,
		Parameters:   &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{contract}},
		Probes:       []packmanifest.Probe{probe},
	}
}

// TestSeedLegacyProviderAdmissions is M4.8: an enabled pre-M4 pin whose edge is
// in the seeded catalog gets exactly one admitted provider row, a re-run is a
// no-op, and a pin with no catalog edge is left without a row (fail closed).
func TestSeedLegacyProviderAdmissions(t *testing.T) {
	db, ctx := scratchDB(t, "legacy_provider_seed")
	seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	// Low risk: a sql_query probe for the endpoint-scoped db.engine.version.
	lowPack := admissionTestID("ext.test.seed.low.")
	seedPackAsset(t, db, ctx, lowPack, probePackManifest(lowPack,
		packmanifest.ParameterContract{
			ID: "db.engine.version", SchemaVersion: 1,
			EndpointKinds: []string{"sqlserver"}, Type: "version",
		},
		packmanifest.Probe{
			Parameter: "db.engine.version", Kind: packmanifest.ProbeKindSQLQuery,
			EndpointKind: "sqlserver", Query: "SELECT SERVERPROPERTY('ProductVersion')",
			Output:       &packmanifest.ProbeOutput{Column: 0, Type: "version"},
			Capabilities: []string{"store_read"},
		},
		[]string{"store_read"}))

	// High risk: a command probe for os.hostname with tool_run.
	highPack := admissionTestID("ext.test.seed.high.")
	seedPackAsset(t, db, ctx, highPack, probePackManifest(highPack,
		packmanifest.ParameterContract{ID: "os.hostname", SchemaVersion: 1, Type: "string"},
		packmanifest.Probe{
			Parameter: "os.hostname", Kind: packmanifest.ProbeKindCommand,
			Tool:         "hostname",
			Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "string"},
			Capabilities: []string{"tool_run"},
		},
		[]string{"tool_run"}))

	// A pin whose provides edge names no admission row is left without a row.
	unknownPack := admissionTestID("ext.test.seed.unknown.")
	seedPackAsset(t, db, ctx, unknownPack, probePackManifest(unknownPack,
		packmanifest.ParameterContract{ID: "test.seed.notacontract", SchemaVersion: 1, Type: "string"},
		packmanifest.Probe{
			Parameter: "test.seed.notacontract", Kind: packmanifest.ProbeKindCommand,
			Tool:         "hostname",
			Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "string"},
			Capabilities: []string{"tool_run"},
		},
		[]string{"tool_run"}))

	inserted, err := db.SeedLegacyProviderAdmissions(ctx)
	if err != nil {
		t.Fatalf("seed legacy provider admissions: %v", err)
	}
	if inserted != 2 {
		t.Fatalf("seeded %d provider rows, want 2 (low + high; the unknown edge is skipped)", inserted)
	}

	low, found, err := db.GetProviderAdmission(ctx, "db.engine.version", 1, lowPack, 1)
	if err != nil || !found {
		t.Fatalf("low provider row: found=%t err=%v", found, err)
	}
	if low.State != supply.ProviderStateAdmitted {
		t.Fatalf("low state = %q, want admitted", low.State)
	}
	if low.RiskClass != "low" || low.DecisionBy != AdmissionSystemActor || low.ProposedBy != AdmissionSystemActor {
		t.Fatalf("low provenance = %q/%q/%q", low.RiskClass, low.ProposedBy, low.DecisionBy)
	}
	if low.DecidedAt == nil {
		t.Fatal("low provider row has no decided_at")
	}
	if len(low.Capabilities) != 1 || low.Capabilities[0] != "store_read" {
		t.Fatalf("low capabilities = %v, want [store_read]", low.Capabilities)
	}
	floor, ok := embeddedFloorCatalog(t).LookupVersion("db.engine.version", 1)
	if !ok {
		t.Fatal("db.engine.version@1 is not in the embedded floor")
	}
	if low.ContractDigest == "" || low.ContractDigest != paramcatalog.ContractDigest(floor) {
		t.Fatalf("low contract digest = %q, want the parameter's digest", low.ContractDigest)
	}

	high, found, err := db.GetProviderAdmission(ctx, "os.hostname", 1, highPack, 1)
	if err != nil || !found {
		t.Fatalf("high provider row: found=%t err=%v", found, err)
	}
	if high.RiskClass != "high" || high.State != supply.ProviderStateAdmitted {
		t.Fatalf("high row = %+v, want admitted/high", high)
	}

	if _, found, err := db.GetProviderAdmission(ctx, "test.seed.notacontract", 1, unknownPack, 1); err != nil || found {
		t.Fatalf("unknown edge got a provider row: found=%t err=%v", found, err)
	}

	// The seed is audited with source: migration.
	var audits int
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event
		WHERE action='provider.admit' AND actor=$1
		  AND payload->>'source'='migration'
		  AND subject='db.engine.version@1'`, AdmissionSystemActor).Scan(&audits); err != nil {
		t.Fatalf("read provider.admit audit: %v", err)
	}
	if audits != 1 {
		t.Fatalf("provider.admit audits = %d, want 1", audits)
	}

	// A re-run inserts nothing and never changes an existing edge.
	again, err := db.SeedLegacyProviderAdmissions(ctx)
	if err != nil {
		t.Fatalf("re-run the seed: %v", err)
	}
	if again != 0 {
		t.Fatalf("re-run inserted %d rows; the seed must be a no-op", again)
	}
}
