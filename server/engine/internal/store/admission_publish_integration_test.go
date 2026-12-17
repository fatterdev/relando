package store

// C5/M4 work 2: the pack asset, its manifest index, and the admission
// proposals commit in one transaction, and re-publishing the same immutable
// content is idempotent. Each test runs in its own scratch database
// (TEST_DATABASE_URL is the admin DSN) and skips without it.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
)

// publishProposalManifest is a valid v2 probe pack manifest whose provides edge
// names a contract that is not in the embedded floor.
func publishProposalManifest(t *testing.T, packID, parameterID string) packmanifest.Manifest {
	t.Helper()
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersionV2,
		ID:           packID,
		Rev:          1,
		Kind:         "probe",
		Capabilities: []string{"tool_run"},
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: parameterID, SchemaVersion: 1, Type: paramcatalog.TypeString,
		}}},
		Probes: []packmanifest.Probe{{
			Parameter: parameterID, Kind: packmanifest.ProbeKindCommand, Tool: "hostname",
			Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: paramcatalog.TypeString},
			Capabilities: []string{"tool_run"},
		}},
	}
	if err := packmanifest.Validate(&manifest); err != nil {
		t.Fatalf("test pack manifest %s@1: %v", packID, err)
	}
	return manifest
}

// publishProposalContract is the proposal the pack edge contributes.
func publishProposalContract(parameterID string) paramcatalog.Parameter {
	return paramcatalog.Parameter{
		ID:             parameterID,
		DisplayName:    parameterID,
		Description:    "Proposed by a test pack",
		SchemaVersion:  1,
		Type:           paramcatalog.TypeString,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindObserved,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Freshness:      "1h",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityProbeOnly,
	}
}

func testContentHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func auditCount(t *testing.T, db *DB, action, subject string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var count int
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event WHERE action=$1 AND subject=$2`,
		action, subject).Scan(&count); err != nil {
		t.Fatalf("count %s audit events for %s: %v", action, subject, err)
	}
	return count
}

func admissionRowCount(t *testing.T, db *DB, table, parameterID string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var count int
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM `+table+` WHERE parameter_id=$1`, parameterID).Scan(&count); err != nil {
		t.Fatalf("count %s for %s: %v", table, parameterID, err)
	}
	return count
}

// TestPublishExecutorWithProposals proves the pack and its proposals commit
// together, a re-publish duplicates nothing, a revoked edge is never
// resurrected, and a proposal failure rolls the pack back.
func TestPublishExecutorWithProposals(t *testing.T) {
	db, ctx := scratchDB(t, "publish_proposals")
	seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	parameterID := admissionTestID("test.m4.publish.")
	packID := "ext.test.publish"
	manifest := publishProposalManifest(t, packID, parameterID)
	index, err := BuildExtensionManifest(packID, 1, manifest)
	if err != nil {
		t.Fatalf("build the manifest index: %v", err)
	}
	contract := publishProposalContract(parameterID)
	asset := ExecutorAssetRow{ID: packID, Rev: 1, ContentHash: testContentHash(packID), Format: "archive"}
	proposals := []ProposalInput{{
		Contract: contract, Actor: "lab:publish", ProposerKind: ProposerKindPack,
		PackID: packID, PackRev: 1, Justification: "pack publish",
	}}
	edges := []ProviderProposal{{
		ParameterID: parameterID, SchemaVersion: 1, PackID: packID, Rev: 1,
		Capabilities: []string{"tool_run"}, RiskClass: "high",
		Proposer: "lab:publish", Justification: "pack publish",
	}}
	if err := db.PublishExecutorWithManifestAndProposals(ctx, asset, index, proposals, edges); err != nil {
		t.Fatalf("publish the pack with proposals: %v", err)
	}

	if got := admissionRowCount(t, db, "rm.parameter_admission", parameterID); got != 1 {
		t.Fatalf("parameter admission rows = %d, want 1", got)
	}
	row, found, err := db.GetParameterAdmission(ctx, parameterID, 1)
	if err != nil || !found {
		t.Fatalf("read the proposed contract: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterProposed || row.ProposerKind != ProposerKindPack ||
		row.PackID != packID || row.Proposer != "lab:publish" {
		t.Fatalf("proposed row = %+v", row)
	}
	if got := admissionRowCount(t, db, "rm.provider_admission", parameterID); got != 1 {
		t.Fatalf("provider admission rows = %d, want 1", got)
	}
	provider, found, err := db.GetProviderAdmission(ctx, parameterID, 1, packID, 1)
	if err != nil || !found {
		t.Fatalf("read the proposed provider edge: found=%t err=%v", found, err)
	}
	if provider.State != admission.ProviderProposed || provider.RiskClass != "high" ||
		provider.ContractDigest != row.ContractDigest {
		t.Fatalf("proposed provider edge = %+v", provider)
	}
	if got := auditCount(t, db, "parameter.propose", AdmissionSubject(parameterID, 1)); got != 1 {
		t.Fatalf("parameter.propose audit events = %d, want 1", got)
	}
	if got := auditCount(t, db, "provider.propose", AdmissionSubject(parameterID, 1)); got != 1 {
		t.Fatalf("provider.propose audit events = %d, want 1", got)
	}

	// Re-publishing the same immutable content writes nothing new.
	if err := db.PublishExecutorWithManifestAndProposals(ctx, asset, index, proposals, edges); err != nil {
		t.Fatalf("re-publish the same pack: %v", err)
	}
	if got := admissionRowCount(t, db, "rm.parameter_admission", parameterID); got != 1 {
		t.Fatalf("re-publish duplicated the contract proposal (%d rows)", got)
	}
	if got := admissionRowCount(t, db, "rm.provider_admission", parameterID); got != 1 {
		t.Fatalf("re-publish duplicated the provider edge (%d rows)", got)
	}
	if got := auditCount(t, db, "parameter.propose", AdmissionSubject(parameterID, 1)); got != 1 {
		t.Fatalf("re-publish appended a parameter.propose audit (%d events)", got)
	}
	if got := auditCount(t, db, "provider.propose", AdmissionSubject(parameterID, 1)); got != 1 {
		t.Fatalf("re-publish appended a provider.propose audit (%d events)", got)
	}

	// A revoked edge is a security action: a re-publish never resurrects it.
	if _, err := db.Pool.Exec(ctx, `
		UPDATE rm.provider_admission SET state=$1
		WHERE parameter_id=$2 AND schema_version=1 AND pack_id=$3 AND rev=1`,
		admission.ProviderRevoked, parameterID, packID); err != nil {
		t.Fatalf("revoke the provider edge: %v", err)
	}
	if err := db.PublishExecutorWithManifestAndProposals(ctx, asset, index, proposals, edges); err != nil {
		t.Fatalf("re-publish after a revocation: %v", err)
	}
	provider, found, err = db.GetProviderAdmission(ctx, parameterID, 1, packID, 1)
	if err != nil || !found {
		t.Fatalf("read the revoked edge: found=%t err=%v", found, err)
	}
	if provider.State != admission.ProviderRevoked {
		t.Fatalf("re-publish resurrected a revoked edge: state=%q", provider.State)
	}

	// An invalid proposal fails the whole publish: no asset, no manifest, no
	// partial proposal.
	badID := admissionTestID("test.m4.publishbad.")
	badPackID := "ext.test.publish.bad"
	badManifest := publishProposalManifest(t, badPackID, badID)
	badIndex, err := BuildExtensionManifest(badPackID, 1, badManifest)
	if err != nil {
		t.Fatalf("build the invalid-proposal manifest index: %v", err)
	}
	badContract := publishProposalContract(badID)
	badContract.Owner = "" // invalid: the owner gate fails closed
	err = db.PublishExecutorWithManifestAndProposals(ctx,
		ExecutorAssetRow{ID: badPackID, Rev: 1, ContentHash: testContentHash(badPackID), Format: "archive"},
		badIndex,
		[]ProposalInput{{
			Contract: badContract, Actor: "lab:publish", ProposerKind: ProposerKindPack,
			PackID: badPackID, PackRev: 1,
		}},
		[]ProviderProposal{{
			ParameterID: badID, SchemaVersion: 1, PackID: badPackID, Rev: 1, Proposer: "lab:publish",
		}})
	if err == nil {
		t.Fatal("a proposal without an owner must fail the publish")
	}
	for _, query := range []string{
		`SELECT count(*) FROM rm.executor_asset WHERE executor_id=$1`,
		`SELECT count(*) FROM rm.extension_manifest WHERE pack_id=$1`,
	} {
		var count int
		if err := db.Pool.QueryRow(ctx, query, badPackID).Scan(&count); err != nil {
			t.Fatalf("count the rolled-back pack rows: %v", err)
		}
		if count != 0 {
			t.Fatalf("a failed proposal left %d rows behind (%s)", count, query)
		}
	}
	if got := admissionRowCount(t, db, "rm.parameter_admission", badID); got != 0 {
		t.Fatalf("a failed proposal left %d parameter rows", got)
	}

	// The no-proposals wrapper still publishes a pack without an admission row.
	plainPackID := "ext.test.publish.plain"
	plainManifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion, ID: plainPackID, Rev: 1,
		Capabilities: []string{"fs_read"},
		Executors:    []packmanifest.ExecutorEntry{{ID: plainPackID + ":engine", Module: "engines/engine.wasm"}},
	}
	plainIndex, err := BuildExtensionManifest(plainPackID, 1, plainManifest)
	if err != nil {
		t.Fatalf("build the plain manifest index: %v", err)
	}
	if err := db.PublishExecutorWithManifest(ctx,
		ExecutorAssetRow{ID: plainPackID, Rev: 1, ContentHash: testContentHash(plainPackID), Format: "archive"},
		plainIndex); err != nil {
		t.Fatalf("publish a pack without proposals: %v", err)
	}
}
