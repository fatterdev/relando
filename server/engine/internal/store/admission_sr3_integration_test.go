package store

// SR3 integration coverage: the control plane admits, serves and rolls back a
// v2 contract revision while the embedded floor stays v1. Each test runs in its
// own scratch database (TEST_DATABASE_URL is the admin DSN); without it the
// tests skip. The plan is
// docs/superpowers/plans/2026-12-16-parameter-catalog-semantic-contract-v2.md.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
)

// v2AdmissionTestParameter returns a valid v2 host-scoped observed integer
// contract owned by the catalog-owner seat.
func v2AdmissionTestParameter(id string, version int) paramcatalog.Parameter {
	min := int64(0)
	p := admissionTestParameter(id, version)
	p.Type = paramcatalog.TypeInteger
	p.DigestVersion = paramcatalog.DigestVersionV2
	p.Constraints = &paramcatalog.Constraints{Min: &min}
	p.Unit = "By"
	p.ConceptRefs = []paramcatalog.ConceptRef{{System: "sr3", ID: "v2"}}
	p.Examples = []any{0, 42}
	return p
}

// admitTestParameter drives one proposed contract through review and admission
// in the store, returning the committed transition result.
func admitTestParameter(t *testing.T, ctx context.Context, db *DB, contract paramcatalog.Parameter) ParameterTransitionResult {
	t.Helper()
	if _, err := db.ProposeParameter(ctx, ProposalInput{
		Contract:     contract,
		Actor:        "user:proposer",
		ProposerKind: ProposerKindOperator,
	}); err != nil {
		t.Fatalf("propose %s@%d: %v", contract.ID, contract.SchemaVersion, err)
	}
	if _, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: contract.ID, SchemaVersion: contract.SchemaVersion,
		Action: "review", Actor: "admin-user", Admin: true,
	}); err != nil {
		t.Fatalf("review %s@%d: %v", contract.ID, contract.SchemaVersion, err)
	}
	result, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: contract.ID, SchemaVersion: contract.SchemaVersion,
		Action: "admit", Actor: "admin-user", Admin: true,
	})
	if err != nil {
		t.Fatalf("admit %s@%d: %v", contract.ID, contract.SchemaVersion, err)
	}
	return result
}

// TestAdmissionV2Document is SR3.1: a v2 contract admits, the admission
// transition writes a v2 canonical revision, the stored document verifies, and
// the active revision serves the v2 contract.
func TestAdmissionV2Document(t *testing.T) {
	db, ctx := scratchDB(t, "sr3_admission_v2_document")
	floor := seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	contract := v2AdmissionTestParameter(admissionTestID("test.sr3.v2."), 1)
	result := admitTestParameter(t, ctx, db, contract)
	if result.Admission.State != admission.ParameterAdmitted {
		t.Fatalf("state = %q, want admitted", result.Admission.State)
	}
	if result.Revision.Digest == floor {
		t.Fatal("admitting a v2 contract did not advance the catalog revision")
	}
	if result.Revision.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("revision schemaVersion = %d, want 2", result.Revision.SchemaVersion)
	}

	// The stored revision is canonical, digest-verifying and v2.
	active, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil || !found {
		t.Fatalf("read the active revision: found=%t err=%v", found, err)
	}
	if err := validateCatalogRevision(active); err != nil {
		t.Fatalf("validateCatalogRevision(v2) = %v", err)
	}
	if active.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("stored schema_version = %d, want 2", active.SchemaVersion)
	}
	served, err := parseCatalogRevision(active)
	if err != nil {
		t.Fatalf("parse the active v2 revision: %v", err)
	}
	if served.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("served document schemaVersion = %d, want 2", served.SchemaVersion)
	}
	got, ok := served.LookupVersion(contract.ID, contract.SchemaVersion)
	if !ok {
		t.Fatalf("%s@%d is not served by the active revision", contract.ID, contract.SchemaVersion)
	}
	if got.DigestVersion != paramcatalog.DigestVersionV2 || got.Unit != "By" ||
		got.Constraints == nil || *got.Constraints.Min != 0 ||
		len(got.ConceptRefs) != 1 || len(got.Examples) != 2 {
		t.Fatalf("served v2 contract = %+v", got)
	}
	if want := paramcatalog.ContractDigest(contract); paramcatalog.ContractDigest(got) != want {
		t.Fatalf("served contract digest = %q, want %q", paramcatalog.ContractDigest(got), want)
	}

	// The admission row stores the whole v2 contract, not a v1 projection.
	row, found, err := db.GetParameterAdmission(ctx, contract.ID, contract.SchemaVersion)
	if err != nil || !found {
		t.Fatalf("read the admission row: found=%t err=%v", found, err)
	}
	if row.Contract.DigestVersion != paramcatalog.DigestVersionV2 ||
		row.Contract.Constraints == nil || row.Contract.Unit != "By" {
		t.Fatalf("stored admission contract = %+v", row.Contract)
	}
	if row.ContractDigest != paramcatalog.ContractDigest(contract) {
		t.Fatalf("stored contract digest = %q, want %q", row.ContractDigest, paramcatalog.ContractDigest(contract))
	}

	// The active catalog the Engine serves is the v2 revision.
	serving, err := db.activeCatalog(ctx)
	if err != nil {
		t.Fatalf("active catalog: %v", err)
	}
	if serving.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("serving catalog schemaVersion = %d, want 2", serving.SchemaVersion)
	}
}

// TestV2ProposalRecorded is SR3.2 at the store level: a v2 operator proposal is
// recorded with its v2 fields, an invalid v2 contract is a typed
// ErrContractInvalid with the named rule, and a v1 proposal keeps its exact
// shape and digest.
func TestV2ProposalRecorded(t *testing.T) {
	db, ctx := scratchDB(t, "sr3_v2_proposal")
	seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	id := admissionTestID("test.sr3.proposal.")
	contract := v2AdmissionTestParameter(id, 1)
	row, err := db.ProposeParameter(ctx, ProposalInput{
		Contract: contract, Actor: "user:proposer", ProposerKind: ProposerKindOperator,
	})
	if err != nil {
		t.Fatalf("propose a v2 contract: %v", err)
	}
	if row.State != admission.ParameterProposed {
		t.Fatalf("state = %q, want proposed", row.State)
	}
	// row.Contract is decoded from the stored jsonb, so the v2 fields surviving
	// here proves the column round-trips them.
	if row.Contract.DigestVersion != paramcatalog.DigestVersionV2 ||
		row.Contract.Constraints == nil || *row.Contract.Constraints.Min != 0 ||
		row.Contract.Unit != "By" || len(row.Contract.Examples) != 2 {
		t.Fatalf("recorded v2 contract = %+v", row.Contract)
	}
	if row.ContractDigest != paramcatalog.ContractDigest(contract) {
		t.Fatalf("contract digest = %q, want the v2 digest %q", row.ContractDigest, paramcatalog.ContractDigest(contract))
	}

	// A v2 semantic field without digestVersion 2 is the named v1/v2 rule.
	invalid := contract
	invalid.ID = admissionTestID("test.sr3.invalid.")
	invalid.DigestVersion = 0
	_, err = db.ProposeParameter(ctx, ProposalInput{
		Contract: invalid, Actor: "user:proposer", ProposerKind: ProposerKindOperator,
	})
	if !errors.Is(err, ErrContractInvalid) || !strings.Contains(err.Error(), "digestVersion 2 required for constraints") {
		t.Fatalf("invalid v2 proposal error = %v, want ErrContractInvalid/digestVersion 2 required", err)
	}
	invalid = contract
	invalid.ID = admissionTestID("test.sr3.invalidunit.")
	invalid.Unit = "sec"
	if _, err := db.ProposeParameter(ctx, ProposalInput{
		Contract: invalid, Actor: "user:proposer", ProposerKind: ProposerKindOperator,
	}); !errors.Is(err, ErrContractInvalid) || !strings.Contains(err.Error(), "not a known UCUM code") {
		t.Fatalf("unknown unit error = %v, want ErrContractInvalid/unit-unknown", err)
	}

	// A v1 proposal is unchanged: no digestVersion, no v2 fields, v1 digest.
	v1 := admissionTestParameter(admissionTestID("test.sr3.v1."), 1)
	v1Row, err := db.ProposeParameter(ctx, ProposalInput{
		Contract: v1, Actor: "user:proposer", ProposerKind: ProposerKindOperator,
	})
	if err != nil {
		t.Fatalf("propose a v1 contract: %v", err)
	}
	if v1Row.Contract.DigestVersion != 0 || v1Row.Contract.Constraints != nil ||
		v1Row.Contract.ConceptRefs != nil || v1Row.Contract.Examples != nil {
		t.Fatalf("v1 proposal gained v2 fields: %+v", v1Row.Contract)
	}
	if v1Row.ContractDigest != paramcatalog.ContractDigest(v1) {
		t.Fatalf("v1 contract digest = %q, want %q", v1Row.ContractDigest, paramcatalog.ContractDigest(v1))
	}

	// A pack-origin v2 proposal is recorded with the pack provenance and the
	// same v2 fields (the pack publish path calls this writer).
	packContract := v2AdmissionTestParameter(admissionTestID("test.sr3.pack."), 1)
	packRow, err := db.ProposeParameter(ctx, ProposalInput{
		Contract: packContract, Actor: "user:publisher", ProposerKind: ProposerKindPack,
		PackID: "ext.test.sr3", PackRev: 3, Justification: "pack publish",
	})
	if err != nil {
		t.Fatalf("propose a v2 pack contract: %v", err)
	}
	if packRow.ProposerKind != ProposerKindPack || packRow.PackID != "ext.test.sr3" || packRow.PackRev != 3 {
		t.Fatalf("pack provenance = %+v", packRow)
	}
	if packRow.Contract.DigestVersion != paramcatalog.DigestVersionV2 ||
		packRow.Contract.Constraints == nil || packRow.Contract.Unit != "By" {
		t.Fatalf("recorded pack v2 contract = %+v", packRow.Contract)
	}
}

// TestV2RevisionRollback is SR3.4/A10: deactivating the v2 revision and
// activating the v1 floor serves v1 again, and both revisions stay complete and
// digest-verifying (an old revision is never partially served).
func TestV2RevisionRollback(t *testing.T) {
	db, ctx := scratchDB(t, "sr3_v2_rollback")
	// SR4: the embedded floor is v2, so the rollback target is the frozen v1
	// floor revision (catalog_v1.json), seeded here as the pre-SR4 control plane.
	v1Digest := seedV1FloorActive(t, db, ctx)
	floor := seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	contract := v2AdmissionTestParameter(admissionTestID("test.sr3.rollback."), 1)
	result := admitTestParameter(t, ctx, db, contract)
	v2Digest := result.Revision.Digest
	if v2Digest == floor {
		t.Fatal("the v2 admission did not create a new revision")
	}

	// Deactivate v2 and activate the v1 floor: the Engine serves the v1 floor.
	if err := db.ActivateCatalogRevision(ctx, v1Digest); err != nil {
		t.Fatalf("reactivate the v1 floor: %v", err)
	}
	active, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil || !found {
		t.Fatalf("read the active v1 revision: found=%t err=%v", found, err)
	}
	if active.Digest != v1Digest || active.SchemaVersion != paramcatalog.SchemaVersionV1 {
		t.Fatalf("active revision = (%q, schema %d), want the v1 floor (%q, 1)",
			active.Digest, active.SchemaVersion, v1Digest)
	}
	v1Doc, err := parseCatalogRevision(active)
	if err != nil {
		t.Fatalf("parse the active v1 revision: %v", err)
	}
	if v1Doc.SchemaVersion != paramcatalog.SchemaVersionV1 {
		t.Fatalf("served document schemaVersion = %d, want 1", v1Doc.SchemaVersion)
	}
	if _, ok := v1Doc.LookupVersion(contract.ID, contract.SchemaVersion); ok {
		t.Fatal("the v1 floor serves the v2 contract after rollback")
	}

	// The v2 revision is still intact: immutable, canonical, digest-verifying.
	v2Rev, found, err := db.GetCatalogRevision(ctx, v2Digest)
	if err != nil || !found {
		t.Fatalf("read the v2 revision: found=%t err=%v", found, err)
	}
	if v2Rev.IsActive {
		t.Fatal("the v2 revision is still active after the rollback")
	}
	if err := validateCatalogRevision(v2Rev); err != nil {
		t.Fatalf("the v2 revision was partially served: %v", err)
	}
	v2Doc, err := parseCatalogRevision(v2Rev)
	if err != nil {
		t.Fatalf("parse the v2 revision: %v", err)
	}
	if _, ok := v2Doc.LookupVersion(contract.ID, contract.SchemaVersion); !ok {
		t.Fatal("the v2 revision lost the admitted contract")
	}

	// Reactivating v2 serves v2 again (the rollback is reversible).
	if err := db.ActivateCatalogRevision(ctx, v2Digest); err != nil {
		t.Fatalf("reactivate the v2 revision: %v", err)
	}
	serving, err := db.activeCatalog(ctx)
	if err != nil {
		t.Fatalf("active catalog after reactivation: %v", err)
	}
	if serving.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("serving catalog schemaVersion = %d, want 2", serving.SchemaVersion)
	}
	if _, ok := serving.LookupVersion(contract.ID, contract.SchemaVersion); !ok {
		t.Fatal("the reactivated v2 revision does not serve the contract")
	}
}

// TestTransitionAmendmentValidation proves an owner amendment is validated with
// the same one-parameter document validator as a proposal: an invalid v1 or v2
// amendment is a typed ErrContractInvalid (HTTP 422), the row keeps its previous
// contract, and a valid amendment is applied before admission.
func TestTransitionAmendmentValidation(t *testing.T) {
	db, ctx := scratchDB(t, "sr3_amendment_validation")
	seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	amend := func(id string, version int, contract *paramcatalog.Parameter, action string) error {
		t.Helper()
		_, err := db.TransitionParameter(ctx, ParameterTransitionInput{
			ParameterID: id, SchemaVersion: version, Action: action,
			Actor: "admin-user", Admin: true, Contract: contract,
		})
		return err
	}
	proposeAndReview := func(contract paramcatalog.Parameter) {
		t.Helper()
		if _, err := db.ProposeParameter(ctx, ProposalInput{
			Contract: contract, Actor: "user:proposer", ProposerKind: ProposerKindOperator,
		}); err != nil {
			t.Fatalf("propose %s@%d: %v", contract.ID, contract.SchemaVersion, err)
		}
		if err := amend(contract.ID, contract.SchemaVersion, nil, "review"); err != nil {
			t.Fatalf("review %s@%d: %v", contract.ID, contract.SchemaVersion, err)
		}
	}

	// A v2 amendment with an unknown unit is a typed 422 and is not applied.
	v2 := v2AdmissionTestParameter(admissionTestID("test.sr3.amend.v2."), 1)
	proposeAndReview(v2)
	invalid := v2
	invalid.Unit = "sec"
	err := amend(v2.ID, v2.SchemaVersion, &invalid, "admit")
	var contractErr ContractInvalidError
	if !errors.As(err, &contractErr) {
		t.Fatalf("invalid v2 amendment error = %v, want ContractInvalidError", err)
	}
	if contractErr.ParameterID != v2.ID || contractErr.SchemaVersion != v2.SchemaVersion || contractErr.Field != "unit" {
		t.Fatalf("invalid v2 amendment detail = %+v, want %s@%d field unit", contractErr, v2.ID, v2.SchemaVersion)
	}
	if !errors.Is(err, ErrContractInvalid) {
		t.Fatalf("invalid v2 amendment error = %v, want ErrContractInvalid", err)
	}
	row, found, err := db.GetParameterAdmission(ctx, v2.ID, v2.SchemaVersion)
	if err != nil || !found {
		t.Fatalf("read the row after a rejected amendment: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterInReview || row.Contract.Unit != "By" {
		t.Fatalf("a rejected amendment moved the row: state=%q unit=%q", row.State, row.Contract.Unit)
	}

	// A v1 contract amended with a v2-only field is rejected by the v2 document
	// rule, not silently stored.
	v1 := admissionTestParameter(admissionTestID("test.sr3.amend.v1."), 1)
	proposeAndReview(v1)
	v1Invalid := v1
	min := int64(0)
	v1Invalid.Constraints = &paramcatalog.Constraints{Min: &min}
	err = amend(v1.ID, v1.SchemaVersion, &v1Invalid, "admit")
	if !errors.As(err, &contractErr) || contractErr.Field != "digestVersion" ||
		!strings.Contains(contractErr.Detail, "digestVersion 2 required for constraints") {
		t.Fatalf("v1 constraint amendment = %+v, want digestVersion 2 required", err)
	}
	// A v1 amendment with a bad domain is rejected too.
	v1Invalid = v1
	v1Invalid.Domain = "["
	err = amend(v1.ID, v1.SchemaVersion, &v1Invalid, "admit")
	if !errors.As(err, &contractErr) || contractErr.Field != "domain" {
		t.Fatalf("v1 domain amendment = %+v, want field domain", err)
	}
	row, found, err = db.GetParameterAdmission(ctx, v1.ID, v1.SchemaVersion)
	if err != nil || !found {
		t.Fatalf("read the v1 row: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterInReview || row.Contract.Domain != "" {
		t.Fatalf("a rejected v1 amendment moved the row: state=%q domain=%q", row.State, row.Contract.Domain)
	}

	// A valid v1 metadata amendment is applied and admitted.
	validV1 := v1
	validV1.DisplayName = "amended display name"
	validV1.Description = "amended description"
	if err := amend(v1.ID, v1.SchemaVersion, &validV1, "admit"); err != nil {
		t.Fatalf("valid v1 amendment rejected: %v", err)
	}
	row, found, err = db.GetParameterAdmission(ctx, v1.ID, v1.SchemaVersion)
	if err != nil || !found {
		t.Fatalf("read the admitted v1 row: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterAdmitted || row.Contract.DisplayName != "amended display name" {
		t.Fatalf("valid v1 amendment not applied: state=%q displayName=%q", row.State, row.Contract.DisplayName)
	}

	// A valid v2 amendment (metadata) is applied and admitted.
	validV2 := v2
	validV2.ConceptRefs = append(validV2.ConceptRefs, paramcatalog.ConceptRef{System: "sr3", ID: "amended"})
	if err := amend(v2.ID, v2.SchemaVersion, &validV2, "admit"); err != nil {
		t.Fatalf("valid v2 amendment rejected: %v", err)
	}
	row, found, err = db.GetParameterAdmission(ctx, v2.ID, v2.SchemaVersion)
	if err != nil || !found {
		t.Fatalf("read the admitted v2 row: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterAdmitted || len(row.Contract.ConceptRefs) != 2 {
		t.Fatalf("valid v2 amendment not applied: state=%q conceptRefs=%v", row.State, row.Contract.ConceptRefs)
	}
}
