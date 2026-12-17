package store

import (
	"errors"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
)

// TestSR2V1ContractIdentityImmutability is SR2/A5: kind and unit changes at an
// existing v1 (id, schemaVersion) are rejected even though the v1 contract
// digest excludes them; metadata-only re-proposals are accepted (not persisted
// on a served row until the SR3/SR5 governance path).
func TestSR2V1ContractIdentityImmutability(t *testing.T) {
	db, ctx := scratchDB(t, "sr2_contract_identity")
	seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	id := admissionTestID("test.sr2.identity.")
	v1 := admissionTestParameter(id, 1)
	v1.Unit = "anything" // v1 free text
	insertParameterAdmission(t, db, v1, admission.ParameterAdmitted, "seat:catalog-owner")

	propose := func(contract paramcatalog.Parameter) error {
		_, err := db.ProposeParameter(ctx, ProposalInput{
			Contract:     contract,
			Actor:        "user:publisher",
			ProposerKind: ProposerKindOperator,
		})
		return err
	}

	changed := v1
	changed.Kind = paramcatalog.KindDerived
	if err := propose(changed); !errors.Is(err, ErrContractImmutable) {
		t.Fatalf("kind change: got %v, want ErrContractImmutable", err)
	}

	changed = v1
	changed.Unit = "s"
	if err := propose(changed); !errors.Is(err, ErrContractImmutable) {
		t.Fatalf("unit change: got %v, want ErrContractImmutable", err)
	}

	changed = v1
	changed.DisplayName = "renamed"
	changed.Description = "new description"
	if err := propose(changed); err != nil {
		t.Fatalf("metadata-only re-proposal rejected: %v", err)
	}
	row, found, err := db.GetParameterAdmission(ctx, id, 1)
	if err != nil || !found {
		t.Fatalf("read the metadata row: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterAdmitted {
		t.Fatalf("metadata re-proposal moved the row to %q", row.State)
	}

	// The owner amendment path uses the same identity projection.
	changed = v1
	changed.Kind = paramcatalog.KindDerived
	if _, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "deprecate",
		Actor: "admin-user", Admin: true, Contract: &changed,
	}); !errors.Is(err, ErrContractImmutable) {
		t.Fatalf("transition kind change: got %v, want ErrContractImmutable", err)
	}
	changed = v1
	changed.Unit = "s"
	if _, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "deprecate",
		Actor: "admin-user", Admin: true, Contract: &changed,
	}); !errors.Is(err, ErrContractImmutable) {
		t.Fatalf("transition unit change: got %v, want ErrContractImmutable", err)
	}
	row, found, err = db.GetParameterAdmission(ctx, id, 1)
	if err != nil || !found {
		t.Fatalf("read the row after rejected transitions: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterAdmitted {
		t.Fatalf("a rejected transition moved the row to %q", row.State)
	}
}
