package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
	"github.com/google/uuid"
)

// C5/M3 integration coverage (M3.6-M3.10, A2/A4/A5/A7). Each test runs in its
// own scratch database (TEST_DATABASE_URL is the admin DSN), so it can mutate
// the active catalog revision and admission rows without racing another package
// that runs in parallel. Without TEST_DATABASE_URL the tests skip.

// admissionTestID returns a lowercase dotted id that is unique per run, so
// concurrent runs never share an admission row or a revision digest.
func admissionTestID(prefix string) string {
	return prefix + strings.ReplaceAll(uuid.NewString(), "-", "")
}

// admissionTestParameter returns a valid host-scoped manual contract owned by
// the catalog-owner seat.
func admissionTestParameter(id string, version int) paramcatalog.Parameter {
	return paramcatalog.Parameter{
		ID:             id,
		DisplayName:    "Admission integration test parameter",
		Description:    "Test-only contract; never part of the embedded floor.",
		SchemaVersion:  version,
		Type:           paramcatalog.TypeString,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindManual,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityManual,
	}
}

// insertParameterAdmission writes a test-only admission row directly, so a test
// can start from an arbitrary state without replaying the whole state machine.
func insertParameterAdmission(t *testing.T, db *DB, p paramcatalog.Parameter, state, owner string) {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal test contract %s@%d: %v", p.ID, p.SchemaVersion, err)
	}
	digest := paramcatalog.ContractDigest(p)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.parameter_admission (
			parameter_id, schema_version, state, contract_json, contract_digest,
			proposed_digest, owner, proposer, proposer_kind
		) VALUES ($1,$2,$3,$4,$5,$5,$6,'integration-test','test')
		ON CONFLICT (parameter_id, schema_version) DO UPDATE SET
			state = EXCLUDED.state,
			contract_json = EXCLUDED.contract_json,
			contract_digest = EXCLUDED.contract_digest,
			proposed_digest = EXCLUDED.proposed_digest,
			owner = EXCLUDED.owner,
			updated_at = now()`,
		p.ID, p.SchemaVersion, state, raw, digest, owner); err != nil {
		t.Fatalf("insert test admission %s@%d: %v", p.ID, p.SchemaVersion, err)
	}
}

// insertProviderAdmission writes a test-only provider edge in the proposed
// state.
func insertProviderAdmission(t *testing.T, db *DB, id string, schemaVersion int, packID string, rev int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.provider_admission (parameter_id, schema_version, pack_id, rev, state, proposed_by)
		VALUES ($1,$2,$3,$4,$5,'integration-test')
		ON CONFLICT (parameter_id, schema_version, pack_id, rev) DO UPDATE SET
			state = EXCLUDED.state, updated_at = now()`,
		id, schemaVersion, packID, rev, admission.ProviderProposed); err != nil {
		t.Fatalf("insert test provider admission %s@%d %s@%d: %v", id, schemaVersion, packID, rev, err)
	}
}

// ensureAdmissionBackfill makes the admission table match the active revision.
// Every test runs in its own scratch database, so the table starts empty and
// the first admission must not rebuild the document from zero rows (M3 decision
// 10).
func ensureAdmissionBackfill(t *testing.T, db *DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var rows int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM rm.parameter_admission`).Scan(&rows); err != nil {
		t.Fatalf("count parameter admissions: %v", err)
	}
	if rows > 0 {
		return
	}
	if _, err := db.BackfillParameterAdmissions(ctx); err != nil {
		t.Fatalf("backfill parameter admissions: %v", err)
	}
}

func embeddedFloorCatalog(t *testing.T) *paramcatalog.Catalog {
	t.Helper()
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load embedded catalog: %v", err)
	}
	return catalog
}

func containsID(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// TestAdmissionBackfill is M3.10 (SR4 lifecycle mapping): on the M2 seed with no
// admission rows the backfill creates one row per floor contract, mapping the
// active v2 contracts to admitted and the deprecated v1 twins to deprecated, the
// rebuilt document digest equals the active revision, and a re-run is a no-op.
func TestAdmissionBackfill(t *testing.T) {
	db, ctx := scratchDB(t, "admission_backfill")
	floor := seedFloorActive(t, db, ctx)
	floorCatalog := embeddedFloorCatalog(t)

	inserted, err := db.BackfillParameterAdmissions(ctx)
	if err != nil {
		t.Fatalf("backfill parameter admissions: %v", err)
	}
	if inserted != len(floorCatalog.Parameters) {
		t.Fatalf("backfill inserted %d rows, want %d (one per floor contract)",
			inserted, len(floorCatalog.Parameters))
	}

	rows, err := db.ListParameterAdmissions(ctx, AdmissionFilter{})
	if err != nil {
		t.Fatalf("list parameter admissions: %v", err)
	}
	if len(rows) != len(floorCatalog.Parameters) {
		t.Fatalf("admission rows=%d want %d", len(rows), len(floorCatalog.Parameters))
	}
	contracts := make([]admission.Contract, 0, len(rows))
	admitted, deprecated := 0, 0
	for _, row := range rows {
		floorParam, ok := floorCatalog.LookupVersion(row.ParameterID, row.SchemaVersion)
		if !ok {
			t.Fatalf("%s@%d is not an embedded floor contract", row.ParameterID, row.SchemaVersion)
		}
		wantState := admission.ParameterAdmitted
		if floorParam.Lifecycle == paramcatalog.LifecycleDeprecated {
			wantState = admission.ParameterDeprecated
		}
		if row.State != wantState {
			t.Fatalf("%s@%d state=%q want %q (lifecycle %q)",
				row.ParameterID, row.SchemaVersion, row.State, wantState, floorParam.Lifecycle)
		}
		switch row.State {
		case admission.ParameterAdmitted:
			admitted++
		case admission.ParameterDeprecated:
			deprecated++
		}
		if row.ProposerKind != "migration" || row.Proposer != AdmissionSystemActor || row.DecisionBy != AdmissionSystemActor {
			t.Fatalf("%s@%d migration provenance=%q/%q/%q", row.ParameterID, row.SchemaVersion,
				row.ProposerKind, row.Proposer, row.DecisionBy)
		}
		if row.DecidedAt == nil {
			t.Fatalf("%s@%d has no decided_at", row.ParameterID, row.SchemaVersion)
		}
		if row.ContractDigest != paramcatalog.ContractDigest(row.Contract) {
			t.Fatalf("%s@%d contract digest does not match the stored contract", row.ParameterID, row.SchemaVersion)
		}
		if row.Owner != row.Contract.Owner {
			t.Fatalf("%s@%d owner=%q contract owner=%q", row.ParameterID, row.SchemaVersion, row.Owner, row.Contract.Owner)
		}
		if !row.Impact.Empty() {
			t.Fatalf("%s@%d carries an impact without a retirement", row.ParameterID, row.SchemaVersion)
		}
		if floorParam.ReplacedBy != row.ReplacedBy {
			t.Fatalf("%s@%d replacedBy=%d want %d", row.ParameterID, row.SchemaVersion, row.ReplacedBy, floorParam.ReplacedBy)
		}
		contracts = append(contracts, admission.Contract{
			Parameter:  row.Contract,
			State:      row.State,
			ReplacedBy: row.ReplacedBy,
		})
	}
	if admitted != 7 || deprecated != 7 {
		t.Fatalf("backfill rows = %d admitted / %d deprecated, want 7/7", admitted, deprecated)
	}

	// The rebuilt document is byte-for-byte the active revision.
	_, _, rebuilt, err := admission.BuildDocument(floorCatalog, contracts)
	if err != nil {
		t.Fatalf("rebuild the catalog document from admissions: %v", err)
	}
	if rebuilt != floor {
		t.Fatalf("rebuilt document digest=%q want the active revision %q", rebuilt, floor)
	}
	active, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil {
		t.Fatalf("read the active revision: %v", err)
	}
	if !found || active.Digest != rebuilt {
		t.Fatalf("active revision=%q found=%t want the rebuilt document %q", active.Digest, found, rebuilt)
	}

	// Idempotent: a re-run inserts nothing.
	again, err := db.BackfillParameterAdmissions(ctx)
	if err != nil {
		t.Fatalf("re-run the backfill: %v", err)
	}
	if again != 0 {
		t.Fatalf("re-run inserted %d rows; the backfill must be a no-op", again)
	}

	// The backfill is audited with the revision and the parameter count.
	var audits int
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event
		WHERE action='vocabulary.backfill' AND actor=$1
		  AND payload->>'revision'=$2
		  AND (payload->>'parameters')::int=$3`,
		AdmissionSystemActor, floor, len(floorCatalog.Parameters)).Scan(&audits); err != nil {
		t.Fatalf("read the backfill audit: %v", err)
	}
	if audits == 0 {
		t.Fatal("the backfill audit event is missing")
	}
}

// TestTransitionOwnerAndAudit is A4: a non-owner is denied, admin overrides
// with an audited override, and a configured seat subject is allowed without
// one.
func TestTransitionOwnerAndAudit(t *testing.T) {
	db, ctx := scratchDB(t, "admission_owner_and_audit")
	seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	id := admissionTestID("test.m3.owner.")
	insertParameterAdmission(t, db, admissionTestParameter(id, 1), admission.ParameterProposed, "seat:catalog-owner")

	// A publish actor who is neither the owner nor an admin is denied.
	_, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "review", Actor: "intruder",
		Owners: []string{"someone-else"},
	})
	if !errors.Is(err, admission.ErrOwnerRequired) {
		t.Fatalf("non-owner review: got %v want admission.ErrOwnerRequired", err)
	}
	row, found, err := db.GetParameterAdmission(ctx, id, 1)
	if err != nil || !found {
		t.Fatalf("read the denied row: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterProposed {
		t.Fatalf("a denied transition moved the row to %q", row.State)
	}

	// admin overrides the owner gate; the override is recorded.
	review, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "review", Actor: "admin-user", Admin: true,
	})
	if err != nil {
		t.Fatalf("admin review: %v", err)
	}
	if review.Admission.State != admission.ParameterInReview {
		t.Fatalf("state=%q want %q", review.Admission.State, admission.ParameterInReview)
	}
	if !review.Authorization.Override || review.Authorization.Reason != admission.ReasonAdminOverride {
		t.Fatalf("authorization=%+v want an admin override", review.Authorization)
	}
	if review.RevisionChanged {
		t.Fatal("a review transition must not change the catalog document")
	}

	// A configured seat subject is allowed without an override.
	admit, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "admit", Actor: "seat-owner",
		Owners: []string{"seat-owner"},
	})
	if err != nil {
		t.Fatalf("seat-owner admit: %v", err)
	}
	if admit.Admission.State != admission.ParameterAdmitted {
		t.Fatalf("state=%q want %q", admit.Admission.State, admission.ParameterAdmitted)
	}
	if admit.Authorization.Override {
		t.Fatalf("a seat match must not be recorded as an override: %+v", admit.Authorization)
	}
	if !admit.RevisionChanged {
		t.Fatal("admitting a new contract must change the catalog document")
	}

	// Both decisions are audited with the authenticated actor and the override.
	subject := fmt.Sprintf("%s@1", id)
	var audits int
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event
		WHERE action='parameter.review' AND subject=$1 AND actor='admin-user'
		  AND (payload->>'override')::boolean`, subject).Scan(&audits); err != nil {
		t.Fatalf("read the review audit: %v", err)
	}
	if audits != 1 {
		t.Fatalf("admin review audits=%d want 1", audits)
	}
	if err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM rm.audit_event
		WHERE action='parameter.admit' AND subject=$1 AND actor='seat-owner'
		  AND NOT (payload->>'override')::boolean`, subject).Scan(&audits); err != nil {
		t.Fatalf("read the admit audit: %v", err)
	}
	if audits != 1 {
		t.Fatalf("seat-owner admit audits=%d want 1", audits)
	}
}

// TestContractImmutability is A5: a semantic change at the same (id, v) is
// rejected, a bumped version is admitted and auto-deprecates the old one, and a
// version at or below the admitted one is refused.
func TestContractImmutability(t *testing.T) {
	db, ctx := scratchDB(t, "admission_contract_immutability")
	floor := seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	id := admissionTestID("test.m3.immutable.")
	v1 := admissionTestParameter(id, 1)
	insertParameterAdmission(t, db, v1, admission.ParameterAdmitted, "seat:catalog-owner")

	changed := v1
	changed.Type = paramcatalog.TypeInteger
	_, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "deprecate", Actor: "admin-user", Admin: true,
		Contract: &changed,
	})
	if !errors.Is(err, ErrContractImmutable) {
		t.Fatalf("changed contract at the same version: got %v want ErrContractImmutable", err)
	}
	row, found, err := db.GetParameterAdmission(ctx, id, 1)
	if err != nil || !found {
		t.Fatalf("read the rejected row: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterAdmitted {
		t.Fatalf("a rejected contract change moved the row to %q", row.State)
	}
	active, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil || !found {
		t.Fatalf("read the active revision: found=%t err=%v", found, err)
	}
	if active.Digest != floor {
		t.Fatalf("a rejected contract change advanced the revision to %q", active.Digest)
	}

	// A bumped schemaVersion is admitted; the old one is auto-deprecated.
	v2 := admissionTestParameter(id, 2)
	insertParameterAdmission(t, db, v2, admission.ParameterInReview, "seat:catalog-owner")
	admit, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 2, Action: "admit", Actor: "admin-user", Admin: true,
	})
	if err != nil {
		t.Fatalf("admit schemaVersion 2: %v", err)
	}
	if admit.Admission.State != admission.ParameterAdmitted {
		t.Fatalf("v2 state=%q want %q", admit.Admission.State, admission.ParameterAdmitted)
	}
	if !admit.RevisionChanged {
		t.Fatal("admitting a new schemaVersion must change the catalog document")
	}

	old, found, err := db.GetParameterAdmission(ctx, id, 1)
	if err != nil || !found {
		t.Fatalf("read the auto-deprecated row: found=%t err=%v", found, err)
	}
	if old.State != admission.ParameterDeprecated || old.ReplacedBy != 2 {
		t.Fatalf("old row state=%q replacedBy=%d want deprecated/2", old.State, old.ReplacedBy)
	}
	rev, found, err := db.GetCatalogRevision(ctx, admit.Revision.Digest)
	if err != nil || !found {
		t.Fatalf("read the admitted revision: found=%t err=%v", found, err)
	}
	doc, err := paramcatalog.Parse(rev.DocumentJSON)
	if err != nil {
		t.Fatalf("parse the admitted revision: %v", err)
	}
	p1, ok := doc.LookupVersion(id, 1)
	if !ok || p1.Lifecycle != paramcatalog.LifecycleDeprecated || p1.ReplacedBy != 2 {
		t.Fatalf("v1 in the document=%+v found=%t want deprecated/replacedBy 2", p1, ok)
	}
	p2, ok := doc.LookupVersion(id, 2)
	if !ok || p2.Lifecycle != paramcatalog.LifecycleActive {
		t.Fatalf("v2 in the document=%+v found=%t want active", p2, ok)
	}

	// Admitting at or below an already admitted version is invalid.
	other := admissionTestID("test.m3.order.")
	insertParameterAdmission(t, db, admissionTestParameter(other, 1), admission.ParameterInReview, "seat:catalog-owner")
	insertParameterAdmission(t, db, admissionTestParameter(other, 2), admission.ParameterAdmitted, "seat:catalog-owner")
	_, err = db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: other, SchemaVersion: 1, Action: "admit", Actor: "admin-user", Admin: true,
	})
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("admitting below the admitted version: got %v want ErrInvalidTransition", err)
	}
}

// TestRetireImpact is A7: retirement is blocked while an entry references the
// contract, a stale acknowledgment is refused, and force + the computed digest
// retires, records the impact, and removes the contract from the document.
func TestRetireImpact(t *testing.T) {
	db, ctx := scratchDB(t, "admission_retire_impact")
	seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)
	floorCatalog := embeddedFloorCatalog(t)

	id := admissionTestID("test.m3.retire.")
	insertParameterAdmission(t, db, admissionTestParameter(id, 1), admission.ParameterInReview, "seat:catalog-owner")

	if _, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "admit", Actor: "admin-user", Admin: true,
	}); err != nil {
		t.Fatalf("admit the retire fixture: %v", err)
	}

	// An enabled entry whose when clause references the test contract. The
	// publish validates against an explicit vocabulary that knows the test dim.
	vocab, err := matcher.NewVocabulary("test-admission-vocabulary",
		append(floorCatalog.Dims(), id), floorCatalog.Aliases())
	if err != nil {
		t.Fatalf("build the test vocabulary: %v", err)
	}
	entryID := admissionTestID("test.m3.entry.")
	when, err := json.Marshal(map[string]any{
		"all": []any{map[string]any{"dim": id, "op": "eq", "value": "x"}},
	})
	if err != nil {
		t.Fatalf("marshal the test predicate: %v", err)
	}
	if err := db.PublishCatalogVocab(ctx, CatalogRow{
		EntryID:     entryID,
		Rev:         0,
		Family:      "test",
		WhenDoc:     when,
		RequiresDoc: json.RawMessage(`{}`),
		OfferMode:   "always",
		StartMode:   "unattended",
		Priority:    10,
		ExecutorRef: ExecutorRef{ID: "exec.statement_batch", Rev: 1},
	}, vocab); err != nil {
		t.Fatalf("publish the test entry: %v", err)
	}

	refs, err := db.AdmissionReferences(ctx, id, 1)
	if err != nil {
		t.Fatalf("compute admission references: %v", err)
	}
	if !containsID(refs.Entries, entryID) {
		t.Fatalf("impact entries=%v do not include the referencing entry %q", refs.Entries, entryID)
	}
	impact := refs.Impact

	// Without force, a referenced retirement is blocked and returns the impact.
	_, err = db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "retire", Actor: "admin-user", Admin: true,
		Impact: impact,
	})
	var required ImpactRequiredError
	if !errors.As(err, &required) {
		t.Fatalf("retire without force: got %v want ImpactRequiredError", err)
	}
	if required.Digest == "" || required.Digest != impact.Digest() {
		t.Fatalf("impact-required digest=%q want %q", required.Digest, impact.Digest())
	}
	if !containsID(required.Impact.Entries, entryID) {
		t.Fatalf("impact-required entries=%v do not include %q", required.Impact.Entries, entryID)
	}

	// A stale acknowledgment digest is refused.
	_, err = db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "retire", Actor: "admin-user", Admin: true,
		Force: true, Impact: impact, ImpactDigest: strings.Repeat("0", 64),
	})
	if !errors.Is(err, ErrImpactStale) {
		t.Fatalf("stale impact digest: got %v want ErrImpactStale", err)
	}

	// Force with the computed digest retires and records the impact.
	retire, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "retire", Actor: "admin-user", Admin: true,
		Force: true, Impact: impact, ImpactDigest: impact.Digest(),
		Justification: "integration test retirement",
	})
	if err != nil {
		t.Fatalf("force retire: %v", err)
	}
	if retire.Admission.State != admission.ParameterRetired {
		t.Fatalf("state=%q want %q", retire.Admission.State, admission.ParameterRetired)
	}
	if !retire.RevisionChanged {
		t.Fatal("retiring a served contract must change the catalog document")
	}
	if retire.Impact.Empty() {
		t.Fatal("the retirement result must carry the acknowledged impact")
	}

	// The retired contract is absent from the active revision.
	rev, found, err := db.GetCatalogRevision(ctx, retire.Revision.Digest)
	if err != nil || !found {
		t.Fatalf("read the retirement revision: found=%t err=%v", found, err)
	}
	doc, err := paramcatalog.Parse(rev.DocumentJSON)
	if err != nil {
		t.Fatalf("parse the retirement revision: %v", err)
	}
	if _, ok := doc.LookupVersion(id, 1); ok {
		t.Fatal("the retired contract is still in the served document")
	}

	// The retirement audit records the computed impact.
	var payload string
	if err := db.Pool.QueryRow(ctx, `
		SELECT payload::text FROM rm.audit_event
		WHERE action='parameter.retire' AND subject=$1
		ORDER BY at DESC LIMIT 1`, fmt.Sprintf("%s@1", id)).Scan(&payload); err != nil {
		t.Fatalf("read the retirement audit: %v", err)
	}
	if !strings.Contains(payload, entryID) {
		t.Fatalf("retirement audit payload does not record the impact: %s", payload)
	}
	if !strings.Contains(payload, `"impact"`) {
		t.Fatalf("retirement audit payload has no impact field: %s", payload)
	}
}

// TestTransitionAtomicFailure is M3.7: an invalid transition and a failed
// canonical build both leave the row state and the active revision unchanged.
func TestTransitionAtomicFailure(t *testing.T) {
	db, ctx := scratchDB(t, "admission_atomic_failure")
	floor := seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	id := admissionTestID("test.m3.atomic.")
	insertParameterAdmission(t, db, admissionTestParameter(id, 1), admission.ParameterProposed, "seat:catalog-owner")

	// admit is not allowed from proposed; it needs in_review.
	_, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "admit", Actor: "admin-user", Admin: true,
	})
	if !errors.Is(err, ErrInvalidTransition) {
		t.Fatalf("admit from proposed: got %v want ErrInvalidTransition", err)
	}
	row, found, err := db.GetParameterAdmission(ctx, id, 1)
	if err != nil || !found {
		t.Fatalf("read the unchanged row: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterProposed {
		t.Fatalf("an invalid transition moved the row to %q", row.State)
	}
	active, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil || !found {
		t.Fatalf("read the active revision: found=%t err=%v", found, err)
	}
	if active.Digest != floor {
		t.Fatalf("an invalid transition advanced the revision to %q", active.Digest)
	}

	// A broken sibling contract makes the canonical build fail; the transition
	// must roll back instead of writing a partial document.
	broken := admissionTestParameter(admissionTestID("test.m3.broken."), 1)
	broken.Type = "bogus"
	insertParameterAdmission(t, db, broken, admission.ParameterAdmitted, "seat:catalog-owner")
	_, err = db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "review", Actor: "admin-user", Admin: true,
	})
	if err == nil {
		t.Fatal("a transition over an invalid sibling contract must fail")
	}
	row, found, err = db.GetParameterAdmission(ctx, id, 1)
	if err != nil || !found {
		t.Fatalf("read the rolled-back row: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterProposed {
		t.Fatalf("a failed canonical build moved the row to %q", row.State)
	}
	active, found, err = db.ActiveCatalogRevision(ctx)
	if err != nil || !found {
		t.Fatalf("read the active revision after the failed build: found=%t err=%v", found, err)
	}
	if active.Digest != floor {
		t.Fatalf("a failed canonical build advanced the revision to %q", active.Digest)
	}
}

// TestNoKeyMaterialInAdmission is M3.8: admission rows and audit payloads carry
// no key, signature, or secret; the trust decision stays in pkg/packsig.
func TestNoKeyMaterialInAdmission(t *testing.T) {
	db, ctx := scratchDB(t, "admission_no_key_material")
	seedFloorActive(t, db, ctx)
	ensureAdmissionBackfill(t, db)

	id := admissionTestID("test.m3.keys.")
	insertParameterAdmission(t, db, admissionTestParameter(id, 1), admission.ParameterInReview, "seat:catalog-owner")
	insertProviderAdmission(t, db, id, 1, "ext.test.keys", 1)

	_, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "admit", Actor: "admin-user", Admin: true,
	})
	if err != nil {
		t.Fatalf("admit the key-material fixture: %v", err)
	}

	provider, err := db.TransitionProvider(ctx, ProviderTransitionInput{
		ParameterID: id, SchemaVersion: 1, PackID: "ext.test.keys", Rev: 1,
		Action: "admit", Actor: "admin-user", Admin: true,
		ContractDigest: paramcatalog.ContractDigest(admissionTestParameter(id, 1)),
		Capabilities:   []string{"fs_read"},
		RiskClass:      "low",
	})
	if err != nil {
		t.Fatalf("admit the provider edge: %v", err)
	}
	if provider.State != admission.ProviderAdmitted {
		t.Fatalf("provider state=%q want %q", provider.State, admission.ProviderAdmitted)
	}

	// A retirement records impact_json on the parameter row.
	if _, err := db.TransitionParameter(ctx, ParameterTransitionInput{
		ParameterID: id, SchemaVersion: 1, Action: "retire", Actor: "admin-user", Admin: true,
	}); err != nil {
		t.Fatalf("retire the key-material fixture: %v", err)
	}

	var documents []string
	rows, err := db.Pool.Query(ctx,
		`SELECT contract_json::text FROM rm.parameter_admission WHERE parameter_id=$1`, id)
	if err != nil {
		t.Fatalf("read contract_json: %v", err)
	}
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err != nil {
			rows.Close()
			t.Fatalf("scan contract_json: %v", err)
		}
		documents = append(documents, doc)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatalf("read contract_json: %v", err)
	}
	rows.Close()

	impactRows, err := db.Pool.Query(ctx, `
		SELECT impact_json::text FROM rm.parameter_admission
		WHERE parameter_id=$1 AND impact_json IS NOT NULL`, id)
	if err != nil {
		t.Fatalf("read impact_json: %v", err)
	}
	for impactRows.Next() {
		var doc string
		if err := impactRows.Scan(&doc); err != nil {
			impactRows.Close()
			t.Fatalf("scan impact_json: %v", err)
		}
		documents = append(documents, doc)
	}
	if err := impactRows.Err(); err != nil {
		impactRows.Close()
		t.Fatalf("read impact_json: %v", err)
	}
	impactRows.Close()

	auditRows, err := db.Pool.Query(ctx,
		`SELECT payload::text FROM rm.audit_event WHERE subject LIKE $1`, id+"%")
	if err != nil {
		t.Fatalf("read audit payloads: %v", err)
	}
	for auditRows.Next() {
		var doc string
		if err := auditRows.Scan(&doc); err != nil {
			auditRows.Close()
			t.Fatalf("scan audit payload: %v", err)
		}
		documents = append(documents, doc)
	}
	if err := auditRows.Err(); err != nil {
		auditRows.Close()
		t.Fatalf("read audit payloads: %v", err)
	}
	auditRows.Close()

	if len(documents) < 4 {
		t.Fatalf("scanned %d documents; expected contract, impact, and audit payloads", len(documents))
	}
	for _, doc := range documents {
		var value any
		if err := json.Unmarshal([]byte(doc), &value); err != nil {
			t.Fatalf("parse admission document %q: %v", doc, err)
		}
		assertNoKeyMaterial(t, value, "admission document")
	}
}

// assertNoKeyMaterial fails on any JSON key that names key material. The
// admission tables must never carry a private key, signature, or secret (I3).
func assertNoKeyMaterial(t *testing.T, value any, where string) {
	t.Helper()
	normalize := strings.NewReplacer("_", "", "-", "")
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch strings.ToLower(normalize.Replace(key)) {
			case "privatekey", "signature", "secret", "keymaterial":
				t.Errorf("%s: forbidden JSON key %q", where, key)
			}
			assertNoKeyMaterial(t, child, where+"."+key)
		}
	case []any:
		for i, child := range v {
			assertNoKeyMaterial(t, child, fmt.Sprintf("%s[%d]", where, i))
		}
	}
}
