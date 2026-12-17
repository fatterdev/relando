package store

// C5/M3: parameter and provider admission (rm.parameter_admission,
// rm.provider_admission).
//
// Admission decides which contracts and provider edges may be *resolved*; it is
// never a second execution gate (P14 unchanged). The closed state sets, the
// transition table, the owner gate, the document projection and the impact
// digest live in server/engine/internal/admission; this file is the persistence
// and transaction boundary:
//
//   - one transaction per transition, serialized by fixed advisory locks, so a
//     concurrent admission waits instead of forking the catalog document;
//   - the state row, the admission audit, the canonical document, the new
//     revision and the active pointer commit together or not at all;
//   - the document is rebuilt from *all* admission rows (never patched), so a
//     partial write cannot produce a mixed catalog.
//
// The rows hold no key material: the trust decision stays pkg/packsig against
// the existing pack trust store (C5-D3, I3).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/admission"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// AdmissionMigrationVersion is the migration that introduced the admission
// tables; the startup backfill records it in its audit payload.
const AdmissionMigrationVersion = "016_parameter_admission.sql"

// AdmissionSystemActor is the explicit non-human actor recorded on the startup
// backfill (C5 §4.7 #5): no fake human owner.
const AdmissionSystemActor = "system:catalog-migration"

// CatalogRevisionSourceAdmission is the source recorded on a catalog revision
// appended by an admission transition.
const CatalogRevisionSourceAdmission = "admission"

// admissionLockKey serializes admission transitions across Engine instances
// (pg_advisory_xact_lock). It is the fixed ASCII value "RELADM01" as an int64
// and is deliberately distinct from catalogRevisionLockKey; the transition also
// takes the catalog revision lock so it cannot race the startup seeder.
const admissionLockKey int64 = 0x52454c41444d3031

var (
	// ErrAdmissionNotFound signals an unknown parameter or provider admission
	// row (HTTP 404 in the M4 surface).
	ErrAdmissionNotFound = errors.New("admission record not found")

	// ErrInvalidTransition signals a transition outside the closed table or a
	// transition that would break an invariant (for example admitting a
	// schemaVersion at or below the already admitted one).
	ErrInvalidTransition = errors.New("invalid admission transition")

	// ErrContractImmutable signals a semantic contract change at an existing
	// (id, schemaVersion) key. A change requires a new schemaVersion.
	ErrContractImmutable = errors.New("parameter contract immutable")

	// ErrImpactRequired signals a retirement blocked by references without a
	// force acknowledgment. The typed ImpactRequiredError carries the computed
	// impact so the caller can render the panel.
	ErrImpactRequired = errors.New("admission impact acknowledgment required")

	// ErrImpactStale signals a force retirement whose impactDigest does not
	// match the impact computed for this call (a stale preview).
	ErrImpactStale = errors.New("admission impact acknowledgment stale")

	// ErrAdmissionIncomplete signals an active catalog revision with a contract
	// that has no admission row. That state means the mandatory backfill never
	// ran (or a row was deleted); rebuilding would silently drop the contract
	// from the served document, so the transition fails closed instead.
	ErrAdmissionIncomplete = errors.New("admission table is incomplete for the active revision")
)

// ImpactRequiredError is the typed ErrImpactRequired: the caller renders the
// computed impact (entries/releases/hosts) and its digest, then retries with
// Force and ImpactDigest.
type ImpactRequiredError struct {
	Impact admission.Impact
	Digest string
}

func (e ImpactRequiredError) Error() string {
	return fmt.Sprintf("%v: %d entries, %d releases, %d hosts (impactDigest %s)",
		ErrImpactRequired, len(e.Impact.Entries), len(e.Impact.Releases), len(e.Impact.Hosts), e.Digest)
}

// Unwrap lets errors.Is(err, ErrImpactRequired) succeed.
func (e ImpactRequiredError) Unwrap() error { return ErrImpactRequired }

// ParameterAdmission is one rm.parameter_admission row: the admission state of
// one (id, schemaVersion) contract.
type ParameterAdmission struct {
	ParameterID    string                 `json:"parameterId"`
	SchemaVersion  int                    `json:"schemaVersion"`
	State          string                 `json:"state"`
	Contract       paramcatalog.Parameter `json:"contract"`
	ContractDigest string                 `json:"contractDigest"`
	ProposedDigest string                 `json:"proposedDigest,omitempty"`
	Owner          string                 `json:"owner"`
	Proposer       string                 `json:"proposer,omitempty"`
	ProposerKind   string                 `json:"proposerKind,omitempty"`
	PackID         string                 `json:"packId,omitempty"`
	PackRev        int                    `json:"packRev,omitempty"`
	Justification  string                 `json:"justification,omitempty"`
	DecisionBy     string                 `json:"decisionBy,omitempty"`
	DecidedAt      *time.Time             `json:"decidedAt,omitempty"`
	ReplacedBy     int                    `json:"replacedBy,omitempty"`
	Impact         admission.Impact       `json:"impact"`
	CreatedAt      time.Time              `json:"createdAt"`
	UpdatedAt      time.Time              `json:"updatedAt"`
}

// ProviderAdmission is one rm.provider_admission row: the admission state of
// one provider edge (id, schemaVersion, packId, rev).
type ProviderAdmission struct {
	ParameterID    string     `json:"parameterId"`
	SchemaVersion  int        `json:"schemaVersion"`
	PackID         string     `json:"packId"`
	Rev            int        `json:"rev"`
	State          string     `json:"state"`
	ContractDigest string     `json:"contractDigest,omitempty"`
	Capabilities   []string   `json:"capabilities,omitempty"`
	RiskClass      string     `json:"riskClass,omitempty"`
	ProposedBy     string     `json:"proposedBy,omitempty"`
	DecisionBy     string     `json:"decisionBy,omitempty"`
	DecidedAt      *time.Time `json:"decidedAt,omitempty"`
	RevokedBy      string     `json:"revokedBy,omitempty"`
	RevokedAt      *time.Time `json:"revokedAt,omitempty"`
	RevokeReason   string     `json:"revokeReason,omitempty"`
	AmendedAt      *time.Time `json:"amendedAt,omitempty"`
	AmendedReason  string     `json:"amendedReason,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	UpdatedAt      time.Time  `json:"updatedAt"`
}

// AdmissionFilter narrows ListParameterAdmissions. An empty field does not
// filter; State is validated against the closed parameter state set.
type AdmissionFilter struct {
	State       string
	Owner       string
	ParameterID string
}

// ParameterTransitionInput is one parameter admission transition. Actor is the
// authenticated identity (never a request body field) and Owners is the
// ENGINE_CATALOG_OWNERS subject list for the catalog-owner seat.
//
// Contract, when set, is an owner amendment before admission; on an
// admitted/deprecated/retired row it must match the stored contract digest
// exactly. Impact is the reference set the caller computed immediately before
// this call (entries/releases/packs from the store, hosts from the snapshot);
// it is required only by retire.
type ParameterTransitionInput struct {
	ParameterID   string
	SchemaVersion int
	Action        string
	Actor         string
	Admin         bool
	Owners        []string
	Justification string
	Contract      *paramcatalog.Parameter
	ReplacedBy    int
	Force         bool
	ImpactDigest  string
	Impact        admission.Impact
}

// ParameterTransitionResult is one committed parameter transition.
type ParameterTransitionResult struct {
	Admission       ParameterAdmission
	Revision        CatalogRevision
	RevisionChanged bool
	Impact          admission.Impact
	Authorization   admission.Authorization
}

// ProviderTransitionInput is one provider admission transition. The owner gate
// is evaluated against the parameter admission row's owner.
type ProviderTransitionInput struct {
	ParameterID    string
	SchemaVersion  int
	PackID         string
	Rev            int
	Action         string
	Actor          string
	Admin          bool
	Owners         []string
	Justification  string
	Reason         string
	ContractDigest string
	Capabilities   []string
	RiskClass      string
}

// admissionQuerier is the read subset shared by *pgxpool.Pool and pgx.Tx.
type admissionQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// auditExecer is the Exec subset shared by *pgxpool.Pool and pgx.Tx, so the
// same audit writer works inside and outside a transaction.
type auditExecer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// AuditTx writes one rm.audit_event row (P11) through the given executor. An
// empty actor is recorded as "system" so an audit row is never dropped.
func AuditTx(ctx context.Context, tx auditExecer, actor, action, subject string, payload any) error {
	if strings.TrimSpace(actor) == "" {
		actor = "system"
	}
	b, _ := json.Marshal(payload)
	_, err := tx.Exec(ctx, `
		INSERT INTO rm.audit_event (event_id, actor, action, subject, payload)
		VALUES ($1,$2,$3,$4,$5)`, uuid.New(), actor, action, subject, nullJSON(b))
	return err
}

const parameterAdmissionSelect = `parameter_id, schema_version, state,
	contract_json::text, contract_digest, COALESCE(proposed_digest,''), owner,
	COALESCE(proposer,''), COALESCE(proposer_kind,''), COALESCE(pack_id,''),
	COALESCE(pack_rev,0), COALESCE(justification,''), COALESCE(decision_by,''),
	decided_at, COALESCE(replaced_by,0), COALESCE(impact_json::text,''),
	created_at, updated_at`

const providerAdmissionSelect = `parameter_id, schema_version, pack_id, rev, state,
	COALESCE(contract_digest,''), COALESCE(capabilities,'{}'), COALESCE(risk_class,''),
	COALESCE(proposed_by,''), COALESCE(decision_by,''), decided_at,
	COALESCE(revoked_by,''), revoked_at, COALESCE(revoke_reason,''),
	amended_at, COALESCE(amended_reason,''), created_at, updated_at`

// scanParameterAdmission scans one rm.parameter_admission row.
func scanParameterAdmission(row pgx.Row) (ParameterAdmission, error) {
	var (
		a            ParameterAdmission
		contractJSON string
		impactJSON   string
	)
	if err := row.Scan(&a.ParameterID, &a.SchemaVersion, &a.State, &contractJSON,
		&a.ContractDigest, &a.ProposedDigest, &a.Owner, &a.Proposer, &a.ProposerKind,
		&a.PackID, &a.PackRev, &a.Justification, &a.DecisionBy, &a.DecidedAt,
		&a.ReplacedBy, &impactJSON, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return ParameterAdmission{}, err
	}
	if err := json.Unmarshal([]byte(contractJSON), &a.Contract); err != nil {
		return ParameterAdmission{}, fmt.Errorf("parameter admission %s@%d: contract: %w",
			a.ParameterID, a.SchemaVersion, err)
	}
	if impactJSON != "" {
		if err := json.Unmarshal([]byte(impactJSON), &a.Impact); err != nil {
			return ParameterAdmission{}, fmt.Errorf("parameter admission %s@%d: impact: %w",
				a.ParameterID, a.SchemaVersion, err)
		}
	}
	a.Impact.Normalize()
	return a, nil
}

// scanProviderAdmission scans one rm.provider_admission row.
func scanProviderAdmission(row pgx.Row) (ProviderAdmission, error) {
	var p ProviderAdmission
	if err := row.Scan(&p.ParameterID, &p.SchemaVersion, &p.PackID, &p.Rev, &p.State,
		&p.ContractDigest, &p.Capabilities, &p.RiskClass, &p.ProposedBy, &p.DecisionBy,
		&p.DecidedAt, &p.RevokedBy, &p.RevokedAt, &p.RevokeReason, &p.AmendedAt,
		&p.AmendedReason, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return ProviderAdmission{}, err
	}
	return p, nil
}

// getParameterAdmission reads one row, optionally FOR UPDATE.
func getParameterAdmission(ctx context.Context, q admissionQuerier, id string, schemaVersion int, forUpdate bool) (ParameterAdmission, bool, error) {
	sql := `SELECT ` + parameterAdmissionSelect + `
		FROM rm.parameter_admission WHERE parameter_id=$1 AND schema_version=$2`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	row, err := scanParameterAdmission(q.QueryRow(ctx, sql, id, schemaVersion))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ParameterAdmission{}, false, nil
		}
		return ParameterAdmission{}, false, err
	}
	return row, true, nil
}

// getProviderAdmission reads one provider edge, optionally FOR UPDATE.
func getProviderAdmission(ctx context.Context, q admissionQuerier, id string, schemaVersion int, packID string, rev int, forUpdate bool) (ProviderAdmission, bool, error) {
	sql := `SELECT ` + providerAdmissionSelect + `
		FROM rm.provider_admission
		WHERE parameter_id=$1 AND schema_version=$2 AND pack_id=$3 AND rev=$4`
	if forUpdate {
		sql += ` FOR UPDATE`
	}
	row, err := scanProviderAdmission(q.QueryRow(ctx, sql, id, schemaVersion, packID, rev))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ProviderAdmission{}, false, nil
		}
		return ProviderAdmission{}, false, err
	}
	return row, true, nil
}

// ListParameterAdmissions returns the admission queue, ordered by
// (parameterId, schemaVersion). An unknown state filter fails closed.
func (db *DB) ListParameterAdmissions(ctx context.Context, filter AdmissionFilter) ([]ParameterAdmission, error) {
	if filter.State != "" {
		if err := admission.ValidateState(admission.StateKindParameter, filter.State); err != nil {
			return nil, err
		}
	}
	q := `SELECT ` + parameterAdmissionSelect + ` FROM rm.parameter_admission WHERE 1=1`
	args := []any{}
	if filter.State != "" {
		args = append(args, filter.State)
		q += fmt.Sprintf(` AND state = $%d`, len(args))
	}
	if filter.Owner != "" {
		args = append(args, filter.Owner)
		q += fmt.Sprintf(` AND owner = $%d`, len(args))
	}
	if filter.ParameterID != "" {
		args = append(args, filter.ParameterID)
		q += fmt.Sprintf(` AND parameter_id = $%d`, len(args))
	}
	q += ` ORDER BY parameter_id, schema_version`
	rows, err := db.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ParameterAdmission{}
	for rows.Next() {
		row, err := scanParameterAdmission(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// GetParameterAdmission returns one admission row; found is false when the
// (id, schemaVersion) key is unknown.
func (db *DB) GetParameterAdmission(ctx context.Context, id string, schemaVersion int) (ParameterAdmission, bool, error) {
	return getParameterAdmission(ctx, db.Pool, id, schemaVersion, false)
}

// ListProviderAdmissions returns every provider edge of one contract ordered by
// (packId, rev).
func (db *DB) ListProviderAdmissions(ctx context.Context, id string, schemaVersion int) ([]ProviderAdmission, error) {
	rows, err := db.Pool.Query(ctx, `SELECT `+providerAdmissionSelect+`
		FROM rm.provider_admission WHERE parameter_id=$1 AND schema_version=$2
		ORDER BY pack_id, rev`, id, schemaVersion)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProviderAdmission{}
	for rows.Next() {
		row, err := scanProviderAdmission(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// BackfillParameterAdmissions seeds rm.parameter_admission from the active
// catalog revision (or the embedded floor when no revision is active), one
// admitted row per contract. It is mandatory before the first admission: the
// document is rebuilt from the admission rows, so an empty table would silently
// drop every seeded parameter (M3 design decision 10).
//
// The rebuild is asserted against the active revision digest before commit; a
// mismatch rolls the whole backfill back. The call is idempotent: a table with
// rows is a no-op that returns 0. Concurrent Engine starts serialize on the
// advisory locks and the second one observes the rows.
func (db *DB) BackfillParameterAdmissions(ctx context.Context) (int, error) {
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockAdmissionTx(ctx, tx); err != nil {
		return 0, err
	}
	if err := lockCatalogRevisionTx(ctx, tx); err != nil {
		return 0, err
	}

	var existing int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM rm.parameter_admission`).Scan(&existing); err != nil {
		return 0, fmt.Errorf("parameter admission backfill: %w", err)
	}
	if existing > 0 {
		return 0, tx.Commit(ctx)
	}

	base, err := paramcatalog.Load()
	if err != nil {
		return 0, fmt.Errorf("parameter admission backfill: %w", err)
	}
	params := base.Parameters
	expected := paramcatalog.EmbeddedVersion()

	rev, found, err := activeCatalogRevisionTx(ctx, tx)
	if err != nil {
		// A corrupt active revision is a control-plane fault: fail the backfill
		// (startup logs it) instead of seeding the floor and later activating a
		// floor-derived document over the operator's revision.
		return 0, fmt.Errorf("parameter admission backfill: %w", err)
	}
	if found {
		parsed, err := parseCatalogRevision(rev)
		if err != nil {
			return 0, fmt.Errorf("parameter admission backfill: %w", err)
		}
		// The active revision is the document being backfilled: its schema
		// version and compatibility data are the base, so the rebuilt document
		// matches the active digest (a v1 revision stays v1 even after the
		// embedded floor moved to v2).
		base = parsed
		params = parsed.Parameters
		expected = rev.Digest
	}
	if expected == "" {
		return 0, fmt.Errorf("parameter admission backfill: the catalog revision digest is empty (fail-closed)")
	}

	inserted := 0
	for _, p := range params {
		state, ok := floorAdmissionState(p)
		if !ok {
			// A retired contract is not served; the document builder would drop
			// it. The floor never carries one, so fail closed instead of seeding
			// an admission row the active revision does not contain.
			return 0, fmt.Errorf("parameter admission backfill %s@%d: lifecycle %q is not seedable (fail-closed)",
				p.ID, p.SchemaVersion, p.Lifecycle)
		}
		contractJSON, err := json.Marshal(p)
		if err != nil {
			return 0, fmt.Errorf("parameter admission backfill %s@%d: contract: %w", p.ID, p.SchemaVersion, err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.parameter_admission (
				parameter_id, schema_version, state, contract_json, contract_digest,
				owner, proposer, proposer_kind, decision_by, decided_at, replaced_by
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now(),$10)`,
			p.ID, p.SchemaVersion, state, contractJSON,
			paramcatalog.ContractDigest(p), p.Owner, AdmissionSystemActor,
			"migration", AdmissionSystemActor, nullableInt(p.ReplacedBy)); err != nil {
			return 0, fmt.Errorf("parameter admission backfill %s@%d: %w", p.ID, p.SchemaVersion, err)
		}
		inserted++
	}

	contracts, err := loadAdmissionContracts(ctx, tx)
	if err != nil {
		return 0, fmt.Errorf("parameter admission backfill: %w", err)
	}
	_, _, rebuilt, err := admission.BuildDocument(base, contracts)
	if err != nil {
		return 0, fmt.Errorf("parameter admission backfill: %w", err)
	}
	if rebuilt != expected {
		return 0, fmt.Errorf("parameter admission backfill: rebuilt document %s does not match the active revision %s (fail-closed)", rebuilt, expected)
	}

	if err := AuditTx(ctx, tx, AdmissionSystemActor, "vocabulary.backfill", expected, map[string]any{
		"parameters": inserted,
		"revision":   expected,
		"migration":  AdmissionMigrationVersion,
	}); err != nil {
		return 0, err
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return inserted, nil
}

// TransitionParameter applies one parameter admission transition and, when the
// resulting document differs from the active revision, appends and activates a
// new revision — all in one transaction.
//
// The row, the audit event, the canonical document, the revision row and the
// active pointer commit together or not at all. A denied owner gate returns
// admission.ErrOwnerRequired (the HTTP layer audits the denial, M4); a
// malformed stored owner returns admission.ErrOwnerInvalid.
func (db *DB) TransitionParameter(ctx context.Context, in ParameterTransitionInput) (ParameterTransitionResult, error) {
	var zero ParameterTransitionResult
	target, ok := admission.ActionTarget(in.Action)
	if !ok {
		return zero, fmt.Errorf("%w: unknown action %q", ErrInvalidTransition, in.Action)
	}
	if strings.TrimSpace(in.ParameterID) == "" {
		return zero, fmt.Errorf("%w: parameterId required", ErrAdmissionNotFound)
	}

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockAdmissionTx(ctx, tx); err != nil {
		return zero, err
	}
	if err := lockCatalogRevisionTx(ctx, tx); err != nil {
		return zero, err
	}

	row, found, err := getParameterAdmission(ctx, tx, in.ParameterID, in.SchemaVersion, true)
	if err != nil {
		return zero, err
	}
	if !found {
		return zero, fmt.Errorf("%w: %s@%d", ErrAdmissionNotFound, in.ParameterID, in.SchemaVersion)
	}

	authz, err := admission.Authorize(admission.Actor{Subject: in.Actor, Admin: in.Admin}, row.Owner, in.Owners)
	if err != nil {
		return zero, err
	}
	if !authz.Allowed {
		return zero, fmt.Errorf("%w: %s (%s)", admission.ErrOwnerRequired, row.Owner, authz.Reason)
	}

	if !admission.CanTransitionParameter(row.State, target) {
		return zero, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, row.State, target)
	}
	from := row.State

	// Contract immutability: a semantic change at the same (id, schemaVersion)
	// needs a new schemaVersion. Before admission the owner may amend; an
	// amendment is validated with the same one-parameter document validator as
	// a proposal (v1 and v2), so an invalid contract never reaches the stored
	// row or the rebuilt document.
	if in.Contract != nil {
		contract := *in.Contract
		if contract.ID != row.ParameterID || contract.SchemaVersion != row.SchemaVersion {
			return zero, fmt.Errorf("%w: contract %s@%d does not match the admission row %s@%d",
				ErrInvalidTransition, contract.ID, contract.SchemaVersion, row.ParameterID, row.SchemaVersion)
		}
		// The owner column is the authorization subject the gate just ran
		// against; an amendment may change any other field but never the owner,
		// so the stored contract and the gate can never disagree.
		contract.Owner = row.Owner
		switch row.State {
		case admission.ParameterProposed, admission.ParameterInReview:
			contract = normalizeProposedContract(contract)
			if err := validateProposedContract(contract); err != nil {
				return zero, err
			}
			row.Contract = contract
			row.ContractDigest = paramcatalog.ContractDigest(contract)
			if row.ProposedDigest == "" {
				row.ProposedDigest = row.ContractDigest
			}
		default:
			if paramcatalog.ContractIdentityDigest(contract) != paramcatalog.ContractIdentityDigest(row.Contract) {
				return zero, fmt.Errorf("%w: %s@%d", ErrContractImmutable, row.ParameterID, row.SchemaVersion)
			}
		}
	}

	// Retirement requires an impact acknowledgment: the caller computes the
	// reference set immediately before this call and echoes its digest.
	impact := admission.Impact{}
	if target == admission.ParameterRetired {
		impact = in.Impact
		impact.Normalize()
		if !in.Force && !impact.Empty() {
			return zero, ImpactRequiredError{Impact: impact, Digest: impact.Digest()}
		}
		if in.Force && in.ImpactDigest != impact.Digest() {
			return zero, fmt.Errorf("%w: got %q want %q", ErrImpactStale, in.ImpactDigest, impact.Digest())
		}
	}
	// The audit always carries the normalized form ([] rather than null), even
	// for a transition that has no impact acknowledgment.
	impact.Normalize()

	replacedBy := row.ReplacedBy
	decisionBy := ""
	var decidedAt *time.Time
	type deprecatedVersion struct {
		schemaVersion  int
		contractDigest string
	}
	var autoDeprecated []deprecatedVersion
	if target == admission.ParameterAdmitted {
		// At most one admitted version per id: the admitted version must be
		// strictly newer, and the older one is auto-deprecated with replacedBy.
		var highest int
		if err := tx.QueryRow(ctx, `
			SELECT COALESCE(MAX(schema_version),0) FROM rm.parameter_admission
			WHERE parameter_id=$1 AND state=$2`,
			row.ParameterID, admission.ParameterAdmitted).Scan(&highest); err != nil {
			return zero, err
		}
		if highest >= row.SchemaVersion {
			return zero, fmt.Errorf("%w: %s schemaVersion %d is already admitted", ErrInvalidTransition, row.ParameterID, highest)
		}
		deprecatedRows, err := tx.Query(ctx, `
			UPDATE rm.parameter_admission
			SET state=$3, replaced_by=$2, updated_at=now()
			WHERE parameter_id=$1 AND state=$4 AND schema_version < $2
			RETURNING schema_version, contract_digest`,
			row.ParameterID, row.SchemaVersion, admission.ParameterDeprecated, admission.ParameterAdmitted)
		if err != nil {
			return zero, err
		}
		for deprecatedRows.Next() {
			var dep deprecatedVersion
			if err := deprecatedRows.Scan(&dep.schemaVersion, &dep.contractDigest); err != nil {
				deprecatedRows.Close()
				return zero, err
			}
			autoDeprecated = append(autoDeprecated, dep)
		}
		if err := deprecatedRows.Err(); err != nil {
			deprecatedRows.Close()
			return zero, err
		}
		deprecatedRows.Close()
		replacedBy = 0
		now := time.Now().UTC()
		decisionBy = in.Actor
		decidedAt = &now
	} else if target == admission.ParameterDeprecated && in.ReplacedBy != 0 {
		replacedBy = in.ReplacedBy
	}

	contractJSON, err := json.Marshal(row.Contract)
	if err != nil {
		return zero, err
	}
	var impactArg any
	if target == admission.ParameterRetired {
		raw, err := json.Marshal(impact)
		if err != nil {
			return zero, err
		}
		impactArg = raw
	}
	var decidedAtArg any
	if decidedAt != nil {
		decidedAtArg = *decidedAt
	}
	if _, err := tx.Exec(ctx, `
		UPDATE rm.parameter_admission SET
			state = $2,
			contract_json = $3,
			contract_digest = $4,
			proposed_digest = $5::text,
			replaced_by = $6,
			decision_by = COALESCE($7::text, decision_by),
			decided_at = COALESCE($8::timestamptz, decided_at),
			impact_json = COALESCE($9::jsonb, impact_json),
			justification = COALESCE($10::text, justification),
			updated_at = now()
		WHERE parameter_id = $1 AND schema_version = $11`,
		row.ParameterID, target, contractJSON, row.ContractDigest,
		nullableText(row.ProposedDigest), replacedBy, nullableText(decisionBy),
		decidedAtArg, impactArg, nullableText(in.Justification), row.SchemaVersion); err != nil {
		return zero, err
	}

	// Rebuild the document from every admission row, never by patching the
	// previous document: a partial write cannot produce a mixed catalog.
	contracts, err := loadAdmissionContracts(ctx, tx)
	if err != nil {
		return zero, err
	}
	base, err := paramcatalog.Load()
	if err != nil {
		return zero, err
	}
	active, found, err := activeCatalogRevisionTx(ctx, tx)
	if err != nil {
		return zero, err
	}
	if found {
		parsed, err := parseCatalogRevision(active)
		if err != nil {
			return zero, err
		}
		if err := assertAdmissionCoverage(parsed, contracts); err != nil {
			return zero, err
		}
	}
	doc, canonical, digest, err := admission.BuildDocument(base, contracts)
	if err != nil {
		return zero, err
	}

	revisionChanged := !found || active.Digest != digest
	if revisionChanged {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.parameter_catalog_revision
				(digest, schema_version, document_json, source, created_by)
			VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (digest) DO NOTHING`,
			digest, doc.SchemaVersion, string(canonical), CatalogRevisionSourceAdmission,
			nullableText(in.Actor)); err != nil {
			return zero, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE rm.parameter_catalog_revision SET is_active=false
			WHERE is_active AND digest <> $1`, digest); err != nil {
			return zero, err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE rm.parameter_catalog_revision SET is_active=true
			WHERE digest = $1`, digest); err != nil {
			return zero, err
		}
		active, found, err = getCatalogRevisionTx(ctx, tx, digest)
		if err != nil {
			return zero, err
		}
		if !found {
			return zero, fmt.Errorf("admission revision %s is missing after insert (fail-closed)", digest)
		}
	}

	subject := AdmissionSubject(row.ParameterID, row.SchemaVersion)
	for _, dep := range autoDeprecated {
		if err := AuditTx(ctx, tx, in.Actor, "parameter.deprecate",
			AdmissionSubject(row.ParameterID, dep.schemaVersion), map[string]any{
				"from":           admission.ParameterAdmitted,
				"to":             admission.ParameterDeprecated,
				"replacedBy":     row.SchemaVersion,
				"reason":         "replaced-by-admission",
				"admittedBy":     in.Actor,
				"contractDigest": dep.contractDigest,
			}); err != nil {
			return zero, err
		}
	}
	payload := map[string]any{
		"from":            from,
		"to":              target,
		"owner":           row.Owner,
		"override":        authz.Override,
		"contractDigest":  row.ContractDigest,
		"proposedDigest":  row.ProposedDigest,
		"revision":        active.Digest,
		"revisionChanged": revisionChanged,
		"impact":          impact,
	}
	if in.Justification != "" {
		payload["justification"] = in.Justification
	}
	if err := AuditTx(ctx, tx, in.Actor, "parameter."+in.Action, subject, payload); err != nil {
		return zero, err
	}

	updated, found, err := getParameterAdmission(ctx, tx, row.ParameterID, row.SchemaVersion, false)
	if err != nil {
		return zero, err
	}
	if !found {
		return zero, fmt.Errorf("%w: %s@%d disappeared during the transition", ErrAdmissionNotFound, row.ParameterID, row.SchemaVersion)
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, err
	}
	return ParameterTransitionResult{
		Admission:       updated,
		Revision:        active,
		RevisionChanged: revisionChanged,
		Impact:          impact,
		Authorization:   authz,
	}, nil
}

// TransitionProvider applies one provider edge transition. It authorizes
// against the parameter admission row's owner and writes only provider rows and
// the provider audit; it never changes the catalog document or the active
// revision (provider admission is not vocabulary distribution).
func (db *DB) TransitionProvider(ctx context.Context, in ProviderTransitionInput) (ProviderAdmission, error) {
	var zero ProviderAdmission
	target, ok := admission.ActionTarget(in.Action)
	if !ok {
		return zero, fmt.Errorf("%w: unknown action %q", ErrInvalidTransition, in.Action)
	}
	if target != admission.ProviderAdmitted && target != admission.ProviderRevoked {
		return zero, fmt.Errorf("%w: %q is not a provider action", ErrInvalidTransition, in.Action)
	}

	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockAdmissionTx(ctx, tx); err != nil {
		return zero, err
	}

	row, found, err := getProviderAdmission(ctx, tx, in.ParameterID, in.SchemaVersion, in.PackID, in.Rev, true)
	if err != nil {
		return zero, err
	}
	if !found {
		return zero, fmt.Errorf("%w: %s@%d %s@%d", ErrAdmissionNotFound,
			in.ParameterID, in.SchemaVersion, in.PackID, in.Rev)
	}
	param, found, err := getParameterAdmission(ctx, tx, row.ParameterID, row.SchemaVersion, false)
	if err != nil {
		return zero, err
	}
	if !found {
		return zero, fmt.Errorf("%w: parameter %s@%d", ErrAdmissionNotFound, row.ParameterID, row.SchemaVersion)
	}

	authz, err := admission.Authorize(admission.Actor{Subject: in.Actor, Admin: in.Admin}, param.Owner, in.Owners)
	if err != nil {
		return zero, err
	}
	if !authz.Allowed {
		return zero, fmt.Errorf("%w: %s (%s)", admission.ErrOwnerRequired, param.Owner, authz.Reason)
	}
	if !admission.CanTransitionProvider(row.State, target) {
		return zero, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, row.State, target)
	}
	from := row.State

	// An admitted edge pins the parameter's contract digest, so the M4
	// observation gate can compare what the provider claims with what the
	// catalog serves. The caller may override it (a pack-proposed edge), but an
	// empty value is filled from the parameter row rather than left blank.
	if target == admission.ProviderAdmitted && strings.TrimSpace(in.ContractDigest) == "" {
		in.ContractDigest = param.ContractDigest
	}

	decisionBy := ""
	var decidedAt *time.Time
	revokedBy := ""
	var revokedAt *time.Time
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		reason = strings.TrimSpace(in.Justification)
	}
	switch target {
	case admission.ProviderAdmitted:
		now := time.Now().UTC()
		decisionBy = in.Actor
		decidedAt = &now
	case admission.ProviderRevoked:
		now := time.Now().UTC()
		revokedBy = in.Actor
		revokedAt = &now
	}
	var decidedAtArg, revokedAtArg any
	if decidedAt != nil {
		decidedAtArg = *decidedAt
	}
	if revokedAt != nil {
		revokedAtArg = *revokedAt
	}
	if _, err := tx.Exec(ctx, `
		UPDATE rm.provider_admission SET
			state = $5,
			contract_digest = COALESCE($6::text, contract_digest),
			capabilities = COALESCE($7::text[], capabilities),
			risk_class = COALESCE($8::text, risk_class),
			decision_by = COALESCE($9::text, decision_by),
			decided_at = COALESCE($10::timestamptz, decided_at),
			revoked_by = COALESCE($11::text, revoked_by),
			revoked_at = COALESCE($12::timestamptz, revoked_at),
			revoke_reason = COALESCE($13::text, revoke_reason),
			updated_at = now()
		WHERE parameter_id=$1 AND schema_version=$2 AND pack_id=$3 AND rev=$4`,
		row.ParameterID, row.SchemaVersion, row.PackID, row.Rev, target,
		nullableText(in.ContractDigest), nullableStrings(in.Capabilities),
		nullableText(in.RiskClass), nullableText(decisionBy), decidedAtArg,
		nullableText(revokedBy), revokedAtArg, nullableText(reason)); err != nil {
		return zero, err
	}

	payload := map[string]any{
		"from":           from,
		"to":             target,
		"owner":          param.Owner,
		"override":       authz.Override,
		"packId":         row.PackID,
		"rev":            row.Rev,
		"contractDigest": row.ContractDigest,
	}
	if reason != "" {
		payload["reason"] = reason
	}
	if in.Justification != "" {
		payload["justification"] = in.Justification
	}
	if err := AuditTx(ctx, tx, in.Actor, "provider."+in.Action,
		AdmissionSubject(row.ParameterID, row.SchemaVersion), payload); err != nil {
		return zero, err
	}

	updated, found, err := getProviderAdmission(ctx, tx, row.ParameterID, row.SchemaVersion, row.PackID, row.Rev, false)
	if err != nil {
		return zero, err
	}
	if !found {
		return zero, fmt.Errorf("%w: %s@%d %s@%d disappeared during the transition", ErrAdmissionNotFound,
			row.ParameterID, row.SchemaVersion, row.PackID, row.Rev)
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, err
	}
	return updated, nil
}

// AdmissionReferences is the used-by projection for one contract: the
// retirement impact (entries, releases, hosts) plus the enabled packs that
// declare an edge for the contract.
//
// Packs are display evidence for the admission detail, not a retirement gate:
// the impact acknowledgment the spec requires is {entries, releases, hosts},
// and a pack whose edge loses its contract is inert rather than broken.
type AdmissionReferences struct {
	admission.Impact
	Packs []string `json:"packs"`
}

// AdmissionImpactReferences computes the retirement impact for one contract:
// enabled catalog entries whose predicates or advances touch it, open releases
// whose membership, predicates or supply lock pin it, and enabled packs whose
// provides/requires/produces edges name it.
//
// Hosts are left empty on purpose: the effective host locks live in the fleet
// snapshot, and the HTTP layer adds them. The lists are sorted and deduplicated
// so the impact digest is stable.
func (db *DB) AdmissionImpactReferences(ctx context.Context, id string, schemaVersion int) (admission.Impact, error) {
	refs, err := db.AdmissionReferences(ctx, id, schemaVersion)
	return refs.Impact, err
}

// AdmissionReferences computes the full used-by projection: the retirement
// impact plus the enabled packs that declare an edge for the contract.
func (db *DB) AdmissionReferences(ctx context.Context, id string, schemaVersion int) (AdmissionReferences, error) {
	refs := AdmissionReferences{}
	if strings.TrimSpace(id) == "" {
		return refs, fmt.Errorf("admission impact: parameter id required (fail-closed)")
	}
	catalog, err := db.activeCatalog(ctx)
	if err != nil {
		return refs, err
	}

	// Enabled catalog entries: predicates (when + requires) and advances keys.
	rows, err := db.ListCatalog(ctx, "")
	if err != nil {
		return refs, err
	}
	entries, err := EntriesAsMatcher(rows)
	if err != nil {
		return refs, err
	}
	referencingEntries := map[string]struct{}{}
	for _, entry := range entries {
		if entryReferencesParameter(entry, id, catalog) {
			refs.Entries = append(refs.Entries, entry.ID)
			referencingEntries[entry.ID] = struct{}{}
		}
	}

	// Open releases: entry membership, requirement predicates, supply lock.
	releases, err := db.ListOpenReleases(ctx)
	if err != nil {
		return refs, err
	}
	locks, err := db.listOpenReleaseSupplyLocks(ctx)
	if err != nil {
		return refs, err
	}
	for _, release := range releases {
		affected := false
		for _, entryID := range release.EntryIDs {
			if _, ok := referencingEntries[entryID]; ok {
				affected = true
				break
			}
		}
		if !affected {
			for _, pred := range release.Predicates {
				if predicateReferencesParameter(pred, id, catalog) {
					affected = true
					break
				}
			}
		}
		if !affected {
			for _, param := range locks[release.ReleaseID].Parameters {
				if param.ID == id && param.SchemaVersion == schemaVersion {
					affected = true
					break
				}
			}
		}
		if affected {
			refs.Releases = append(refs.Releases, release.ReleaseID)
		}
	}

	// Enabled packs: provides (probe) and requires/produces (executor) edges.
	packs, err := db.ListEnabledPacks(ctx)
	if err != nil {
		return refs, err
	}
	for _, pack := range packs {
		if pack.Provides == nil {
			continue
		}
		if providesParameterEdge(*pack.Provides, id, schemaVersion) {
			refs.Packs = append(refs.Packs, pack.ID)
		}
	}

	refs.Normalize()
	refs.Packs = sortedUniqueIDs(refs.Packs)
	return refs, nil
}

// sortedUniqueIDs returns a sorted copy of in without duplicates and with an
// empty (non-nil) slice for an empty input.
func sortedUniqueIDs(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	if len(out) < 2 {
		return out
	}
	w := 1
	for r := 1; r < len(out); r++ {
		if out[r] != out[w-1] {
			out[w] = out[r]
			w++
		}
	}
	return out[:w]
}

// entryReferencesParameter reports whether one entry's predicates or advances
// keys reference the contract.
func entryReferencesParameter(entry matcher.Entry, id string, catalog *paramcatalog.Catalog) bool {
	if predicateReferencesParameter(entry.When, id, catalog) {
		return true
	}
	if predicateReferencesParameter(entry.Requires, id, catalog) {
		return true
	}
	for dim := range entry.Advances {
		if dimReferencesParameter(dim, id, catalog) {
			return true
		}
	}
	return false
}

// predicateReferencesParameter walks every clause (either polarity: a negated
// reference is still a reference) and reports whether a dim resolves to id.
func predicateReferencesParameter(doc matcher.PredicateDoc, id string, catalog *paramcatalog.Catalog) bool {
	found := false
	matcher.WalkClauses(doc, true, func(clause matcher.Clause, _ bool) {
		if dimReferencesParameter(clause.Dim, id, catalog) {
			found = true
		}
	})
	return found
}

// dimReferencesParameter reports whether a predicate/advance dim names the
// contract directly or through the catalog's legacy-dim resolution.
func dimReferencesParameter(dim, id string, catalog *paramcatalog.Catalog) bool {
	if dim == id {
		return true
	}
	if catalog == nil {
		return false
	}
	if p, ok := catalog.ParameterForDim(dim); ok {
		return p.ID == id
	}
	return false
}

// providesParameterEdge reports whether a pack declares a provider edge for the
// contract. Probe declarations carry the parameter id only; executor
// requires/produces edges carry the pinned schemaVersion.
func providesParameterEdge(provides PackProvides, id string, schemaVersion int) bool {
	for _, probe := range provides.Probes {
		if probe.Parameter == id {
			return true
		}
	}
	for _, executor := range provides.Executors {
		for _, decl := range executor.Requires {
			if decl.ID == id && decl.SchemaVersion == schemaVersion {
				return true
			}
		}
		for _, decl := range executor.Produces {
			if decl.ID == id && decl.SchemaVersion == schemaVersion {
				return true
			}
		}
	}
	return false
}

// listOpenReleaseSupplyLocks returns the persisted base lock of every open
// release keyed by release id. A malformed stored lock fails closed.
func (db *DB) listOpenReleaseSupplyLocks(ctx context.Context) (map[string]supply.ReleaseSupplyLock, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT l.release_id, l.lock_json
		FROM rm.release_supply_lock l
		JOIN rm.release r ON r.release_id = l.release_id AND r.closed_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]supply.ReleaseSupplyLock{}
	for rows.Next() {
		var releaseID uuid.UUID
		var raw []byte
		if err := rows.Scan(&releaseID, &raw); err != nil {
			return nil, err
		}
		var lock supply.ReleaseSupplyLock
		if err := json.Unmarshal(raw, &lock); err != nil {
			return nil, fmt.Errorf("release supply lock %s: %w (fail-closed)", releaseID, err)
		}
		out[releaseID.String()] = lock
	}
	return out, rows.Err()
}

// activeCatalog returns the catalog the Engine serves: the active revision when
// it parses, otherwise the embedded floor as a whole (I4). A corrupt revision is
// never merged.
func (db *DB) activeCatalog(ctx context.Context) (*paramcatalog.Catalog, error) {
	rev, found, err := db.ActiveCatalogRevision(ctx)
	if err != nil && !found {
		return nil, err
	}
	if found {
		if parsed, parseErr := parseCatalogRevision(rev); parseErr == nil {
			return parsed, nil
		}
	}
	return paramcatalog.Load()
}

// loadAdmissionContracts projects every admission row into the document builder
// input, ordered deterministically.
func loadAdmissionContracts(ctx context.Context, q admissionQuerier) ([]admission.Contract, error) {
	rows, err := q.Query(ctx, `SELECT `+parameterAdmissionSelect+`
		FROM rm.parameter_admission ORDER BY parameter_id, schema_version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []admission.Contract{}
	for rows.Next() {
		row, err := scanParameterAdmission(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, admission.Contract{
			Parameter:  row.Contract,
			State:      row.State,
			ReplacedBy: row.ReplacedBy,
		})
	}
	return out, rows.Err()
}

// assertAdmissionCoverage fails closed when a contract of the active revision
// has no admission row. That state means the mandatory backfill never ran (or a
// row was deleted); rebuilding from the admission rows would silently drop the
// contract from the served document (M3 design decision 10).
func assertAdmissionCoverage(active *paramcatalog.Catalog, contracts []admission.Contract) error {
	if active == nil {
		return nil
	}
	known := make(map[string]struct{}, len(contracts))
	for _, contract := range contracts {
		known[AdmissionSubject(contract.Parameter.ID, contract.Parameter.SchemaVersion)] = struct{}{}
	}
	for _, p := range active.Parameters {
		if _, ok := known[AdmissionSubject(p.ID, p.SchemaVersion)]; !ok {
			return fmt.Errorf("%w: %s@%d is served but has no admission row; run the backfill",
				ErrAdmissionIncomplete, p.ID, p.SchemaVersion)
		}
	}
	return nil
}

// activeCatalogRevisionTx reads and validates the active revision inside a
// transaction. A corrupt row is reported as found with an error (the caller
// fails closed).
func activeCatalogRevisionTx(ctx context.Context, q admissionQuerier) (CatalogRevision, bool, error) {
	rev, err := scanCatalogRevision(q.QueryRow(ctx,
		`SELECT `+catalogRevisionSelect+` FROM rm.parameter_catalog_revision WHERE is_active`))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CatalogRevision{}, false, nil
		}
		return CatalogRevision{}, false, err
	}
	if err := validateCatalogRevision(rev); err != nil {
		return rev, true, err
	}
	return rev, true, nil
}

// getCatalogRevisionTx reads and validates one revision inside a transaction.
func getCatalogRevisionTx(ctx context.Context, q admissionQuerier, digest string) (CatalogRevision, bool, error) {
	rev, err := scanCatalogRevision(q.QueryRow(ctx,
		`SELECT `+catalogRevisionSelect+` FROM rm.parameter_catalog_revision WHERE digest=$1`, digest))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CatalogRevision{}, false, nil
		}
		return CatalogRevision{}, false, err
	}
	if err := validateCatalogRevision(rev); err != nil {
		return rev, true, err
	}
	return rev, true, nil
}

// lockAdmissionTx serializes admission transitions.
func lockAdmissionTx(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, admissionLockKey); err != nil {
		return fmt.Errorf("admission lock: %w", err)
	}
	return nil
}

// lockCatalogRevisionTx serializes with the catalog revision seeder. The fixed
// order (admission key, then revision key) cannot deadlock with the seeder,
// which takes only the revision key.
func lockCatalogRevisionTx(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, catalogRevisionLockKey); err != nil {
		return fmt.Errorf("catalog revision lock: %w", err)
	}
	return nil
}

// AdmissionSubject is the audit subject of one parameter contract ("id@v").
// The HTTP detail reads the audit trail by this subject, so the format has one
// definition.
func AdmissionSubject(id string, schemaVersion int) string {
	return fmt.Sprintf("%s@%d", id, schemaVersion)
}

// nullableInt maps zero to SQL NULL for optional integer columns.
func nullableInt(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

// nullableStrings maps an empty slice to SQL NULL so a COALESCE update keeps
// the stored value.
func nullableStrings(values []string) any {
	if len(values) == 0 {
		return nil
	}
	return values
}

// AdmissionProjection is the read-only admission view the fleet snapshot
// carries (C5/M4 decision 10): the state of every parameter contract, the
// retired key set, and the state of every provider edge. It is loaded once per
// fleet snapshot build, never per host, so the resolver and the observation
// ingress can name admission reasons without an extra read.
//
// Providers is keyed by supply.ProviderAdmissionKey (id@v@pack@rev) and holds
// the raw edge state (proposed|admitted|revoked); a key absent from the map has
// no admission row.
type AdmissionProjection struct {
	Parameters []supply.ParameterAdmission
	Retired    map[string]struct{}
	Providers  map[string]string
}

// AdmissionProjection reads rm.parameter_admission and rm.provider_admission
// once, ordered deterministically. A missing table is an error: M4 requires
// migration 016, and serving a catalog without its admission projection would
// fail open.
func (db *DB) AdmissionProjection(ctx context.Context) (AdmissionProjection, error) {
	projection := AdmissionProjection{
		Parameters: []supply.ParameterAdmission{},
		Retired:    map[string]struct{}{},
		Providers:  map[string]string{},
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT parameter_id, schema_version, state, COALESCE(replaced_by,0)
		FROM rm.parameter_admission
		ORDER BY parameter_id, schema_version`)
	if err != nil {
		return AdmissionProjection{}, fmt.Errorf("admission projection: %w", err)
	}
	for rows.Next() {
		var row supply.ParameterAdmission
		if err := rows.Scan(&row.ID, &row.SchemaVersion, &row.State, &row.ReplacedBy); err != nil {
			rows.Close()
			return AdmissionProjection{}, fmt.Errorf("admission projection: %w", err)
		}
		projection.Parameters = append(projection.Parameters, row)
		if row.State == supply.ParameterStateRetired {
			projection.Retired[supply.AdmissionKey(row.ID, row.SchemaVersion)] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return AdmissionProjection{}, fmt.Errorf("admission projection: %w", err)
	}
	rows.Close()

	providerRows, err := db.Pool.Query(ctx, `
		SELECT parameter_id, schema_version, pack_id, rev, state
		FROM rm.provider_admission
		ORDER BY parameter_id, schema_version, pack_id, rev`)
	if err != nil {
		return AdmissionProjection{}, fmt.Errorf("admission projection: %w", err)
	}
	defer providerRows.Close()
	for providerRows.Next() {
		var (
			id            string
			schemaVersion int
			packID        string
			rev           int
			state         string
		)
		if err := providerRows.Scan(&id, &schemaVersion, &packID, &rev, &state); err != nil {
			return AdmissionProjection{}, fmt.Errorf("admission projection: %w", err)
		}
		projection.Providers[supply.ProviderAdmissionKey(id, schemaVersion, packID, rev)] = state
	}
	if err := providerRows.Err(); err != nil {
		return AdmissionProjection{}, fmt.Errorf("admission projection: %w", err)
	}
	return projection, nil
}

// View projects the read-only admission view the resolver consumes.
func (p AdmissionProjection) View() *supply.AdmissionView {
	return &supply.AdmissionView{Parameters: p.Parameters, Retired: p.Retired}
}

// legacyProviderSeedSource is the audit source recorded by the M4 legacy
// provider seed.
const legacyProviderSeedSource = "migration"

// SeedLegacyProviderAdmissions inserts one admitted provider edge for every
// enabled pin whose probe parameter edge resolves to an admitted or deprecated
// contract (C5/M4 work 6), so a pack pinned before M4 is not silently fenced by
// the new observation gate.
//
// The seed is idempotent and never resurrects a non-admitted edge: an existing
// row (proposed, revoked, ...) is left untouched by ON CONFLICT DO NOTHING. A
// pack whose edge names no admission row is skipped (fail closed, no row), so a
// pack cannot acquire an admitted edge by being pinned. Each inserted row is
// audited as provider.admit with source: migration.
func (db *DB) SeedLegacyProviderAdmissions(ctx context.Context) (int, error) {
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := lockAdmissionTx(ctx, tx); err != nil {
		return 0, err
	}
	if err := lockCatalogRevisionTx(ctx, tx); err != nil {
		return 0, err
	}

	// The admission rows are the authority for both the state and the contract
	// digest; a pack edge with no row is not a catalog edge.
	type admissionContract struct {
		state  string
		digest string
	}
	contracts := map[string]admissionContract{}
	contractRows, err := tx.Query(ctx, `
		SELECT parameter_id, schema_version, state, contract_digest
		FROM rm.parameter_admission
		ORDER BY parameter_id, schema_version`)
	if err != nil {
		return 0, fmt.Errorf("legacy provider seed: %w", err)
	}
	for contractRows.Next() {
		var (
			id            string
			schemaVersion int
			contract      admissionContract
		)
		if err := contractRows.Scan(&id, &schemaVersion, &contract.state, &contract.digest); err != nil {
			contractRows.Close()
			return 0, fmt.Errorf("legacy provider seed: %w", err)
		}
		contracts[supply.AdmissionKey(id, schemaVersion)] = contract
	}
	if err := contractRows.Err(); err != nil {
		contractRows.Close()
		return 0, fmt.Errorf("legacy provider seed: %w", err)
	}
	contractRows.Close()

	type enabledPack struct {
		id       string
		rev      int
		manifest []byte
	}
	packs := []enabledPack{}
	packRows, err := tx.Query(ctx, `
		SELECT p.pack_id, p.pinned_rev, m.manifest_json
		FROM rm.extension_pin p
		LEFT JOIN rm.extension_manifest m
		  ON m.pack_id = p.pack_id AND m.rev = p.pinned_rev
		WHERE p.enabled
		ORDER BY p.pack_id`)
	if err != nil {
		return 0, fmt.Errorf("legacy provider seed: %w", err)
	}
	for packRows.Next() {
		var (
			pack enabledPack
			raw  []byte
		)
		if err := packRows.Scan(&pack.id, &pack.rev, &raw); err != nil {
			packRows.Close()
			return 0, fmt.Errorf("legacy provider seed: %w", err)
		}
		pack.manifest = raw
		packs = append(packs, pack)
	}
	if err := packRows.Err(); err != nil {
		packRows.Close()
		return 0, fmt.Errorf("legacy provider seed: %w", err)
	}
	packRows.Close()

	inserted := 0
	for _, pack := range packs {
		if len(pack.manifest) == 0 {
			// A legacy pack (manifest/wasm) declares no parameter edges.
			continue
		}
		manifest, err := packmanifest.DecodeManifest(pack.manifest)
		if err != nil {
			return 0, fmt.Errorf("legacy provider seed: pack %s@%d: %w", pack.id, pack.rev, err)
		}
		if manifest.Parameters == nil || len(manifest.Parameters.Provides) == 0 {
			continue
		}
		capabilities := probeCapabilities(manifest)
		for _, edge := range manifest.Parameters.Provides {
			contract, ok := contracts[supply.AdmissionKey(edge.ID, edge.SchemaVersion)]
			if !ok {
				continue
			}
			if contract.state != supply.ParameterStateAdmitted && contract.state != supply.ParameterStateDeprecated {
				continue
			}
			edgeCapabilities := capabilities[edge.ID]
			riskClass := providerRiskClass(edgeCapabilities)
			ct, err := tx.Exec(ctx, `
				INSERT INTO rm.provider_admission (
					parameter_id, schema_version, pack_id, rev, state, contract_digest,
					capabilities, risk_class, proposed_by, decision_by, decided_at
				) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,now())
				ON CONFLICT (parameter_id, schema_version, pack_id, rev) DO NOTHING`,
				edge.ID, edge.SchemaVersion, pack.id, pack.rev,
				supply.ProviderStateAdmitted, contract.digest,
				nullableStrings(edgeCapabilities), riskClass, AdmissionSystemActor)
			if err != nil {
				return 0, fmt.Errorf("legacy provider seed %s@%d %s@%d: %w",
					edge.ID, edge.SchemaVersion, pack.id, pack.rev, err)
			}
			if ct.RowsAffected() == 0 {
				continue
			}
			inserted++
			payload := map[string]any{
				"source":         legacyProviderSeedSource,
				"packId":         pack.id,
				"rev":            pack.rev,
				"contractDigest": contract.digest,
				"riskClass":      riskClass,
				"capabilities":   edgeCapabilities,
			}
			if err := AuditTx(ctx, tx, AdmissionSystemActor, "provider.admit",
				AdmissionSubject(edge.ID, edge.SchemaVersion), payload); err != nil {
				return 0, err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return inserted, nil
}

// probeCapabilities returns the union of the probe capabilities declared for
// each provided parameter, so a provider edge records what the pack may do.
func probeCapabilities(manifest *packmanifest.Manifest) map[string][]string {
	out := map[string][]string{}
	seen := map[string]map[string]struct{}{}
	for _, probe := range manifest.Probes {
		if len(probe.Capabilities) == 0 {
			continue
		}
		if seen[probe.Parameter] == nil {
			seen[probe.Parameter] = map[string]struct{}{}
		}
		for _, capability := range probe.Capabilities {
			if _, dup := seen[probe.Parameter][capability]; dup {
				continue
			}
			seen[probe.Parameter][capability] = struct{}{}
			out[probe.Parameter] = append(out[probe.Parameter], capability)
		}
	}
	for parameterID := range out {
		sort.Strings(out[parameterID])
	}
	return out
}

// providerRiskClass maps the probe capabilities to the admission risk class:
// tool_run, store_exec, net_http and net_tcp are high, every other probe read is
// low (D13: store_read/os_read are host-only medium-tier reads, not high risk).
func providerRiskClass(capabilities []string) string {
	for _, capability := range capabilities {
		switch packmanifest.Capability(capability) {
		case packmanifest.CapToolRun, packmanifest.CapStoreExec,
			packmanifest.CapNetHTTP, packmanifest.CapNetTCP:
			return "high"
		}
	}
	return "low"
}
