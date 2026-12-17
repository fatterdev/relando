package store

// C5/M3: the proposal writer and the admission read surfaces the Portal needs.
//
// A proposal is the only admission write that is not a transition: it records a
// contract in state `proposed` (or amends a pending one) and never touches the
// catalog document, so proposing cannot change what the Engine serves. The
// transition table in server/engine/internal/admission stays the only writer of
// states.
//
// The audit trail and the queue age are read-only projections over
// rm.audit_event and rm.parameter_admission; they hold no key material (I3).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrContractInvalid signals a proposed contract that does not validate against
// pkg/paramcatalog (id, type, scope, cardinality, sensitivity, owner, ...). The
// request was understood and rejected (HTTP 422), not malformed.
var ErrContractInvalid = errors.New("parameter contract invalid")

// ContractInvalidError is the typed ErrContractInvalid: the contract key, the
// best-effort field the shared validator named, and the full validator detail.
// The HTTP layer renders the key/field/detail as additive 422 body fields so
// the Portal can attach the message to the form field instead of parsing the
// message text (SR5.3).
type ContractInvalidError struct {
	ParameterID   string
	SchemaVersion int
	Field         string
	Detail        string
}

func (e ContractInvalidError) Error() string {
	return fmt.Sprintf("%v: %s", ErrContractInvalid, e.Detail)
}

// Unwrap lets errors.Is(err, ErrContractInvalid) succeed.
func (e ContractInvalidError) Unwrap() error { return ErrContractInvalid }

// contractInvalid wraps one shared-validator failure for a contract.
func contractInvalid(contract paramcatalog.Parameter, err error) error {
	return ContractInvalidError{
		ParameterID:   contract.ID,
		SchemaVersion: contract.SchemaVersion,
		Field:         contractErrorField(err.Error()),
		Detail:        err.Error(),
	}
}

// contractFieldNames are the contract fields the shared validator names in its
// error strings. contractErrorField returns the earliest (then most specific)
// one so the Portal can focus the field; an unattributable error returns "".
var contractFieldNames = []string{
	"digestVersion",
	"constraints.values", "constraints.pattern", "constraints.min", "constraints.max",
	"constraints.minLength", "constraints.maxLength", "constraints.format",
	"constraints.minDuration", "constraints.maxDuration", "constraints",
	"conceptRefs", "examples",
	"displayName", "schemaVersion", "endpointKinds", "writeAuthority", "replacedBy",
	"freshness", "sensitivity", "cardinality", "lifecycle", "domain", "unit",
	"scope", "kind", "owner", "type", "id",
}

// contractErrorField extracts the best-effort contract field from a validator
// error string. The parameter id prefix is stripped first, so an id that spells
// a field name cannot shadow the real field. Tokens match on word boundaries,
// so "invalid" does not match "id" and "endpoint-scoped" does not match
// "scope".
func contractErrorField(detail string) string {
	if marker := strings.LastIndex(detail, `parameter "`); marker >= 0 {
		if end := strings.Index(detail[marker:], `": `); end >= 0 {
			detail = detail[marker+end+len(`": `):]
		}
	}
	best, bestIndex, bestLen := "", -1, 0
	for _, field := range contractFieldNames {
		index := contractFieldIndex(detail, field)
		if index < 0 {
			continue
		}
		if bestIndex < 0 || index < bestIndex || (index == bestIndex && len(field) > bestLen) {
			best, bestIndex, bestLen = field, index, len(field)
		}
	}
	return best
}

func contractFieldIndex(s, field string) int {
	for offset := 0; ; {
		index := strings.Index(s[offset:], field)
		if index < 0 {
			return -1
		}
		index += offset
		after := index + len(field)
		if (index == 0 || !isContractWordByte(s[index-1])) &&
			(after == len(s) || !isContractWordByte(s[after])) {
			return index
		}
		offset = index + 1
	}
}

func isContractWordByte(b byte) bool {
	return b == '_' || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// Proposer kinds recorded on an admission row. The startup backfill records
// "migration"; the M4 pack path records "pack".
const (
	ProposerKindOperator = "operator"
	ProposerKindPack     = "pack"
)

// ProposalInput is one operator proposal (POST /catalog/proposals). Actor is the
// authenticated identity, never a request body field; PackID/PackRev are set
// when the proposal originates from a pack edge instead of the Portal.
type ProposalInput struct {
	Contract      paramcatalog.Parameter
	Actor         string
	ProposerKind  string
	PackID        string
	PackRev       int
	Justification string
}

// ProposeParameter records a contract proposal, or amends a pending one, and
// audits it in the same transaction. It never appends a catalog revision: a
// proposal is not resolvable vocabulary (M2 decision 1).
//
// The rules live in proposeParameterTx, which the pack publish path also calls
// inside its own transaction (C5/M4 work 1).
func (db *DB) ProposeParameter(ctx context.Context, in ProposalInput) (ParameterAdmission, error) {
	var zero ParameterAdmission
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The proposal writer takes the same admission lock as a transition, so a
	// proposal and a decision on the same row can never interleave.
	if err := lockAdmissionTx(ctx, tx); err != nil {
		return zero, err
	}
	row, err := proposeParameterTx(ctx, tx, in)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(ctx); err != nil {
		return zero, err
	}
	return row, nil
}

// proposeParameterTx is the transactional body of ProposeParameter: the caller
// holds the admission advisory lock and commits.
//
// Rules:
//   - the contract is validated by building a one-parameter catalog document
//     and parsing it with pkg/paramcatalog (one validator, I5);
//   - a served or terminal row (admitted, deprecated, retired) is immutable for
//     its key: a different contract-identity digest is ErrContractImmutable, an
//     identical one returns the existing row unchanged (idempotent re-proposal);
//   - proposed/in_review is amended in place: contract_json and contract_digest
//     move, proposed_digest keeps the *first* proposal digest, and the owner is
//     never changed by a re-proposal (an ownership change would let any
//     publisher reassign the gate to itself);
//   - an identical re-proposal (same contract, same proposer) is a no-op that
//     writes nothing and audits nothing, so re-publishing an unchanged pack is
//     idempotent instead of appending audit noise;
//   - rejected/withdrawn is terminal: a new schemaVersion is required.
func proposeParameterTx(ctx context.Context, tx pgx.Tx, in ProposalInput) (ParameterAdmission, error) {
	var zero ParameterAdmission
	contract := normalizeProposedContract(in.Contract)
	if err := validateProposedContract(contract); err != nil {
		return zero, err
	}
	if err := admission.ValidateOwner(contract.Owner); err != nil {
		return zero, err
	}
	contractJSON, err := json.Marshal(contract)
	if err != nil {
		return zero, contractInvalid(contract, err)
	}
	digest := paramcatalog.ContractDigest(contract)
	identity := paramcatalog.ContractIdentityDigest(contract)

	proposerKind := strings.TrimSpace(in.ProposerKind)
	if proposerKind == "" {
		proposerKind = ProposerKindOperator
	}

	row, found, err := getParameterAdmission(ctx, tx, contract.ID, contract.SchemaVersion, true)
	if err != nil {
		return zero, err
	}
	updated := found
	proposedDigest := digest
	if found {
		switch row.State {
		case admission.ParameterAdmitted, admission.ParameterDeprecated, admission.ParameterRetired:
			if identity != paramcatalog.ContractIdentityDigest(row.Contract) {
				return zero, fmt.Errorf("%w: %s@%d is %s; a semantic change needs a new schemaVersion",
					ErrContractImmutable, contract.ID, contract.SchemaVersion, row.State)
			}
			return row, nil
		case admission.ParameterRejected, admission.ParameterWithdrawn:
			return zero, fmt.Errorf("%w: %s@%d is %s; propose a new schemaVersion",
				ErrInvalidTransition, contract.ID, contract.SchemaVersion, row.State)
		}
		// Pending: amend the contract in place. The owner is the authorization
		// subject of the row and cannot be reassigned by a re-proposal.
		contract.Owner = row.Owner
		contractJSON, err = json.Marshal(contract)
		if err != nil {
			return zero, contractInvalid(contract, err)
		}
		if digest == row.ContractDigest && reflect.DeepEqual(row.Contract, contract) &&
			proposerKind == row.ProposerKind && in.PackID == row.PackID && in.PackRev == row.PackRev {
			// An identical re-proposal is not a state change: no write and no
			// audit. A pack re-publish with the same content is therefore
			// idempotent (C5/M4 work 2).
			return row, nil
		}
		proposedDigest = row.ProposedDigest
		if proposedDigest == "" {
			// A row inserted before this writer (or by the backfill) has no
			// first-proposal digest; the stored contract is the first proposal.
			proposedDigest = row.ContractDigest
		}
		if _, err := tx.Exec(ctx, `
			UPDATE rm.parameter_admission SET
				contract_json = $3,
				contract_digest = $4,
				proposed_digest = $5,
				owner = $6,
				proposer = $7,
				proposer_kind = $8,
				pack_id = $9,
				pack_rev = $10,
				justification = COALESCE($11::text, justification),
				updated_at = now()
			WHERE parameter_id = $1 AND schema_version = $2`,
			contract.ID, contract.SchemaVersion, contractJSON, digest, proposedDigest,
			contract.Owner, nullableText(in.Actor), proposerKind,
			nullableText(in.PackID), nullableInt(in.PackRev),
			nullableText(in.Justification)); err != nil {
			return zero, err
		}
	} else {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.parameter_admission (
				parameter_id, schema_version, state, contract_json, contract_digest,
				proposed_digest, owner, proposer, proposer_kind, pack_id, pack_rev,
				justification
			) VALUES ($1,$2,$3,$4,$5,$5,$6,$7,$8,$9,$10,$11)`,
			contract.ID, contract.SchemaVersion, admission.ParameterProposed,
			contractJSON, digest, contract.Owner, nullableText(in.Actor), proposerKind,
			nullableText(in.PackID), nullableInt(in.PackRev),
			nullableText(in.Justification)); err != nil {
			return zero, err
		}
	}

	payload := map[string]any{
		"state":          admission.ParameterProposed,
		"owner":          contract.Owner,
		"contractDigest": digest,
		"proposedDigest": proposedDigest,
		"proposerKind":   proposerKind,
		"amended":        updated,
	}
	if in.PackID != "" {
		payload["packId"] = in.PackID
		payload["packRev"] = in.PackRev
	}
	if in.Justification != "" {
		payload["justification"] = in.Justification
	}
	if err := AuditTx(ctx, tx, in.Actor, "parameter.propose",
		AdmissionSubject(contract.ID, contract.SchemaVersion), payload); err != nil {
		return zero, err
	}

	stored, found, err := getParameterAdmission(ctx, tx, contract.ID, contract.SchemaVersion, false)
	if err != nil {
		return zero, err
	}
	if !found {
		return zero, fmt.Errorf("%w: %s@%d disappeared during the proposal",
			ErrAdmissionNotFound, contract.ID, contract.SchemaVersion)
	}
	return stored, nil
}

// ProviderProposal is one provider edge proposed by a pack publish (C5/M4 work
// 1). Every provider edge starts `proposed` (M4 decision 3): a signed pack is
// not an admitted provider, and pinning does not admit. Proposer is the
// authenticated publisher; the edge row holds no key material (I3).
type ProviderProposal struct {
	ParameterID   string
	SchemaVersion int
	PackID        string
	Rev           int
	Capabilities  []string
	RiskClass     string
	Proposer      string
	Justification string
}

// proposeProviderEdgeTx records one pack provider edge in state `proposed` and
// audits it, inside the caller's transaction (the pack publish transaction).
//
// The insert is ON CONFLICT DO NOTHING: an existing edge is never moved by a
// re-publish. In particular a `revoked` edge stays revoked (a security action is
// not resurrected by re-publishing the same immutable content), and an
// `admitted` edge stays admitted (the M4 legacy seed and an operator decision
// are preserved). Only a newly inserted row is audited.
func proposeProviderEdgeTx(ctx context.Context, tx pgx.Tx, edge ProviderProposal) error {
	if strings.TrimSpace(edge.ParameterID) == "" || strings.TrimSpace(edge.PackID) == "" || edge.SchemaVersion < 1 {
		return fmt.Errorf("%w: provider proposal requires parameterId, schemaVersion and packId", ErrContractInvalid)
	}
	param, found, err := getParameterAdmission(ctx, tx, edge.ParameterID, edge.SchemaVersion, false)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("%w: provider edge %s@%d %s@%d has no parameter admission row (fail-closed)",
			ErrAdmissionNotFound, edge.ParameterID, edge.SchemaVersion, edge.PackID, edge.Rev)
	}
	digest := param.ContractDigest
	tag, err := tx.Exec(ctx, `
		INSERT INTO rm.provider_admission (
			parameter_id, schema_version, pack_id, rev, state, contract_digest,
			capabilities, risk_class, proposed_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (parameter_id, schema_version, pack_id, rev) DO NOTHING`,
		edge.ParameterID, edge.SchemaVersion, edge.PackID, edge.Rev,
		admission.ProviderProposed, nullableText(digest),
		nullableStrings(edge.Capabilities), nullableText(edge.RiskClass),
		nullableText(edge.Proposer))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	payload := map[string]any{
		"state":          admission.ProviderProposed,
		"packId":         edge.PackID,
		"rev":            edge.Rev,
		"contractDigest": digest,
	}
	if len(edge.Capabilities) > 0 {
		payload["capabilities"] = edge.Capabilities
	}
	if edge.RiskClass != "" {
		payload["riskClass"] = edge.RiskClass
	}
	if edge.Justification != "" {
		payload["justification"] = edge.Justification
	}
	return AuditTx(ctx, tx, edge.Proposer, "provider.propose",
		AdmissionSubject(edge.ParameterID, edge.SchemaVersion), payload)
}

// normalizeProposedContract applies the proposal-only default: a proposal is
// not served, so an omitted lifecycle is a document detail (the document
// builder rebuilds it from the admission state). The proposal writer and the
// admission amendment path share this normalization so an omitted lifecycle
// never changes the validation outcome.
func normalizeProposedContract(contract paramcatalog.Parameter) paramcatalog.Parameter {
	if strings.TrimSpace(contract.Lifecycle) == "" {
		contract.Lifecycle = paramcatalog.LifecycleActive
	}
	return contract
}

// validateProposedContract runs the contract through the one catalog validator:
// a one-parameter document is canonicalized and parsed, so id syntax, type,
// scope, cardinality, kind, sensitivity, lifecycle, writeAuthority, freshness
// and the endpoint/domain/v2 rules are all checked by pkg/paramcatalog (I5).
//
// The one-parameter document shape follows the contract: a v2 contract (or one
// carrying v2-only fields) needs a v2 document, while a pure v1 contract keeps
// the v1 document, so its validation behavior is unchanged. The failure is a
// typed ContractInvalidError so the HTTP layer can name the contract and the
// best-effort field.
func validateProposedContract(contract paramcatalog.Parameter) error {
	schemaVersion := paramcatalog.SchemaVersionV1
	if paramcatalog.RequiresV2Document(contract) {
		schemaVersion = paramcatalog.SchemaVersionV2
	}
	doc := &paramcatalog.Catalog{
		SchemaVersion: schemaVersion,
		Parameters:    []paramcatalog.Parameter{contract},
		LegacyDims:    []string{},
	}
	canonical, err := paramcatalog.Canonical(doc)
	if err != nil {
		return contractInvalid(contract, err)
	}
	if _, err := paramcatalog.Parse(canonical); err != nil {
		return contractInvalid(contract, err)
	}
	return nil
}

// AuditEvent is one rm.audit_event row (P11) as the admission detail renders it.
type AuditEvent struct {
	EventID uuid.UUID       `json:"eventId"`
	At      time.Time       `json:"at"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Subject string          `json:"subject"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// Audit subject limits: the admission detail asks for 50 by default and never
// more than 200, so one contract's trail stays bounded.
const (
	AuditSubjectDefaultLimit = 50
	AuditSubjectMaxLimit     = 200
)

// ListAuditEventsBySubject returns the audit trail of one subject newest first.
// A non-positive limit means the default (50); a larger one is capped (200). An
// empty subject returns no rows (fail closed, no full-table scan).
func (db *DB) ListAuditEventsBySubject(ctx context.Context, subject string, limit int) ([]AuditEvent, error) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return []AuditEvent{}, nil
	}
	if limit <= 0 {
		limit = AuditSubjectDefaultLimit
	}
	if limit > AuditSubjectMaxLimit {
		limit = AuditSubjectMaxLimit
	}
	rows, err := db.Pool.Query(ctx, `
		SELECT event_id, at, actor, action, subject, COALESCE(payload::text, '')
		FROM rm.audit_event
		WHERE subject = $1
		ORDER BY at DESC, event_id DESC
		LIMIT $2`, subject, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var (
			event   AuditEvent
			payload string
		)
		if err := rows.Scan(&event.EventID, &event.At, &event.Actor, &event.Action,
			&event.Subject, &payload); err != nil {
			return nil, err
		}
		if payload != "" {
			event.Payload = json.RawMessage(payload)
		}
		out = append(out, event)
	}
	return out, rows.Err()
}

// AdmissionStateAges returns the created_at of the oldest parameter admission
// row per state. The HTTP layer turns them into the queue age gauge
// (relando_engine_parameter_admissions_age_seconds{state}); the store keeps the
// clock out of the query so a scrape never depends on the database's timezone.
func (db *DB) AdmissionStateAges(ctx context.Context) (map[string]time.Time, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT state, min(created_at)
		FROM rm.parameter_admission
		GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var (
			state  string
			oldest time.Time
		)
		if err := rows.Scan(&state, &oldest); err != nil {
			return nil, err
		}
		out[state] = oldest
	}
	return out, rows.Err()
}

// GetProviderAdmission returns one provider edge; found is false when the
// (parameter, pack, rev) key is unknown.
func (db *DB) GetProviderAdmission(ctx context.Context, id string, schemaVersion int, packID string, rev int) (ProviderAdmission, bool, error) {
	return getProviderAdmission(ctx, db.Pool, id, schemaVersion, packID, rev, false)
}
