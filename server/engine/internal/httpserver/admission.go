package httpserver

// Control-plane parameter and provider admission (C5/M3).
//
// Admission is a publishing governance surface, not a second execution gate:
// the state rows decide which contracts and provider edges may be resolved, and
// execution stays gated by planDigest + supplyLockDigest (P14). Every route here
// is human-only (`publish` or `admin`, never a machine key) and the actor always
// comes from the authenticated identity, never from the body.
//
// Errors are machine-readable (`{code, message, ...}`): the Portal keys its
// disabled-action reasons and the retirement impact panel off `code`, and a
// denial is audited with `outcome: denied` because an owner gate that logs only
// successes is not an audit trail (C5 §1.7).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/admission"
	"github.com/fatterdev/relando/server/engine/internal/auth"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

// catalogOwnersEnv is the ENGINE_CATALOG_OWNERS subject list for the
// catalog-owner seat (comma-separated).
const catalogOwnersEnv = "ENGINE_CATALOG_OWNERS"

// catalogOwners parses ENGINE_CATALOG_OWNERS: a comma-separated subject list
// for seat:catalog-owner. Entries are trimmed and empty entries are ignored. The
// environment is read per request and never cached, so a configuration change
// takes effect on the next decision and tests can narrow it with t.Setenv.
func catalogOwners() []string {
	raw := strings.TrimSpace(os.Getenv(catalogOwnersEnv))
	if raw == "" {
		return nil
	}
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if subject := strings.TrimSpace(part); subject != "" {
			out = append(out, subject)
		}
	}
	return out
}

// catalogSeatOwner reports whether the identity may decide seat-owned
// admissions: an admin override or a subject configured for the catalog-owner
// seat. It mirrors admission.Authorize for the only seat v1 resolves, so the
// Portal can disable an action with the owner reason instead of guessing. A
// user:<subject> owner is matched by the client against the identity subject;
// this capability is the seat part of the gate.
func catalogSeatOwner(id auth.Identity) bool {
	if id.HasRole(auth.RoleAdmin) {
		return true
	}
	for _, subject := range catalogOwners() {
		if subject == id.Subject {
			return true
		}
	}
	return false
}

// admissionUsedBy is the used-by projection of one contract: the retirement
// impact (entries, releases, hosts) plus the enabled packs that declare an edge
// for it. Packs are display evidence, not a retirement gate.
type admissionUsedBy struct {
	Entries  []string `json:"entries"`
	Releases []string `json:"releases"`
	Hosts    []string `json:"hosts"`
	Packs    []string `json:"packs"`
}

// admissionDetail is GET /catalog/admissions/{parameterId}/{schemaVersion}.
type admissionDetail struct {
	Admission    store.ParameterAdmission  `json:"admission"`
	Providers    []store.ProviderAdmission `json:"providers"`
	UsedBy       admissionUsedBy           `json:"usedBy"`
	ImpactDigest string                    `json:"impactDigest"`
	Audit        []store.AuditEvent        `json:"audit"`
}

// admissionTransitionRequest is the body of
// POST /catalog/admissions/{parameterId}/{schemaVersion}/transition.
type admissionTransitionRequest struct {
	Action        string                  `json:"action"`
	Justification string                  `json:"justification"`
	Contract      *paramcatalog.Parameter `json:"contract,omitempty"`
	ReplacedBy    int                     `json:"replacedBy,omitempty"`
	Force         bool                    `json:"force,omitempty"`
	ImpactDigest  string                  `json:"impactDigest,omitempty"`
}

// admissionTransitionResponse is one committed transition.
type admissionTransitionResponse struct {
	Admission       store.ParameterAdmission `json:"admission"`
	Revision        catalogRevisionSummary   `json:"revision"`
	RevisionChanged bool                     `json:"revisionChanged"`
	Impact          admission.Impact         `json:"impact"`
}

// admissionProposalRequest is the body of POST /catalog/proposals.
type admissionProposalRequest struct {
	Contract      paramcatalog.Parameter `json:"contract"`
	Justification string                 `json:"justification"`
	PackID        string                 `json:"packId"`
	PackRev       int                    `json:"packRev"`
}

// providerTransitionRequest is the body of the provider transition route.
type providerTransitionRequest struct {
	Action        string `json:"action"`
	Justification string `json:"justification"`
	Reason        string `json:"reason"`
}

// writeAdmissionError writes the machine-readable admission failure body. extra
// carries the evidence a caller needs to act (owner, impact, impactDigest).
func writeAdmissionError(w http.ResponseWriter, status int, code, message string, extra map[string]any) {
	body := make(map[string]any, len(extra)+2)
	body["code"] = code
	body["message"] = message
	for key, value := range extra {
		body[key] = value
	}
	writeJSON(w, status, body)
}

// contractInvalidExtra renders the typed store.ContractInvalidError as additive
// 422 body fields: the contract key, the best-effort field and the full
// validator detail. The Portal attaches the message to the form field instead
// of parsing the text (SR5.3).
func contractInvalidExtra(err error) map[string]any {
	var invalid store.ContractInvalidError
	if !errors.As(err, &invalid) {
		return nil
	}
	extra := map[string]any{
		"parameterId":   invalid.ParameterID,
		"schemaVersion": invalid.SchemaVersion,
		"detail":        invalid.Detail,
	}
	if invalid.Field != "" {
		extra["field"] = invalid.Field
	}
	return extra
}

// decodeAdmissionBody decodes one bounded JSON request body.
func decodeAdmissionBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeAdmissionError(w, http.StatusBadRequest, "invalid-body", err.Error(), nil)
		return false
	}
	return true
}

// pathSchemaVersion parses the {schemaVersion} path segment.
func pathSchemaVersion(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := strings.TrimSpace(r.PathValue("schemaVersion"))
	version, err := strconv.Atoi(raw)
	if err != nil || version < 1 {
		writeAdmissionError(w, http.StatusBadRequest, "invalid-schema-version",
			"schemaVersion must be a positive integer", nil)
		return 0, false
	}
	return version, true
}

// pathRev parses the provider {rev} path segment.
func pathRev(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := strings.TrimSpace(r.PathValue("rev"))
	rev, err := strconv.Atoi(raw)
	if err != nil || rev < 1 {
		writeAdmissionError(w, http.StatusBadRequest, "invalid-rev",
			"rev must be a positive integer", nil)
		return 0, false
	}
	return rev, true
}

// refreshAdmissionAgeGauges publishes the age of the oldest admission row per
// state. A state with no row is reset to zero, so a drained queue never keeps a
// stale age from an earlier scrape.
func (s *Server) refreshAdmissionAgeGauges(ctx context.Context) {
	ages, err := s.DB.AdmissionStateAges(ctx)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, state := range admission.ParameterStates() {
		var age int64
		if oldest, ok := ages[state]; ok {
			if seconds := int64(now.Sub(oldest).Seconds()); seconds > 0 {
				age = seconds
			}
		}
		s.Metrics.SetGauge(renderSeries("relando_engine_parameter_admissions_age_seconds",
			map[string]string{"state": state}), age)
	}
}

// setVocabularyGauges publishes the serving revision identity: revision_id is
// the monotonic revision counter and document_bytes the canonical document size.
func (s *Server) setVocabularyGauges(rev store.CatalogRevision) {
	s.Metrics.SetGauge("relando_engine_vocabulary_revision", rev.RevisionID)
	s.Metrics.SetGauge("relando_engine_vocabulary_document_bytes", int64(len(rev.DocumentJSON)))
}

// admissionImpactHosts returns the hosts whose selected release's effective
// supply lock pins the contract. The locks live in the fleet snapshot (the store
// impact covers entries, releases and packs), so the HTTP layer adds them.
func (s *Server) admissionImpactHosts(ctx context.Context, id string, schemaVersion int) ([]string, error) {
	snap, err := s.servingSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	hosts := []string{}
	if snap == nil {
		return hosts, nil
	}
	for hostID, hint := range snap.selections {
		if hint.releaseID == "" {
			continue
		}
		lock, found := snap.releaseLocks[hint.releaseID]
		if !found {
			continue
		}
		for _, param := range lock.Parameters {
			if param.ID == id && param.SchemaVersion == schemaVersion {
				hosts = append(hosts, hostID)
				break
			}
		}
	}
	sort.Strings(hosts)
	return hosts, nil
}

// listAdmissions serves the admission queue, filtered by state/owner/parameter.
func (s *Server) listAdmissions(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	filter := store.AdmissionFilter{
		State:       strings.TrimSpace(query.Get("state")),
		Owner:       strings.TrimSpace(query.Get("owner")),
		ParameterID: strings.TrimSpace(query.Get("parameter")),
	}
	if filter.State != "" {
		if err := admission.ValidateState(admission.StateKindParameter, filter.State); err != nil {
			writeAdmissionError(w, http.StatusBadRequest, "invalid-state", err.Error(), nil)
			return
		}
	}
	rows, err := s.DB.ListParameterAdmissions(r.Context(), filter)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	s.refreshAdmissionAgeGauges(r.Context())
	writeJSON(w, http.StatusOK, rows)
}

// getAdmission serves one contract's detail: the admission row, its provider
// edges, the used-by projection (store references plus snapshot host locks) and
// the audit trail.
func (s *Server) getAdmission(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(r.PathValue("parameterId"))
	schemaVersion, ok := pathSchemaVersion(w, r)
	if !ok {
		return
	}
	row, found, err := s.DB.GetParameterAdmission(ctx, id, schemaVersion)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if !found {
		writeAdmissionError(w, http.StatusNotFound, "admission-not-found",
			fmt.Sprintf("%s@%d has no admission record", id, schemaVersion), nil)
		return
	}
	refs, err := s.DB.AdmissionReferences(ctx, id, schemaVersion)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	hosts, err := s.admissionImpactHosts(ctx, id, schemaVersion)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	providers, err := s.DB.ListProviderAdmissions(ctx, id, schemaVersion)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	audit, err := s.DB.ListAuditEventsBySubject(ctx, store.AdmissionSubject(id, schemaVersion), 50)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	impact := admission.Impact{Entries: refs.Entries, Releases: refs.Releases, Hosts: hosts}
	impact.Normalize()
	writeJSON(w, http.StatusOK, admissionDetail{
		Admission: row,
		Providers: providers,
		UsedBy: admissionUsedBy{
			Entries:  refs.Entries,
			Releases: refs.Releases,
			Hosts:    hosts,
			Packs:    refs.Packs,
		},
		ImpactDigest: impact.Digest(),
		Audit:        audit,
	})
}

// transitionAdmission applies one parameter admission transition. The actor is
// the authenticated identity and the owner gate is the configured
// ENGINE_CATALOG_OWNERS list plus an admin override; a denial is audited.
func (s *Server) transitionAdmission(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(r.PathValue("parameterId"))
	schemaVersion, ok := pathSchemaVersion(w, r)
	if !ok {
		return
	}
	var body admissionTransitionRequest
	if !decodeAdmissionBody(w, r, &body) {
		return
	}
	action := strings.TrimSpace(body.Action)
	if action == "" {
		writeAdmissionError(w, http.StatusBadRequest, "action-required",
			"action is required (review|admit|reject|withdraw|deprecate|retire|request_changes)", nil)
		return
	}

	// Read the row first so a denial can be audited with the real owner and the
	// current state (the metric's denial label); the store re-reads it under the
	// admission lock, so this is evidence, not the decision.
	row, found, err := s.DB.GetParameterAdmission(ctx, id, schemaVersion)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if !found {
		writeAdmissionError(w, http.StatusNotFound, "admission-not-found",
			fmt.Sprintf("%s@%d has no admission record", id, schemaVersion), nil)
		return
	}

	actor := s.actorFromRequest(r, "")
	identity := identityFromContext(ctx)
	in := store.ParameterTransitionInput{
		ParameterID:   id,
		SchemaVersion: schemaVersion,
		Action:        action,
		Actor:         actor,
		Admin:         identity.HasRole(auth.RoleAdmin),
		Owners:        catalogOwners(),
		Justification: strings.TrimSpace(body.Justification),
		Contract:      body.Contract,
		ReplacedBy:    body.ReplacedBy,
		Force:         body.Force,
		ImpactDigest:  strings.TrimSpace(body.ImpactDigest),
	}

	// Retirement requires the computed impact: the store compares the digest of
	// exactly this set, so a hand-typed count is never trusted.
	if target, ok := admission.ActionTarget(action); ok && target == admission.ParameterRetired {
		impact, err := s.DB.AdmissionImpactReferences(ctx, id, schemaVersion)
		if err != nil {
			writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
			return
		}
		hosts, err := s.admissionImpactHosts(ctx, id, schemaVersion)
		if err != nil {
			writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
			return
		}
		impact.Hosts = hosts
		impact.Normalize()
		in.Impact = impact
	}

	result, err := s.DB.TransitionParameter(ctx, in)
	if err != nil {
		s.writeTransitionError(w, r, action, row, actor, err)
		return
	}
	s.Metrics.IncLabel("relando_engine_parameter_admissions_total", map[string]string{
		"state":   result.Admission.State,
		"outcome": "allowed",
	})
	s.setVocabularyGauges(result.Revision)
	// The snapshot carries the admission projection (C5/M4), so every
	// transition invalidates it, not only one that advances the revision.
	s.invalidateFleetCache()
	writeJSON(w, http.StatusOK, admissionTransitionResponse{
		Admission:       result.Admission,
		Revision:        catalogRevisionSummaryFrom(result.Revision),
		RevisionChanged: result.RevisionChanged,
		Impact:          result.Impact,
	})
}

// writeTransitionError maps a transition failure to its HTTP status/code, audits
// a denial, and counts it. Owner denials are the audited refusals C5 §1.7
// requires; the impact refusals carry the computed set so the caller can render
// the confirmation panel.
func (s *Server) writeTransitionError(w http.ResponseWriter, r *http.Request, action string, row store.ParameterAdmission, actor string, err error) {
	deny := func(reason string) {
		_ = s.DB.Audit(r.Context(), actor, "parameter."+action,
			store.AdmissionSubject(row.ParameterID, row.SchemaVersion), map[string]any{
				"outcome": "denied",
				"reason":  reason,
				"owner":   row.Owner,
				"actor":   actor,
				"state":   row.State,
			})
		s.Metrics.IncLabel("relando_engine_parameter_admissions_total", map[string]string{
			"state":   row.State,
			"outcome": "denied",
		})
	}
	var impactRequired store.ImpactRequiredError
	switch {
	case errors.Is(err, admission.ErrOwnerInvalid):
		deny("owner-invalid")
		writeAdmissionError(w, http.StatusUnprocessableEntity, "owner-invalid", err.Error(),
			map[string]any{"owner": row.Owner})
	case errors.Is(err, admission.ErrOwnerRequired):
		deny("owner-required")
		writeAdmissionError(w, http.StatusForbidden, "owner-required", err.Error(),
			map[string]any{"owner": row.Owner})
	case errors.As(err, &impactRequired):
		writeAdmissionError(w, http.StatusUnprocessableEntity, "impact-required", err.Error(),
			map[string]any{"impact": impactRequired.Impact, "impactDigest": impactRequired.Digest})
	case errors.Is(err, store.ErrImpactStale):
		writeAdmissionError(w, http.StatusUnprocessableEntity, "impact-stale", err.Error(), nil)
	case errors.Is(err, store.ErrAdmissionNotFound):
		writeAdmissionError(w, http.StatusNotFound, "admission-not-found", err.Error(), nil)
	case errors.Is(err, store.ErrContractImmutable):
		writeAdmissionError(w, http.StatusConflict, "contract-immutable", err.Error(), nil)
	case errors.Is(err, store.ErrContractInvalid):
		// An owner amendment that fails the shared validator: a 422 with the
		// contract key, the best-effort field and the full detail (SR5.3).
		writeAdmissionError(w, http.StatusUnprocessableEntity, "contract-invalid", err.Error(), contractInvalidExtra(err))
	case errors.Is(err, store.ErrAdmissionIncomplete):
		// Fail closed: the admission table does not cover the active revision, so
		// rebuilding would drop served contracts. Operator action is required.
		writeAdmissionError(w, http.StatusConflict, "admission-incomplete", err.Error(), nil)
	case errors.Is(err, store.ErrInvalidTransition):
		writeAdmissionError(w, http.StatusConflict, "invalid-transition", err.Error(), nil)
	default:
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
	}
}

// proposeParameter records an operator proposal (derived/manual/internal
// parameters included). It never changes the catalog document.
func (s *Server) proposeParameter(w http.ResponseWriter, r *http.Request) {
	var body admissionProposalRequest
	if !decodeAdmissionBody(w, r, &body) {
		return
	}
	row, err := s.DB.ProposeParameter(r.Context(), store.ProposalInput{
		Contract:      body.Contract,
		Actor:         s.actorFromRequest(r, ""),
		ProposerKind:  store.ProposerKindOperator,
		PackID:        strings.TrimSpace(body.PackID),
		PackRev:       body.PackRev,
		Justification: strings.TrimSpace(body.Justification),
	})
	if err != nil {
		switch {
		case errors.Is(err, admission.ErrOwnerInvalid):
			writeAdmissionError(w, http.StatusUnprocessableEntity, "owner-invalid", err.Error(), nil)
		case errors.Is(err, admission.ErrOwnerRequired):
			writeAdmissionError(w, http.StatusUnprocessableEntity, "owner-required", err.Error(), nil)
		case errors.Is(err, store.ErrContractInvalid):
			writeAdmissionError(w, http.StatusUnprocessableEntity, "contract-invalid", err.Error(), contractInvalidExtra(err))
		case errors.Is(err, store.ErrContractImmutable):
			writeAdmissionError(w, http.StatusConflict, "contract-immutable", err.Error(), nil)
		case errors.Is(err, store.ErrInvalidTransition):
			writeAdmissionError(w, http.StatusConflict, "invalid-transition", err.Error(), nil)
		default:
			writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		}
		return
	}
	// The snapshot carries the admission projection: a proposal changes the
	// pending state the publish pre-scan and observation gate read.
	s.invalidateFleetCache()
	writeJSON(w, http.StatusCreated, row)
}

// transitionProvider admits or revokes one provider edge. The owner gate is the
// parameter row's owner; the store writes the provider audit.
func (s *Server) transitionProvider(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(r.PathValue("parameterId"))
	schemaVersion, ok := pathSchemaVersion(w, r)
	if !ok {
		return
	}
	packID := strings.TrimSpace(r.PathValue("packId"))
	if packID == "" {
		writeAdmissionError(w, http.StatusBadRequest, "invalid-pack-id", "packId is required", nil)
		return
	}
	rev, ok := pathRev(w, r)
	if !ok {
		return
	}
	var body providerTransitionRequest
	if !decodeAdmissionBody(w, r, &body) {
		return
	}
	action := strings.TrimSpace(body.Action)
	if action == "" {
		writeAdmissionError(w, http.StatusBadRequest, "action-required",
			"action is required (admit|revoke)", nil)
		return
	}

	param, found, err := s.DB.GetParameterAdmission(ctx, id, schemaVersion)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if !found {
		writeAdmissionError(w, http.StatusNotFound, "admission-not-found",
			fmt.Sprintf("%s@%d has no admission record", id, schemaVersion), nil)
		return
	}
	provider, found, err := s.DB.GetProviderAdmission(ctx, id, schemaVersion, packID, rev)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	if !found {
		writeAdmissionError(w, http.StatusNotFound, "provider-not-found",
			fmt.Sprintf("%s@%d %s@%d has no provider admission record", id, schemaVersion, packID, rev), nil)
		return
	}

	actor := s.actorFromRequest(r, "")
	identity := identityFromContext(ctx)
	updated, err := s.DB.TransitionProvider(ctx, store.ProviderTransitionInput{
		ParameterID:    id,
		SchemaVersion:  schemaVersion,
		PackID:         packID,
		Rev:            rev,
		Action:         action,
		Actor:          actor,
		Admin:          identity.HasRole(auth.RoleAdmin),
		Owners:         catalogOwners(),
		Justification:  strings.TrimSpace(body.Justification),
		Reason:         strings.TrimSpace(body.Reason),
		ContractDigest: param.ContractDigest,
	})
	if err != nil {
		denyProvider := func(reason string) {
			_ = s.DB.Audit(ctx, actor, "provider."+action, store.AdmissionSubject(id, schemaVersion),
				map[string]any{
					"outcome":   "denied",
					"reason":    reason,
					"owner":     param.Owner,
					"actor":     actor,
					"packId":    packID,
					"rev":       rev,
					"fromState": provider.State,
				})
		}
		switch {
		case errors.Is(err, admission.ErrOwnerInvalid):
			denyProvider("owner-invalid")
			writeAdmissionError(w, http.StatusUnprocessableEntity, "owner-invalid", err.Error(),
				map[string]any{"owner": param.Owner})
		case errors.Is(err, admission.ErrOwnerRequired):
			denyProvider("owner-required")
			writeAdmissionError(w, http.StatusForbidden, "owner-required", err.Error(),
				map[string]any{"owner": param.Owner})
		case errors.Is(err, store.ErrAdmissionNotFound):
			writeAdmissionError(w, http.StatusNotFound, "provider-not-found", err.Error(), nil)
		case errors.Is(err, store.ErrInvalidTransition):
			writeAdmissionError(w, http.StatusConflict, "invalid-transition", err.Error(), nil)
		default:
			writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		}
		return
	}
	// The snapshot carries the provider edge states (C5/M4): admit/revoke must
	// be visible to the next resolution and observation report.
	s.invalidateFleetCache()
	writeJSON(w, http.StatusOK, updated)
}
