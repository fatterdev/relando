package httpserver

// C5/M4: admission at the publish and pin ingress.
//
// Admission decides which contracts and provider edges may be *resolved*; it is
// never a second execution gate (P14 unchanged). The publish pre-scan and the
// pin gate are the two ingress points M4-B1 owns:
//
//   - publish: an entry/release that references a proposed, rejected, withdrawn
//     or retired contract is a hard 422 with the precise reason code, before the
//     generic vocabulary validator can turn it into an "unknown dimension";
//   - pin: enabling a pack whose parameter edges are all non-admitted is a 409
//     `no-admitted-edge` with the proposed list, so a pinned pack is never
//     mistaken for an admitted provider.
//
// Both read the serving snapshot's admission projection (one read per rebuild);
// the pack-proposal path itself is M4-B2.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/jackc/pgx/v5"
)

// admissionDimBlock is the structured admission refusal for one dim: the reason
// code, the human detail, the contract id and (for deprecation) the replacement
// schemaVersion.
type admissionDimBlock struct {
	Code        string
	Detail      string
	ParameterID string
	ReplacedBy  int
}

// admissionDimBlockFor returns the admission refusal for one predicate or
// advances dim, or not-blocked when the dim is admissible. A dim that names a
// proposed/in_review/rejected/withdrawn contract is parameter-not-admitted; a
// retired contract is parameter-retired; a deprecated-only (or otherwise absent
// from the active document) contract is parameter-deprecated with the
// replacement in the detail. An admitted or deprecated *active* contract is not
// blocked: deprecation gates versioned edges, not bare predicate dims (C5 M4
// decision 6).
func admissionDimBlockFor(snap *fleetSnapshot, dim string) (admissionDimBlock, bool) {
	dim = strings.TrimSpace(dim)
	if snap == nil || snap.admission == nil || dim == "" {
		return admissionDimBlock{}, false
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		return admissionDimBlock{}, false
	}
	if p, ok := catalog.ParameterForDim(dim); ok {
		return admissionStateBlock(snap.admission, p.ID, p.SchemaVersion, true)
	}
	// The dim is absent from the active document: only the projection knows
	// whether it is retired, pending or deprecated-only. Resolve an alias
	// spelling to its canonical dim first.
	resolved := dim
	if to, ok := catalog.Aliases()[dim]; ok {
		resolved = to
	}
	return admissionProjectionOnlyBlock(snap.admission, resolved)
}

// admissionStateBlock maps one projected contract to a publish refusal. active
// means the contract is the document's active version, so deprecation is not a
// bare-dim blocker.
func admissionStateBlock(view *supply.AdmissionView, id string, schemaVersion int, active bool) (admissionDimBlock, bool) {
	row, ok := view.Parameter(id, schemaVersion)
	if !ok {
		return admissionDimBlock{}, false
	}
	switch row.State {
	case supply.ParameterStateRetired:
		return admissionDimBlock{
			Code:        supply.ReasonParameterRetired,
			Detail:      fmt.Sprintf("%s@%d is retired (fail-closed)", id, schemaVersion),
			ParameterID: id,
		}, true
	case supply.ParameterStateProposed, supply.ParameterStateInReview,
		supply.ParameterStateRejected, supply.ParameterStateWithdrawn:
		return admissionDimBlock{
			Code:        supply.ReasonParameterNotAdmitted,
			Detail:      fmt.Sprintf("%s@%d is %s (fail-closed)", id, schemaVersion, row.State),
			ParameterID: id,
		}, true
	case supply.ParameterStateDeprecated:
		if active {
			return admissionDimBlock{}, false
		}
		return deprecatedDimBlock(row), true
	}
	return admissionDimBlock{}, false
}

// admissionProjectionOnlyBlock maps an id that has no active document version to
// the precise admission reason. Retired wins (forward-only), then a pending
// state, then a deprecated-only contract with its replacement.
func admissionProjectionOnlyBlock(view *supply.AdmissionView, id string) (admissionDimBlock, bool) {
	var rows []supply.ParameterAdmission
	for _, row := range view.Parameters {
		if row.ID == id {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return admissionDimBlock{}, false
	}
	for _, row := range rows {
		if row.State == supply.ParameterStateRetired {
			return admissionDimBlock{
				Code:        supply.ReasonParameterRetired,
				Detail:      fmt.Sprintf("%s@%d is retired (fail-closed)", row.ID, row.SchemaVersion),
				ParameterID: row.ID,
			}, true
		}
	}
	for _, row := range rows {
		switch row.State {
		case supply.ParameterStateProposed, supply.ParameterStateInReview,
			supply.ParameterStateRejected, supply.ParameterStateWithdrawn:
			return admissionDimBlock{
				Code:        supply.ReasonParameterNotAdmitted,
				Detail:      fmt.Sprintf("%s@%d is %s (fail-closed)", row.ID, row.SchemaVersion, row.State),
				ParameterID: row.ID,
			}, true
		}
	}
	var deprecated *supply.ParameterAdmission
	for i := range rows {
		if rows[i].State != supply.ParameterStateDeprecated {
			continue
		}
		if deprecated == nil || rows[i].SchemaVersion > deprecated.SchemaVersion {
			deprecated = &rows[i]
		}
	}
	if deprecated != nil {
		return deprecatedDimBlock(*deprecated), true
	}
	return admissionDimBlock{}, false
}

// deprecatedDimBlock renders the deprecation refusal with the replacement.
func deprecatedDimBlock(row supply.ParameterAdmission) admissionDimBlock {
	detail := fmt.Sprintf("%s@%d is deprecated (fail-closed for a new reference)", row.ID, row.SchemaVersion)
	if row.ReplacedBy > 0 {
		detail = fmt.Sprintf("%s@%d is deprecated; replacedBy schemaVersion %d", row.ID, row.SchemaVersion, row.ReplacedBy)
	}
	return admissionDimBlock{
		Code:        supply.ReasonParameterDeprecated,
		Detail:      detail,
		ParameterID: row.ID,
		ReplacedBy:  row.ReplacedBy,
	}
}

// admissionPredicateBlock walks one predicate document and returns the first
// admission-blocked dim. A malformed document is left to the validator: the
// pre-scan never masks a parse error with an admission reason.
func admissionPredicateBlock(snap *fleetSnapshot, doc json.RawMessage) (admissionDimBlock, bool) {
	if len(doc) == 0 || string(doc) == "null" {
		return admissionDimBlock{}, false
	}
	var parsed matcher.PredicateDoc
	if err := json.Unmarshal(doc, &parsed); err != nil {
		return admissionDimBlock{}, false
	}
	var (
		block admissionDimBlock
		found bool
	)
	matcher.WalkClauses(parsed, true, func(clause matcher.Clause, _ bool) {
		if found {
			return
		}
		if b, blocked := admissionDimBlockFor(snap, clause.Dim); blocked {
			block, found = b, true
		}
	})
	return block, found
}

// admissionEntryBlock is the catalog-entry publish pre-scan: when/requires
// clauses plus the advancesDoc dims (which are also catalogued dims).
func admissionEntryBlock(snap *fleetSnapshot, row store.CatalogRow) (admissionDimBlock, bool) {
	for _, doc := range []json.RawMessage{row.WhenDoc, row.RequiresDoc} {
		if block, blocked := admissionPredicateBlock(snap, doc); blocked {
			return block, true
		}
	}
	if len(row.AdvancesDoc) == 0 || string(row.AdvancesDoc) == "null" {
		return admissionDimBlock{}, false
	}
	var advances map[string]json.RawMessage
	if err := json.Unmarshal(row.AdvancesDoc, &advances); err != nil {
		return admissionDimBlock{}, false
	}
	dims := make([]string, 0, len(advances))
	for dim := range advances {
		dims = append(dims, dim)
	}
	sort.Strings(dims)
	for _, dim := range dims {
		if block, blocked := admissionDimBlockFor(snap, dim); blocked {
			return block, true
		}
	}
	return admissionDimBlock{}, false
}

// admissionRequirementsBlock is the release publish/preview pre-scan over the
// standalone predicate requirements.
func admissionRequirementsBlock(snap *fleetSnapshot, requirements []store.ReleaseRequirement) (admissionDimBlock, bool) {
	for _, requirement := range requirements {
		if block, blocked := admissionPredicateBlock(snap, requirement.PredicateDoc); blocked {
			return block, true
		}
	}
	return admissionDimBlock{}, false
}

// writeAdmissionBlock writes the machine-readable 422 publish refusal.
func writeAdmissionBlock(w http.ResponseWriter, block admissionDimBlock) {
	extra := map[string]any{"parameterId": block.ParameterID}
	if block.ReplacedBy > 0 {
		extra["replacedBy"] = block.ReplacedBy
	}
	writeAdmissionError(w, http.StatusUnprocessableEntity, block.Code, block.Detail, extra)
}

// snapshotAdmissionProjection rebuilds the store projection from the serving
// snapshot, so the pack publish gate reads the same admission state as the pin
// and observation gates without a second database read. A snapshot without an
// admission view yields the zero projection: catalog-only, pre-M4 behavior.
func snapshotAdmissionProjection(snap *fleetSnapshot) store.AdmissionProjection {
	if snap == nil || snap.admission == nil {
		return store.AdmissionProjection{}
	}
	return store.AdmissionProjection{
		Parameters: snap.admission.Parameters,
		Retired:    snap.admission.Retired,
		Providers:  snap.providerStates,
	}
}

// proposedEdge is one pack parameter edge that is not admitted at the pinned rev.
type proposedEdge struct {
	ParameterID   string `json:"parameterId"`
	SchemaVersion int    `json:"schemaVersion"`
	State         string `json:"state"`
}

// extensionAdmissionEdge is one pack parameter edge and its admission state at
// one rev. ParameterState is the contract state (or "missing" when nothing has
// been proposed); ProviderState is set for probe edges only.
type extensionAdmissionEdge struct {
	ParameterID    string `json:"parameterId"`
	SchemaVersion  int    `json:"schemaVersion"`
	Probe          bool   `json:"probe"`
	ParameterState string `json:"parameterState"`
	ProviderState  string `json:"providerState,omitempty"`
	Admitted       bool   `json:"admitted"`
}

// extensionAdmissionAssessment is the read-only pin assessment of one pack rev.
// It applies exactly the pin-gate decision (pinEdgeAdmission) so the Portal can
// show the disabled reason before a write; it never writes and never admits.
type extensionAdmissionAssessment struct {
	PackID     string                   `json:"packId"`
	Rev        int                      `json:"rev"`
	Indexed    bool                     `json:"indexed"`
	PinAllowed bool                     `json:"pinAllowed"`
	Reason     string                   `json:"reason,omitempty"`
	Edges      []extensionAdmissionEdge `json:"edges"`
	Admitted   []string                 `json:"admitted"`
	Proposed   []proposedEdge           `json:"proposed"`
}

// pinAdmissionGate refuses to enable a pin when the pack declares parameter
// edges and none is admitted (C5 M4 decision 4). A pack with no parameter edges
// (handlers/ops/executors only) and a legacy pack without a manifest index are
// unaffected. The gate never writes an admission row: re-pinning cannot
// resurrect a revoked edge.
func (s *Server) pinAdmissionGate(ctx context.Context, packID string, rev int) ([]proposedEdge, bool, error) {
	row, err := s.DB.GetExtensionManifest(ctx, packID, rev)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, nil
		}
		return nil, false, err
	}
	manifest, err := packmanifest.DecodeManifest(row.ManifestJSON)
	if err != nil {
		return nil, false, fmt.Errorf("pack %s@%d: stored manifest is malformed (fail-closed): %w", packID, rev, err)
	}
	projection, err := s.DB.AdmissionProjection(ctx)
	if err != nil {
		return nil, false, err
	}
	proposed, blocked := pinEdgeAdmission(manifest, projection, packID, rev)
	return proposed, blocked, nil
}

// extensionAdmission serves the read-only pin assessment of one pack rev
// (C5/M5). It applies the same decision as the pin gate, so the Portal can
// disable the action with the precise reason before any write. It never writes
// and never admits an edge; a pack without a manifest index has no parameter
// edges and is pinnable.
func (s *Server) extensionAdmission(w http.ResponseWriter, r *http.Request) {
	packID := strings.TrimSpace(r.PathValue("packId"))
	if packID == "" {
		writeAdmissionError(w, http.StatusBadRequest, "invalid-pack-id", "packId is required", nil)
		return
	}
	rev, ok := pathRev(w, r)
	if !ok {
		return
	}
	assessment := extensionAdmissionAssessment{
		PackID:     packID,
		Rev:        rev,
		PinAllowed: true,
		Edges:      []extensionAdmissionEdge{},
		Admitted:   []string{},
		Proposed:   []proposedEdge{},
	}
	row, err := s.DB.GetExtensionManifest(r.Context(), packID, rev)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusOK, assessment)
			return
		}
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	manifest, err := packmanifest.DecodeManifest(row.ManifestJSON)
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal",
			fmt.Sprintf("pack %s@%d: stored manifest is malformed (fail-closed): %v", packID, rev, err), nil)
		return
	}
	projection, err := s.DB.AdmissionProjection(r.Context())
	if err != nil {
		writeAdmissionError(w, http.StatusInternalServerError, "internal", err.Error(), nil)
		return
	}
	assessment.Indexed = true
	assessment.Edges = assessPinEdges(manifest, projection, packID, rev)
	if assessment.Edges == nil {
		assessment.Edges = []extensionAdmissionEdge{}
	}
	for _, edge := range assessment.Edges {
		if edge.Admitted {
			assessment.Admitted = append(assessment.Admitted, supply.AdmissionKey(edge.ParameterID, edge.SchemaVersion))
			continue
		}
		assessment.Proposed = append(assessment.Proposed, proposedEdge{
			ParameterID: edge.ParameterID, SchemaVersion: edge.SchemaVersion, State: edgeAdmissionState(edge),
		})
	}
	if len(assessment.Edges) > 0 && len(assessment.Admitted) == 0 {
		assessment.PinAllowed = false
		assessment.Reason = "no-admitted-edge"
	}
	writeJSON(w, http.StatusOK, assessment)
}

// pinEdgeAdmission evaluates the manifest's parameter edges against the
// admission projection. A probe edge is admitted only when the parameter state
// is admitted and its provider edge is admitted; an executor requires/produces
// edge is admitted when the parameter state is admitted. Deprecation blocks a
// new versioned edge (M4 decision 6).
func pinEdgeAdmission(manifest *packmanifest.Manifest, projection store.AdmissionProjection, packID string, rev int) ([]proposedEdge, bool) {
	edges := assessPinEdges(manifest, projection, packID, rev)
	if len(edges) == 0 {
		return nil, false
	}
	proposed := make([]proposedEdge, 0, len(edges))
	for _, edge := range edges {
		if edge.Admitted {
			continue
		}
		proposed = append(proposed, proposedEdge{
			ParameterID: edge.ParameterID, SchemaVersion: edge.SchemaVersion, State: edgeAdmissionState(edge),
		})
	}
	if len(proposed) < len(edges) {
		// At least one edge is admitted: the pin is allowed and the proposed
		// edges stay inert.
		return nil, false
	}
	return proposed, true
}

// assessPinEdges resolves every declared parameter edge to its admission state.
// It is the single source of truth for both the pin gate and the read-only
// Gallery assessment. A missing parameter row or provider row is reported as
// "missing": the edge is not admitted, and the Portal can explain that nothing
// has been proposed yet.
func assessPinEdges(manifest *packmanifest.Manifest, projection store.AdmissionProjection, packID string, rev int) []extensionAdmissionEdge {
	if manifest == nil || manifest.Parameters == nil {
		return nil
	}
	type edge struct {
		id      string
		version int
		probe   bool
	}
	edges := make([]edge, 0, len(manifest.Parameters.Provides)+len(manifest.Parameters.Requires)+len(manifest.Parameters.Produces))
	for _, contract := range manifest.Parameters.Provides {
		edges = append(edges, edge{id: contract.ID, version: contract.SchemaVersion, probe: true})
	}
	for _, contract := range manifest.Parameters.Requires {
		edges = append(edges, edge{id: contract.ID, version: contract.SchemaVersion})
	}
	for _, contract := range manifest.Parameters.Produces {
		edges = append(edges, edge{id: contract.ID, version: contract.SchemaVersion})
	}
	view := projection.View()
	out := make([]extensionAdmissionEdge, 0, len(edges))
	for _, edge := range edges {
		item := extensionAdmissionEdge{
			ParameterID:    edge.id,
			SchemaVersion:  edge.version,
			Probe:          edge.probe,
			ParameterState: "missing",
		}
		if state, ok := view.State(edge.id, edge.version); ok {
			item.ParameterState = state
		}
		if edge.probe {
			item.ProviderState = "missing"
			if state, ok := projection.Providers[supply.ProviderAdmissionKey(edge.id, edge.version, packID, rev)]; ok {
				item.ProviderState = state
			}
		}
		item.Admitted = item.ParameterState == supply.ParameterStateAdmitted &&
			(!edge.probe || item.ProviderState == supply.ProviderStateAdmitted)
		out = append(out, item)
	}
	return out
}

// edgeAdmissionState is the state reported for a non-admitted edge: the
// parameter state when it is not admitted, otherwise the probe provider state.
func edgeAdmissionState(edge extensionAdmissionEdge) string {
	if edge.ParameterState != supply.ParameterStateAdmitted {
		return edge.ParameterState
	}
	if edge.Probe {
		return edge.ProviderState
	}
	return edge.ParameterState
}
