package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

const maxObservationReportBytes = 1 << 20

type hostStateView struct {
	ProbeAPI          int                     `json:"probeApi"`
	VocabularyVersion string                  `json:"vocabularyVersion"`
	KnownParameters   *supply.KnownParameters `json:"knownParameters,omitempty"`
	Platform          string                  `json:"platform"`
	Endpoints         []supply.Endpoint       `json:"endpoints"`
}

// knownParameters returns the host's reported known set, normalized for stable
// diagnosis output. A probeApi < 3 host reports nothing (nil).
func (s hostStateView) knownParameters() *supply.KnownParameters {
	if s.KnownParameters == nil {
		return nil
	}
	known := *s.KnownParameters
	known.Normalize()
	return &known
}

type observationRejection struct {
	ParameterID string `json:"parameterId,omitempty"`
	EndpointID  string `json:"endpointId,omitempty"`
	Code        string `json:"code"`
	Detail      string `json:"detail,omitempty"`
}

type observationReportResponse struct {
	Accepted int                    `json:"accepted"`
	Rejected []observationRejection `json:"rejected"`
}

type parameterCoverage struct {
	ParameterID    string     `json:"parameterId"`
	DisplayName    string     `json:"displayName"`
	SchemaVersion  int        `json:"schemaVersion"`
	Scope          string     `json:"scope"`
	EndpointID     string     `json:"endpointId,omitempty"`
	Status         string     `json:"status"`
	ReportedStatus string     `json:"reportedStatus,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	Value          any        `json:"value,omitempty"`
	ObservedAt     *time.Time `json:"observedAt,omitempty"`
	Freshness      string     `json:"freshness,omitempty"`
	ProviderRef    string     `json:"providerRef,omitempty"`
	Sensitivity    string     `json:"sensitivity,omitempty"`
	// Known is the probeApi >= 3 per-parameter fence projection: true when the
	// host reported this exact contract in knownParameters. Nil for a pre-v3
	// host (no per-parameter knowledge).
	Known *bool `json:"known,omitempty"`
}

// knownParametersSummary is the host's reported known-set summary for diagnosis
// (C5 M6). The full set can be 1024 pairs, so the read model reports the shape
// and the per-row `known` flag instead of the list.
type knownParametersSummary struct {
	Reported  bool `json:"reported"`
	Count     int  `json:"count"`
	Truncated bool `json:"truncated"`
}

type hostParametersResponse struct {
	HostID            string                  `json:"hostId"`
	ReleaseID         string                  `json:"releaseId"`
	ProbeAPI          int                     `json:"probeApi"`
	VocabularyVersion string                  `json:"vocabularyVersion"`
	Revision          string                  `json:"revision"`
	Source            string                  `json:"source"`
	FloorVersion      string                  `json:"floorVersion"`
	KnownParameters   *knownParametersSummary `json:"knownParameters,omitempty"`
	Parameters        []parameterCoverage     `json:"parameters"`
	Collection        *supply.CollectionState `json:"collection,omitempty"`
}

// postObservations is the machine-authenticated observation ingress (D6).
func (s *Server) postObservations(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxObservationReportBytes)
	defer body.Close()
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	var report supply.ObservationReport
	if err := dec.Decode(&report); err != nil {
		http.Error(w, "observation report: "+err.Error(), http.StatusBadRequest)
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		http.Error(w, "observation report: trailing JSON content", http.StatusBadRequest)
		return
	}
	if report.HostID != "" && report.HostID != hostID {
		http.Error(w, "observation report hostId does not match path", http.StatusBadRequest)
		return
	}
	report.HostID = hostID
	// probeApi 2 and 3 are accepted (C5 M6): v3 proves per-parameter knowledge,
	// v2 keeps the global vocabulary equality check. A newer Agent against this
	// Engine is rejected (fail-closed): the Engine release ships first.
	if !supply.SupportedProbeAPI(report.ProbeAPI) {
		http.Error(w, fmt.Sprintf("probeApi %d is not supported (want %d..%d, fail-closed)",
			report.ProbeAPI, supply.ProbeAPICollection, supply.ProbeAPI), http.StatusUnprocessableEntity)
		return
	}
	if report.ProbeAPI < supply.ProbeAPIVocabulary && report.VocabularyVersion != matcher.VocabularyVersion {
		http.Error(w, fmt.Sprintf("vocabularyVersion %s does not match Engine %s (fail-closed)", report.VocabularyVersion, matcher.VocabularyVersion), http.StatusConflict)
		return
	}
	if _, err := s.DB.GetHostState(r.Context(), hostID); err != nil {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	stored, hasLock, err := s.DB.GetHostSupplyLock(r.Context(), hostID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if hasLock {
		if report.LockDigest == "" {
			http.Error(w, "lockDigest is required for a host with an active supply lock (fail-closed)", http.StatusConflict)
			return
		}
		if stored != report.LockDigest {
			http.Error(w, "observation lockDigest does not match the active supply lock (fail-closed)", http.StatusConflict)
			return
		}
	} else if report.LockDigest != "" {
		http.Error(w, "no active supply lock for host; call /due before reporting observations (fail-closed)", http.StatusConflict)
		return
	}
	snap, err := s.servingSnapshot(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	allowedProviders := s.allowedProbeProviders(snap)

	now := time.Now().UTC()
	accepted := make([]supply.Observation, 0, len(report.Observations)+len(report.Errors))
	rejected := make([]observationRejection, 0)
	seen := map[string]struct{}{}
	for _, obs := range report.Observations {
		obs.HostID = hostID
		key := obs.ParameterID + "\x00" + obs.EndpointID
		if _, dup := seen[key]; dup {
			rejected = append(rejected, observationRejection{ParameterID: obs.ParameterID, EndpointID: obs.EndpointID, Code: "duplicate-observation"})
			continue
		}
		seen[key] = struct{}{}
		if code, detail := validateObservation(catalog, snapAdmission(snap), allowedProviders, obs, now); code != "" {
			rejected = append(rejected, observationRejection{ParameterID: obs.ParameterID, EndpointID: obs.EndpointID, Code: code, Detail: detail})
			continue
		}
		accepted = append(accepted, obs)
	}
	for _, item := range report.Errors {
		key := item.ParameterID + "\x00" + item.EndpointID
		if _, dup := seen[key]; dup {
			rejected = append(rejected, observationRejection{ParameterID: item.ParameterID, EndpointID: item.EndpointID, Code: "duplicate-observation"})
			continue
		}
		seen[key] = struct{}{}
		obs := supply.Observation{
			HostID:      hostID,
			EndpointID:  item.EndpointID,
			ParameterID: item.ParameterID,
			Status:      supply.StatusError,
			ObservedAt:  now,
			ErrorCode:   item.Code,
			ErrorDetail: item.Detail,
		}
		// Probe-level errors carry no schemaVersion; the catalog owns it.
		if parameter, ok := catalog.Lookup(item.ParameterID); ok {
			obs.SchemaVersion = parameter.SchemaVersion
		}
		if code, detail := validateObservation(catalog, snapAdmission(snap), allowedProviders, obs, now); code != "" {
			rejected = append(rejected, observationRejection{ParameterID: item.ParameterID, EndpointID: item.EndpointID, Code: code, Detail: detail})
			continue
		}
		accepted = append(accepted, obs)
	}
	if len(report.Observations) == 0 && len(report.Errors) == 0 {
		http.Error(w, "observation report is empty", http.StatusBadRequest)
		return
	}
	if len(accepted) > 0 {
		if err := s.DB.UpsertParameterObservations(r.Context(), accepted); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if s.Metrics != nil {
		s.Metrics.Add("relando_engine_observations_accepted_total", int64(len(accepted)))
		s.Metrics.Add("relando_engine_observations_rejected_total", int64(len(rejected)))
	}
	actor := s.actorFromRequest(r, "")
	_ = s.DB.Audit(r.Context(), actor, "observation.report", hostID, map[string]any{
		"accepted":          len(accepted),
		"rejected":          len(rejected),
		"lockDigest":        report.LockDigest,
		"probeApi":          report.ProbeAPI,
		"vocabularyVersion": report.VocabularyVersion,
	})
	status := http.StatusOK
	if len(accepted) == 0 && len(rejected) > 0 {
		status = http.StatusUnprocessableEntity
	}
	writeJSON(w, status, observationReportResponse{Accepted: len(accepted), Rejected: rejected})
}

// snapAdmission returns the snapshot's admission projection. A nil snapshot (a
// Server without a database) carries no projection.
func snapAdmission(snap *fleetSnapshot) *supply.AdmissionView {
	if snap == nil {
		return nil
	}
	return snap.admission
}

// validateObservation is the observation ingress gate: the catalog, the
// admission projection and the provider edge set must all admit the report.
//
// A pinned deprecated version is accepted for diagnosis (C5 M4 decision 5), so
// the exact contract is resolved with LookupVersion rather than the active
// version. Admission is checked before the catalog shape checks: a retired or
// not-admitted contract is absent from the serving document, and only the
// projection can name the precise reason.
func validateObservation(catalog *paramcatalog.Catalog, admission *supply.AdmissionView, gate probeProviderGate, obs supply.Observation, now time.Time) (string, string) {
	if catalog == nil {
		return "unknown-parameter", "no serving catalog (fail-closed)"
	}
	var (
		p     paramcatalog.Parameter
		found bool
	)
	if obs.SchemaVersion > 0 {
		p, found = catalog.LookupVersion(obs.ParameterID, obs.SchemaVersion)
	} else {
		p, found = catalog.Lookup(obs.ParameterID)
	}
	if !found {
		if code, detail, blocked := admissionObservationBlock(admission, obs.ParameterID, obs.SchemaVersion); blocked {
			return code, detail
		}
		if active, ok := catalog.Lookup(obs.ParameterID); ok {
			return "schema-version-mismatch", fmt.Sprintf("got %d want %d", obs.SchemaVersion, active.SchemaVersion)
		}
		return "unknown-parameter", fmt.Sprintf("%q is not in the catalog (fail-closed)", obs.ParameterID)
	}
	if code, detail, blocked := admissionObservationBlock(admission, p.ID, p.SchemaVersion); blocked {
		return code, detail
	}
	if p.Kind != paramcatalog.KindObserved || p.WriteAuthority != paramcatalog.WriteAuthorityProbeOnly {
		return "write-authority", fmt.Sprintf("%q is not an observed/probe-only parameter (fail-closed)", obs.ParameterID)
	}
	if obs.SchemaVersion != p.SchemaVersion {
		return "schema-version-mismatch", fmt.Sprintf("got %d want %d", obs.SchemaVersion, p.SchemaVersion)
	}
	if p.Scope == paramcatalog.ScopeEndpoint && strings.TrimSpace(obs.EndpointID) == "" {
		return "endpoint-required", "endpoint-scoped parameter requires endpointId"
	}
	if p.Scope != paramcatalog.ScopeEndpoint && strings.TrimSpace(obs.EndpointID) != "" {
		return "endpoint-not-allowed", "host-scoped parameter must not carry endpointId"
	}
	switch obs.Status {
	case supply.StatusOK, supply.StatusError, supply.StatusUnknown:
	default:
		return "invalid-status", fmt.Sprintf("%q is not ok|error|unknown", obs.Status)
	}
	if obs.ObservedAt.IsZero() {
		return "missing-observed-at", "observedAt is required"
	}
	if obs.ObservedAt.After(now.Add(5 * time.Minute)) {
		return "observed-at-future", "observedAt is more than 5m in the future"
	}
	if obs.Status == supply.StatusOK {
		if strings.TrimSpace(obs.ProviderRef) == "" {
			return "provider-required", "ok observations require providerRef pack@rev"
		}
		if code, detail := observationProviderCode(gate, obs, p.SchemaVersion); code != "" {
			return code, detail
		}
		if err := supply.ValidateValue(p, obs.Value); err != nil {
			return "value-invalid", err.Error()
		}
	} else if obs.ProviderRef != "" {
		if code, detail := observationProviderCode(gate, obs, p.SchemaVersion); code != "" {
			return code, detail
		}
	}
	if obs.Status == supply.StatusError && strings.TrimSpace(obs.ErrorCode) == "" {
		return "error-code-required", "error observations require errorCode"
	}
	return "", ""
}

// admissionObservationBlock maps the admission projection to the observation
// rejection reason. It returns blocked=false for a contract the projection does
// not know, so a pre-M4 database keeps the catalog-only behavior.
func admissionObservationBlock(view *supply.AdmissionView, id string, schemaVersion int) (string, string, bool) {
	if view == nil {
		return "", "", false
	}
	if schemaVersion > 0 {
		if view.IsRetired(id, schemaVersion) {
			return supply.ReasonParameterRetired, fmt.Sprintf("%s@%d is retired (fail-closed)", id, schemaVersion), true
		}
		state, ok := view.State(id, schemaVersion)
		if !ok {
			return "", "", false
		}
		switch state {
		case supply.ParameterStateProposed, supply.ParameterStateInReview,
			supply.ParameterStateRejected, supply.ParameterStateWithdrawn:
			return supply.ReasonParameterNotAdmitted, fmt.Sprintf("%s@%d is %s (fail-closed)", id, schemaVersion, state), true
		}
		return "", "", false
	}
	// A probe-level error carries no schemaVersion; retirement and a pending
	// admission still win over unknown-parameter for the id.
	retired := false
	notAdmitted := ""
	for _, row := range view.Parameters {
		if row.ID != id {
			continue
		}
		if row.State == supply.ParameterStateRetired {
			retired = true
			break
		}
		if notAdmitted != "" {
			continue
		}
		switch row.State {
		case supply.ParameterStateProposed, supply.ParameterStateInReview,
			supply.ParameterStateRejected, supply.ParameterStateWithdrawn:
			notAdmitted = row.State
		}
	}
	if retired {
		return supply.ReasonParameterRetired, fmt.Sprintf("%s is retired (fail-closed)", id), true
	}
	if notAdmitted != "" {
		return supply.ReasonParameterNotAdmitted, fmt.Sprintf("%s is %s (fail-closed)", id, notAdmitted), true
	}
	return "", "", false
}

// observationProviderCode checks the provider edge of one observation against
// the admission projection: a revoked edge is provider-revoked, a proposed or
// missing edge is provider-not-admitted. An edge with no admission row under a
// present projection is not admitted (fail closed).
func observationProviderCode(gate probeProviderGate, obs supply.Observation, schemaVersion int) (string, string) {
	if gate.states != nil {
		if key := providerEdgeKey(obs.ParameterID, schemaVersion, obs.ProviderRef); key != "" {
			switch gate.states[key] {
			case supply.ProviderStateRevoked:
				return supply.ReasonProviderRevoked, fmt.Sprintf("provider edge %q is revoked (fail-closed)", obs.ProviderRef)
			case supply.ProviderStateProposed:
				return supply.ReasonProviderNotAdmitted, fmt.Sprintf("provider edge %q is not admitted (fail-closed)", obs.ProviderRef)
			}
		}
	}
	if gate.allowed == nil || gate.allowed[obs.ProviderRef] == nil {
		return supply.ReasonProviderNotAdmitted, fmt.Sprintf("provider %q is not enabled/pinned (fail-closed)", obs.ProviderRef)
	}
	if _, ok := gate.allowed[obs.ProviderRef][obs.ParameterID]; !ok {
		return supply.ReasonProviderNotAdmitted, fmt.Sprintf("provider %q does not declare parameter %q", obs.ProviderRef, obs.ParameterID)
	}
	return "", ""
}

// providerEdgeKey rebuilds the admission projection key of one provider ref
// ("pack@rev"). A malformed ref has no projection key.
func providerEdgeKey(parameterID string, schemaVersion int, providerRef string) string {
	packID, rawRev, ok := strings.Cut(strings.TrimSpace(providerRef), "@")
	if !ok || packID == "" {
		return ""
	}
	rev, err := strconv.Atoi(rawRev)
	if err != nil || rev <= 0 {
		return ""
	}
	return supply.ProviderAdmissionKey(parameterID, schemaVersion, packID, rev)
}

// getHostParameters is the read model for coverage/diagnosis (C2/C6 partial).
func (s *Server) getHostParameters(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	override, err := releaseOverrideFromQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	due, err := s.DB.LoadHostDueInputs(r.Context(), hostID)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrHostNotFound) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	s.noteCollectionStateMissing(due)
	var state hostStateView
	if err := json.Unmarshal(due.State, &state); err != nil {
		http.Error(w, "host state is malformed", http.StatusUnprocessableEntity)
		return
	}
	snap, err := s.fleetSnapshotForHost(r.Context(), hostID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	in, err := s.hostPlanInputsForDue(r.Context(), hostID, due, snap, override)
	if err != nil {
		http.Error(w, err.Error(), releaseSelectionStatus(err))
		return
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	revision, source := snap.catalogIdentity()
	byKey := filteredObservationMap(in.observations, in.allowed)
	now := time.Now().UTC()
	rows := make([]parameterCoverage, 0, len(catalog.Parameters))
	for _, p := range catalog.Parameters {
		if p.Lifecycle != paramcatalog.LifecycleActive {
			// A multi-version document keeps deprecated versions resolvable for
			// pinned contracts; host coverage lists the active contract only.
			continue
		}
		freshness, _ := p.FreshnessDuration()
		if p.Scope == paramcatalog.ScopeEndpoint {
			endpoints := matchingEndpoints(state.Endpoints, p.EndpointKinds)
			if len(endpoints) == 0 {
				rows = append(rows, parameterCoverage{
					ParameterID: p.ID, DisplayName: p.DisplayName, SchemaVersion: p.SchemaVersion,
					Scope: p.Scope, Status: supply.EffectiveMissing,
					Reason:    "no endpoint of kind " + strings.Join(p.EndpointKinds, ","),
					Freshness: p.Freshness, Sensitivity: p.Sensitivity,
				})
				continue
			}
			for _, endpoint := range endpoints {
				rows = append(rows, coverageRow(p, endpoint.EndpointID, byKey, map[string]any(in.dims), freshness, now))
			}
			continue
		}
		rows = append(rows, coverageRow(p, "", byKey, map[string]any(in.dims), freshness, now))
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ParameterID != rows[j].ParameterID {
			return rows[i].ParameterID < rows[j].ParameterID
		}
		return rows[i].EndpointID < rows[j].EndpointID
	})
	// Per-parameter vocabulary fence projection (C5 M6): a probeApi >= 3 host
	// reports the contracts it can resolve, and Diagnosis shows whether each
	// active contract is in that set. A pre-v3 host has no per-parameter
	// knowledge, so the flag is omitted.
	known := state.knownParameters()
	var knownSummary *knownParametersSummary
	if state.ProbeAPI >= supply.ProbeAPIVocabulary {
		for i := range rows {
			inSet := known.Has(rows[i].ParameterID, rows[i].SchemaVersion)
			rows[i].Known = &inSet
		}
		knownSummary = &knownParametersSummary{
			Reported:  known != nil,
			Count:     known.Count(),
			Truncated: known != nil && known.Truncated,
		}
	}
	var collection *supply.CollectionState
	resolution, err := s.resolveSupplyWithInputs(r.Context(), hostID, in.plan, in.releaseID, in.stateRaw, in.observations, in.dims, false,
		snap.catRows, snap.entries, snap.releases, snap.packs, hostLockHint{}, catalog, snap.servingVocabulary(), snap.admission, snap.providerStates)
	if err != nil {
		// Coverage is the primary read model; a collection projection failure
		// must not take the whole page down.
		if s.Metrics != nil {
			s.Metrics.Inc("relando_engine_collection_projection_errors_total")
		}
		log.Printf("host collection unavailable for %s: %v", hostID, err)
	} else {
		collection = &resolution.Collection
	}
	writeJSON(w, http.StatusOK, hostParametersResponse{
		HostID:            hostID,
		ReleaseID:         in.releaseID,
		ProbeAPI:          state.ProbeAPI,
		VocabularyVersion: state.VocabularyVersion,
		Revision:          revision,
		Source:            source,
		FloorVersion:      matcher.VocabularyVersion,
		KnownParameters:   knownSummary,
		Parameters:        rows,
		Collection:        collection,
	})
}

// filteredObservationMap keeps only observations whose provenance matches the
// provider selected for the host. It is the coverage read model's counterpart
// of the filtered dims overlay.
func filteredObservationMap(observations []supply.Observation, allowed map[string]supply.ProviderIdentity) map[string]supply.Observation {
	out := make(map[string]supply.Observation, len(observations))
	for _, obs := range observations {
		key := supply.ObservationKey(obs.ParameterID, obs.EndpointID)
		if identity, ok := allowed[key]; !ok || !identity.Matches(obs) {
			continue
		}
		out[key] = obs
	}
	return out
}

func coverageRow(p paramcatalog.Parameter, endpointID string, byKey map[string]supply.Observation, dims map[string]any, freshness time.Duration, now time.Time) parameterCoverage {
	row := parameterCoverage{
		ParameterID: p.ID, DisplayName: p.DisplayName, SchemaVersion: p.SchemaVersion,
		Scope: p.Scope, EndpointID: endpointID, Freshness: p.Freshness, Sensitivity: p.Sensitivity,
	}
	obs, ok := byKey[p.ID+"\x00"+endpointID]
	if !ok {
		if p.Kind != paramcatalog.KindObserved {
			if value, found := legacyDimension(dims, p.ID); found {
				row.Status = supply.EffectiveOK
				row.Reason = "reported in dimensions (no observation)"
				if p.Sensitivity != paramcatalog.SensitivitySensitive && p.Sensitivity != paramcatalog.SensitivitySecretAdjacent {
					row.Value = value
				}
				return row
			}
		}
		row.Status = supply.EffectiveMissing
		row.Reason = "no observation"
		return row
	}
	row.ReportedStatus = obs.Status
	row.ProviderRef = obs.ProviderRef
	if !obs.ObservedAt.IsZero() {
		at := obs.ObservedAt
		row.ObservedAt = &at
	}
	status, reason := supply.EffectiveStatus(&obs, freshness, now)
	row.Status = status
	row.Reason = reason
	if status == supply.EffectiveOK && p.Sensitivity != paramcatalog.SensitivitySensitive && p.Sensitivity != paramcatalog.SensitivitySecretAdjacent {
		row.Value = obs.Value
	}
	return row
}

func matchingEndpoints(endpoints []supply.Endpoint, kinds []string) []supply.Endpoint {
	if len(kinds) == 0 {
		return endpoints
	}
	allowed := make(map[string]struct{}, len(kinds))
	for _, kind := range kinds {
		allowed[kind] = struct{}{}
	}
	out := make([]supply.Endpoint, 0, len(endpoints))
	for _, endpoint := range endpoints {
		if _, ok := allowed[endpoint.Kind]; ok {
			out = append(out, endpoint)
		}
	}
	return out
}

func legacyDimension(dims map[string]any, id string) (any, bool) {
	if dims == nil {
		return nil, false
	}
	if value, ok := dims[id]; ok {
		return value, true
	}
	if id == "sql.shared" {
		if value, ok := dims["sql"]; ok {
			return value, true
		}
	}
	return nil, false
}

// probeProviderGate is the observation ingress admission gate: the provider
// refs that may report each parameter (an enabled pin with an admitted provider
// edge over an admitted/deprecated contract) plus the raw edge states, so a
// rejection can distinguish provider-not-admitted from provider-revoked.
type probeProviderGate struct {
	allowed map[string]map[string]struct{}
	states  map[string]string
}

// allowedProbeProviders builds the observation ingress gate from the snapshot:
// a provider ref may report a parameter only when the pack is enabled/pinned,
// the parameter contract is admitted or deprecated, and the provider edge for
// the exact (id, schemaVersion, pack, rev) is admitted (C5 M4 decision 5). A
// missing edge under a present projection is not admitted (fail closed).
func (s *Server) allowedProbeProviders(snap *fleetSnapshot) probeProviderGate {
	gate := probeProviderGate{allowed: map[string]map[string]struct{}{}}
	if snap == nil {
		return gate
	}
	gate.states = snap.providerStates
	for _, pack := range snap.packs {
		if pack.Provides == nil {
			continue
		}
		rev := pack.Rev
		if rev <= 0 {
			rev = 1
		}
		ref := fmt.Sprintf("%s@%d", pack.ID, rev)
		versions := probeContractVersions(pack)
		for _, probe := range pack.Provides.Probes {
			schemaVersion := versions[probe.Parameter]
			if !admissionParameterSelectable(snap.admission, probe.Parameter, schemaVersion) {
				continue
			}
			if snap.providerStates[supply.ProviderAdmissionKey(probe.Parameter, schemaVersion, pack.ID, rev)] != supply.ProviderStateAdmitted {
				continue
			}
			if gate.allowed[ref] == nil {
				gate.allowed[ref] = map[string]struct{}{}
			}
			gate.allowed[ref][probe.Parameter] = struct{}{}
		}
	}
	return gate
}

// admissionParameterSelectable reports whether the parameter contract may accept
// observations: admitted and deprecated do (deprecated for diagnosis), while a
// retired or not-admitted contract fails closed.
func admissionParameterSelectable(view *supply.AdmissionView, id string, schemaVersion int) bool {
	if view == nil || schemaVersion <= 0 {
		return false
	}
	state, ok := view.State(id, schemaVersion)
	if !ok {
		return false
	}
	return state == supply.ParameterStateAdmitted || state == supply.ParameterStateDeprecated
}
