package httpserver

// O4 rollout pacing integration: release policy admission, the operator gauge,
// and host overrides.
//
// The pure decision lives in internal/pacing and the persistence in
// internal/store. This file is the admission glue:
//
//   - the fleet snapshot loads the day/trailing-hour counts, retry rows and
//     active overrides once per rebuild (read-only, I4) and the fleet pass
//     applies override -> canary/fleetCap -> pacing -> backoff;
//   - the per-host /due/parameters/confirm path re-reads the same inputs in one
//     round trip, so a start or failure reported moments ago is visible on the
//     host's next request even while the fleet cache still carries the old
//     reason;
//   - ENGINE_PACING=0 disables the pacing/backoff gates only. Canary and
//     fleetCap are unchanged, and start/retry recording keeps the tables
//     truthful for the gauge and for a later re-enable.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

const (
	metricPacingStartRecorded  = "relando_engine_pacing_starts_total"
	metricPacingRetryRecorded  = "relando_engine_pacing_retries_total"
	metricPacingRetryReset     = "relando_engine_pacing_retry_resets_total"
	metricPacingWriteSkipped   = "relando_engine_pacing_write_skipped_total"
	hostOverrideReasonMaxBytes = 1024
)

// releasePacingState is the read-only admission input of one release in the
// fleet snapshot. Retries and overrides are keyed by host.
type releasePacingState struct {
	policy         policy.ReleasePolicy
	startsToday    int
	startsThisHour int
	started        map[string]struct{}
	retries        map[string]store.HostRetry
	overrides      map[string]store.HostOverride
	nextWindowAt   *time.Time
}

// fleetPacing is the pacing projection of one fleet snapshot. Now is captured
// once per rebuild; the pure pacer never reads the clock itself.
type fleetPacing struct {
	Now       time.Time
	ByRelease map[string]releasePacingState
}

// loadFleetPacing reads the pacing inputs for every open release once per fleet
// build. It is read-only. A missing/corrupt policy fails the build closed.
func (s *Server) loadFleetPacing(ctx context.Context, releases []store.OpenRelease, now time.Time) (*fleetPacing, error) {
	if s == nil || s.PacingDisabled || len(releases) == 0 {
		return nil, nil
	}
	out := &fleetPacing{Now: now.UTC(), ByRelease: make(map[string]releasePacingState, len(releases))}
	for _, rel := range releases {
		snap, err := s.DB.PacingSnapshot(ctx, rel.ReleaseID, now)
		if err != nil {
			return nil, err
		}
		state := releasePacingState{
			policy:         snap.Policy,
			startsToday:    snap.StartsToday,
			startsThisHour: snap.StartsThisHour,
			retries:        make(map[string]store.HostRetry, len(snap.Retries)),
			overrides:      make(map[string]store.HostOverride, len(snap.Overrides)),
			nextWindowAt:   snap.NextWindowAt,
		}
		started, err := s.DB.ListRolloutStartHosts(ctx, rel.ReleaseID)
		if err != nil {
			return nil, err
		}
		state.started = started
		for _, retry := range snap.Retries {
			state.retries[retry.HostID] = retry
		}
		// ListActiveOverridesForRelease is ordered host,kind. Any active
		// override wins every gate in v1, so admission needs one per host; pick
		// the newest deterministically (kind breaks a created_at tie).
		for _, override := range snap.Overrides {
			current, ok := state.overrides[override.HostID]
			if !ok || override.CreatedAt.After(current.CreatedAt) ||
				(override.CreatedAt.Equal(current.CreatedAt) && override.Kind < current.Kind) {
				state.overrides[override.HostID] = override
			}
		}
		out.ByRelease[rel.ReleaseID] = state
	}
	return out, nil
}

// admissionFor returns the pacer input for one host/release, or nil when the
// snapshot carries no pacing state (kill switch, no release).
func (f *fleetPacing) admissionFor(releaseID, hostID string) *pacing.Input {
	if f == nil {
		return nil
	}
	state, ok := f.ByRelease[releaseID]
	if !ok {
		return nil
	}
	in := &pacing.Input{
		Policy:         state.policy,
		Now:            f.Now,
		StartsToday:    state.startsToday,
		StartsThisHour: state.startsThisHour,
	}
	if _, ok := state.started[hostID]; ok {
		in.Started = true
	}
	if retry, ok := state.retries[hostID]; ok {
		in.Attempts = retry.Attempts
		in.LastFailedAt = retry.LastFailedAt
		in.NextEligibleAt = retry.NextEligibleAt
	}
	if override, ok := state.overrides[hostID]; ok {
		projected := override.PacingOverride()
		in.Override = &projected
	}
	return in
}

// activeOverride returns the active override the snapshot admitted for a host,
// or nil. FleetView uses it to expose an applied override without a per-row DB
// read.
func (f *fleetPacing) activeOverride(releaseID, hostID string) *store.HostOverride {
	if f == nil {
		return nil
	}
	state, ok := f.ByRelease[releaseID]
	if !ok {
		return nil
	}
	override, ok := state.overrides[hostID]
	if !ok {
		return nil
	}
	return &override
}

// hostPacingAdmission loads the per-host admission input with fresh DB reads.
// It is the read-your-writes path: a start or failure recorded a moment ago is
// reflected here even while the fleet snapshot still carries the previous
// reason. A missing release or unreadable policy is an error (fail closed).
func (s *Server) hostPacingAdmission(ctx context.Context, hostID, releaseID string) (*pacing.Input, error) {
	if s == nil || s.PacingDisabled || releaseID == "" {
		return nil, nil
	}
	inputs, err := s.DB.LoadHostPacingInputs(ctx, hostID, releaseID, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	return inputs.PacingInput(), nil
}

// releaseCampaign applies the O4 admission order for one host/release:
// override -> canary/fleetCap -> pacing -> backoff. Canary and fleetCap stay
// owned by policy; the pacer only adds the start budget, retry exhaustion and
// backoff. Satisfied hosts and hosts that need no campaign are never gated.
//
// An active override admits the campaign even when canary/fleetCap would have
// excluded the host. An admitted override returns no policy reason, so the
// next-action projection never treats it as a blocking policy limit.
func releaseCampaign(
	facts hostReleaseFacts,
	rel store.OpenRelease,
	canaryAdmitted, capAdmitted bool,
	in *pacing.Input,
) (entries []string, policyReason string, override *pacing.Override) {
	if !facts.predsOK || facts.satisfied || !facts.needsCampaign {
		return nil, "", nil
	}
	if in != nil {
		in.Satisfied = facts.satisfied
		if decision := pacing.Decide(*in); decision.Reason == pacing.ReasonOverride {
			override = in.Override
			return append([]string{}, rel.EntryIDs...), "", override
		}
	}
	switch {
	case !canaryAdmitted:
		if len(rel.EntryIDs) > 0 {
			return nil, "canary", nil
		}
	case !capAdmitted:
		if len(rel.EntryIDs) > 0 {
			return nil, "fleetCap", nil
		}
	default:
		if in != nil {
			if decision := pacing.Decide(*in); !decision.Admit {
				return nil, string(decision.Reason), nil
			}
		}
		return append([]string{}, rel.EntryIDs...), "", nil
	}
	return nil, "", nil
}

// recordRolloutStartOnTransition records the first `installing` transition of
// a job. A legacy job without a release association skips the write (fail
// closed) and never invents a release. A pacing write failure never fails the
// job transition (D2).
func (s *Server) recordRolloutStartOnTransition(ctx context.Context, hostID string, jobID uuid.UUID, releaseID string, at time.Time) {
	if s == nil || s.DB == nil || releaseID == "" {
		s.notePacingWriteSkipped("no-release", hostID, jobID)
		return
	}
	inserted, err := s.DB.RecordRolloutStart(ctx, hostID, releaseID, at, jobID)
	if err != nil {
		log.Printf("pacing: record start %s/%s job %s: %v", hostID, releaseID, jobID, err)
		s.notePacingWriteSkipped("start-write-failed", hostID, jobID)
		return
	}
	if inserted && s.Metrics != nil {
		s.Metrics.Inc(metricPacingStartRecorded)
	}
}

// recordRetryFailureOnTransition records one failed attempt and its fixed-delay
// schedule. The release policy supplies retryBackoffSeconds; a missing or
// unreadable policy skips the write (fail closed) rather than assuming a delay.
func (s *Server) recordRetryFailureOnTransition(ctx context.Context, hostID string, jobID uuid.UUID, releaseID string, at time.Time) {
	if s == nil || s.DB == nil || releaseID == "" {
		s.notePacingWriteSkipped("no-release", hostID, jobID)
		return
	}
	pol, err := s.DB.PacingPolicy(ctx, releaseID)
	if err != nil {
		log.Printf("pacing: retry policy %s/%s job %s: %v", hostID, releaseID, jobID, err)
		s.notePacingWriteSkipped("policy-unreadable", hostID, jobID)
		return
	}
	next := pacing.RetryAt(at, pol.RetryBackoffSeconds)
	if _, err := s.DB.RecordRetryFailure(ctx, hostID, releaseID, at, jobID, next); err != nil {
		log.Printf("pacing: record retry %s/%s job %s: %v", hostID, releaseID, jobID, err)
		s.notePacingWriteSkipped("retry-write-failed", hostID, jobID)
		return
	}
	if s.Metrics != nil {
		s.Metrics.Inc(metricPacingRetryRecorded)
	}
}

// resetRetryOnManualRetry clears the retry projection for a queued transition
// from a terminal failure/cancel. The job transition already succeeded; a
// failure here is counted/logged and never fails the retry (D2).
func (s *Server) resetRetryOnManualRetry(ctx context.Context, hostID string, releaseID string) {
	if s == nil || s.DB == nil || releaseID == "" {
		return
	}
	reset, err := s.DB.ResetRetryState(ctx, hostID, releaseID)
	if err != nil {
		log.Printf("pacing: reset retry %s/%s: %v", hostID, releaseID, err)
		s.notePacingWriteSkipped("reset-write-failed", hostID, uuid.Nil)
		return
	}
	if reset && s.Metrics != nil {
		s.Metrics.Inc(metricPacingRetryReset)
	}
}

func (s *Server) notePacingWriteSkipped(reason, hostID string, jobID uuid.UUID) {
	if s == nil {
		return
	}
	if s.Metrics != nil {
		s.Metrics.IncLabel(metricPacingWriteSkipped, map[string]string{"reason": reason})
	}
	if hostID != "" {
		log.Printf("pacing: skipped %s write for host %s job %s (fail-closed)", reason, hostID, jobID)
	}
}

// pacingDeferredCounts recomputes the gauge's deferred/backoff host counts
// with fresh pacing reads. The fleet snapshot supplies the per-host release
// facts (selection, campaign membership, canary/fleetCap reason) at most one
// snapshot interval old; the day/hour counts, retries and overrides are read
// again, so a start or failure recorded a moment ago is reflected immediately.
// Hosts blocked by canary/fleetCap are not pacing candidates (admission order).
func (s *Server) pacingDeferredCounts(ctx context.Context, releaseID string, now time.Time) (deferred, backoff int, err error) {
	if s == nil || s.PacingDisabled || releaseID == "" {
		return 0, 0, nil
	}
	fleetSnap, err := s.fleetSnapshotFor(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	idx := indexOfRelease(fleetSnap.releases, releaseID)
	if idx < 0 {
		return 0, 0, nil
	}
	fresh, err := s.loadFleetPacing(ctx, []store.OpenRelease{fleetSnap.releases[idx]}, now)
	if err != nil {
		return 0, 0, err
	}
	for hostID, ev := range fleetSnap.evals {
		if ev.releaseID != releaseID {
			continue
		}
		// Canary/fleetCap precede pacing: such a host keeps that reason.
		if ev.policyReason == "canary" || ev.policyReason == "fleetCap" {
			continue
		}
		// No campaign needed and no policy gate: the host has no work to
		// admit (satisfied or predicate miss).
		if len(ev.campaign) == 0 && ev.policyReason == "" {
			continue
		}
		in := fresh.admissionFor(releaseID, hostID)
		if in == nil {
			continue
		}
		switch decision := pacing.Decide(*in); decision.Reason {
		case pacing.ReasonPacing:
			deferred++
		case pacing.ReasonBackoff:
			backoff++
		}
	}
	return deferred, backoff, nil
}

// releasePacingGauge answers GET /releases/{releaseId}/pacing. Counters and the
// next window are read from the database; deferred/backoff hosts come from the
// admission projection of the fleet snapshot (the same reasons FleetView
// shows, at most one snapshot interval old). Unknown/closed releases are 400.
func (s *Server) releasePacingGauge(w http.ResponseWriter, r *http.Request) {
	releaseID := strings.TrimSpace(r.PathValue("releaseId"))
	if releaseID == "" {
		http.Error(w, "releaseId required", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	snap, err := s.DB.ReleasePacingGauge(r.Context(), releaseID, now)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, "release not found or closed", http.StatusBadRequest)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	deferred, backoff, err := s.pacingDeferredCounts(r.Context(), snap.ReleaseID, now)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var nextWindow any
	if snap.NextWindowAt != nil {
		nextWindow = snap.NextWindowAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"releaseId":        snap.ReleaseID,
		"startsToday":      snap.StartsToday,
		"startsThisHour":   snap.StartsThisHour,
		"maxStartsPerDay":  snap.Policy.MaxStartsPerDay,
		"maxStartsPerHour": snap.Policy.MaxStartsPerHour,
		"deferredHosts":    deferred,
		"backoffHosts":     backoff,
		"nextWindowAt":     nextWindow,
	})
}

// hostOverrideRequest is the POST /hosts/{hostId}/overrides body. releaseId is
// an optional disambiguator: without it the host's currently selected open
// release is used.
type hostOverrideRequest struct {
	Kind      string     `json:"kind"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expiresAt"`
	ReleaseID string     `json:"releaseId"`
}

type hostOverrideResponse struct {
	HostID    string     `json:"hostId"`
	ReleaseID string     `json:"releaseId"`
	Kind      string     `json:"kind"`
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"createdBy"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt *time.Time `json:"expiresAt"`
	ActionID  string     `json:"actionId,omitempty"`
}

// overrideRelease resolves the release an override applies to and proves the
// host exists. An explicit releaseId must name an open release; otherwise the
// host's current selection is used. No selection is a client error, never a
// guess. The host read is one statement and also turns an unknown host into a
// 404 instead of writing an orphan override row.
func (s *Server) overrideRelease(ctx context.Context, hostID, explicit string) (string, *fleetSnapshot, error) {
	due, err := s.DB.LoadHostDueInputs(ctx, hostID)
	if err != nil {
		return "", nil, err
	}
	snap, err := s.fleetSnapshotForHost(ctx, hostID)
	if err != nil {
		return "", nil, err
	}
	if explicit != "" {
		if indexOfRelease(snap.releases, explicit) < 0 {
			return "", nil, fmt.Errorf("releaseId %q is not an open release", explicit)
		}
		return explicit, snap, nil
	}
	if !hasObservedState(due.State) {
		return "", snap, fmt.Errorf("host %q has no selected open release; pass releaseId", hostID)
	}
	allowed, err := hostObservationFilterForPacks(due.State, snap.packs, snap.catalog, snap.providerStates)
	if err != nil {
		return "", nil, err
	}
	dims := dimsFromStateWithAppliedFiltered(due.State, due.Applied, due.Observations, allowed)
	camp, err := hostCampaignFromSnapshot(dims, due.Applied, snap.entries, snap.releases, snap.waves, hostID, nil, snap.selections[hostID], snap.servingVocabulary(), nil)
	if err != nil {
		return "", nil, err
	}
	if camp.releaseID == "" {
		return "", snap, fmt.Errorf("host %q has no selected open release; pass releaseId", hostID)
	}
	return camp.releaseID, snap, nil
}

func validateHostOverride(body hostOverrideRequest, now time.Time) error {
	if !pacing.ValidOverrideKind(body.Kind) {
		return fmt.Errorf("kind must be one of pacing, backoff, fleetCap, canary")
	}
	if strings.TrimSpace(body.Reason) == "" {
		return fmt.Errorf("reason is required")
	}
	if len(body.Reason) > hostOverrideReasonMaxBytes {
		return fmt.Errorf("reason is longer than %d bytes", hostOverrideReasonMaxBytes)
	}
	if body.ExpiresAt != nil && !body.ExpiresAt.After(now) {
		return fmt.Errorf("expiresAt must be in the future")
	}
	return nil
}

// createHostOverride stores an operator admission override for the host's
// selected release. The override is audited and, when O1 intents are on,
// recorded and completed immediately with outcome=stored (A10): it is an
// admission hint, not a job.
func (s *Server) createHostOverride(w http.ResponseWriter, r *http.Request) {
	hostID := strings.TrimSpace(r.PathValue("hostId"))
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	var body hostOverrideRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	if err := validateHostOverride(body, now); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	releaseID, _, err := s.overrideRelease(r.Context(), hostID, strings.TrimSpace(body.ReleaseID))
	if err != nil {
		if errors.Is(err, store.ErrHostNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, "")
	reason := strings.TrimSpace(body.Reason)
	var expiresAt *time.Time
	if body.ExpiresAt != nil {
		exp := body.ExpiresAt.UTC()
		expiresAt = &exp
	}
	actionID := uuid.Nil
	if s.OperatorActions {
		payloadDoc, _, docErr := intent.BuildDoc(map[string]any{
			"hostId": hostID, "releaseId": releaseID, "kind": body.Kind,
			"reason": reason, "expiresAt": expiresAt, "action": "store",
		})
		if docErr == nil {
			actionID, _ = s.recordOperatorAction(r.Context(), store.OperatorAction{
				Kind: intent.KindHostOverride, SubjectKind: intent.SubjectHost, SubjectID: hostID,
				RequestedBy: actor, PayloadDoc: payloadDoc,
			}, map[string]any{
				"hostId": hostID, "releaseId": releaseID, "kind": body.Kind, "action": "store",
			})
		}
	}
	override := store.HostOverride{
		HostID: hostID, ReleaseID: releaseID, Kind: body.Kind, Reason: reason,
		CreatedBy: actor, ExpiresAt: expiresAt,
	}
	if err := s.DB.UpsertHostOverride(r.Context(), override); err != nil {
		s.failOperatorAction(r.Context(), actionID, hostID, actor, "override-store-failed", err.Error())
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.invalidateFleetCache()
	_ = s.DB.Audit(r.Context(), actor, "host.override", hostID, map[string]any{
		"hostId": hostID, "releaseId": releaseID, "kind": body.Kind,
		"reason": reason, "expiresAt": expiresAt, "action": "store",
	})
	result := map[string]any{
		"hostId": hostID, "releaseId": releaseID, "kind": body.Kind,
		"reason": reason, "expiresAt": expiresAt, "outcome": string(intent.OutcomeStored),
	}
	s.completeOperatorAction(r.Context(), actionID, hostID, intent.OutcomeStored, "override-stored", result)
	response := hostOverrideResponse{
		HostID: hostID, ReleaseID: releaseID, Kind: body.Kind, Reason: reason,
		CreatedBy: actor, CreatedAt: now, ExpiresAt: expiresAt,
	}
	if actionID != uuid.Nil {
		response.ActionID = actionID.String()
	}
	writeJSON(w, http.StatusOK, response)
}

// deleteHostOverride removes one override kind for the host's selected (or
// explicitly named) release. A missing row is not an error: the operator action
// is idempotent and the audit still records the request.
func (s *Server) deleteHostOverride(w http.ResponseWriter, r *http.Request) {
	hostID := strings.TrimSpace(r.PathValue("hostId"))
	kind := strings.TrimSpace(r.PathValue("kind"))
	if hostID == "" || kind == "" {
		http.Error(w, "hostId and kind required", http.StatusBadRequest)
		return
	}
	if !pacing.ValidOverrideKind(kind) {
		http.Error(w, "kind must be one of pacing, backoff, fleetCap, canary", http.StatusUnprocessableEntity)
		return
	}
	releaseID, _, err := s.overrideRelease(r.Context(), hostID, strings.TrimSpace(r.URL.Query().Get("release")))
	if err != nil {
		if errors.Is(err, store.ErrHostNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, "")
	actionID := uuid.Nil
	if s.OperatorActions {
		payloadDoc, _, docErr := intent.BuildDoc(map[string]any{
			"hostId": hostID, "releaseId": releaseID, "kind": kind, "action": "delete",
		})
		if docErr == nil {
			actionID, _ = s.recordOperatorAction(r.Context(), store.OperatorAction{
				Kind: intent.KindHostOverride, SubjectKind: intent.SubjectHost, SubjectID: hostID,
				RequestedBy: actor, PayloadDoc: payloadDoc,
			}, map[string]any{
				"hostId": hostID, "releaseId": releaseID, "kind": kind, "action": "delete",
			})
		}
	}
	deleted, err := s.DB.DeleteHostOverride(r.Context(), hostID, releaseID, kind)
	if err != nil {
		s.failOperatorAction(r.Context(), actionID, hostID, actor, "override-delete-failed", err.Error())
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.invalidateFleetCache()
	_ = s.DB.Audit(r.Context(), actor, "host.override", hostID, map[string]any{
		"hostId": hostID, "releaseId": releaseID, "kind": kind,
		"deleted": deleted, "action": "delete",
	})
	result := map[string]any{
		"hostId": hostID, "releaseId": releaseID, "kind": kind,
		"deleted": deleted, "outcome": string(intent.OutcomeStored),
	}
	s.completeOperatorAction(r.Context(), actionID, hostID, intent.OutcomeStored, "override-removed", result)
	response := map[string]any{
		"hostId": hostID, "releaseId": releaseID, "kind": kind, "deleted": deleted,
	}
	if actionID != uuid.Nil {
		response["actionId"] = actionID.String()
	}
	writeJSON(w, http.StatusOK, response)
}
