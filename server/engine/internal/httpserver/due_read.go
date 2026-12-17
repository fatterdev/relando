package httpserver

// Per-host read model for the /due and /parameters paths (C6c).
//
// Before C6c each request read the host state, the observations and the
// applied entry set in three separate queries (and /parameters read them a
// second time for the collection projection). LoadHostDueInputs returns all of
// them in one round trip; hostPlanInputsForDue turns that read into the plan
// input the rest of the request path consumes, so the steady path reads the
// host once.

import (
	"context"

	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

// hostPlanInputsForDue assembles the per-host plan from one LoadHostDueInputs
// read and the cached fleet pass. It is the /due, /parameters and confirm-path
// counterpart of hostPlanInputsForState.
//
// override is the optional operator drill-down selector (`?release=`): when set
// it must name an open release in the snapshot, otherwise the call fails closed
// (errReleaseOverrideNotFound). The Agent never sends it.
func (s *Server) hostPlanInputsForDue(ctx context.Context, hostID string, due store.HostDueInputs, snap *fleetSnapshot, override *uuid.UUID) (hostPlanInputs, error) {
	allowed, err := hostObservationFilterForPacks(due.State, snap.packs, snap.catalog, snap.providerStates)
	if err != nil {
		return hostPlanInputs{}, err
	}
	dims := dimsFromStateWithAppliedFiltered(due.State, due.Applied, due.Observations, allowed)
	in := hostPlanInputs{
		stateRaw:     due.State,
		observations: due.Observations,
		applied:      due.Applied,
		allowed:      allowed,
		dims:         dims,
	}
	if override != nil && indexOfRelease(snap.releases, override.String()) < 0 {
		return hostPlanInputs{}, errReleaseOverrideNotFound
	}
	if !hasObservedState(due.State) {
		// The fleet pass classifies a host without ObservedState as missing and
		// plans nothing for it; keep /due identical (including the null
		// campaignEntryIds the fleet pass reports for such a host).
		return in, nil
	}
	camp, err := hostCampaignFromSnapshot(dims, due.Applied, snap.entries, snap.releases, snap.waves, hostID, override, snap.selections[hostID], snap.servingVocabulary(),
		func(releaseID string) (*pacing.Input, error) {
			// Read-your-writes: admission re-reads the start/retry/override
			// state, so a transition recorded a moment ago is visible on this
			// host's next /due even while the fleet snapshot carries the old
			// reason. The executable plan never comes from the stale cache.
			return s.hostPacingAdmission(ctx, hostID, releaseID)
		})
	if err != nil {
		return hostPlanInputs{}, err
	}
	if s.Metrics != nil {
		// A hint hit is the O(1) steady path; a walk is the O(R) read-your-writes
		// path (the host's dims changed since the fleet pass).
		switch {
		case camp.walked:
			s.Metrics.Inc("relando_engine_release_selection_walks_total")
		case override == nil && camp.releaseID != "":
			s.Metrics.Inc("relando_engine_release_selection_hint_hits_total")
		}
	}
	in.releaseID = camp.releaseID
	in.campaign = camp.entries
	in.policyReason = camp.policyReason
	in.releaseEntryIDs = camp.releaseEntryIDs
	in.plan = finalizeHostPlan(snap.servingVocabulary(), dims, snap.entries, in.campaign, camp.unmetPredReason, camp.policyReason, camp.blocked)
	return in, nil
}
