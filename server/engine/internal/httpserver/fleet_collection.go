package httpserver

// Fleet collection projection (D11, workstream B).
//
// FleetView used to be matcher-only: a host whose plan was empty only because
// collectable observations were missing/stale/error read `ineligible`, while
// /due and Diagnosis already said `collecting`. The snapshot cache is the
// natural place to project the read-only collection phase for the whole fleet
// once per rebuild: the row state, reason, badge and filter then agree with
// /due without per-request resolver work.
//
// The projection mirrors resolveSupplyWithInputs' collection inputs exactly:
// the same per-host release selection (oldest-matching, snapshot hint), the same
// candidate set (collectionCandidates), the same provider filtering
// (SelectObservationProviders and filterProvidersByLock) and the same selected
// release's predicates. It never writes: release locks come from the snapshot's
// persisted set, and a lock that /due has not persisted yet is rebuilt in memory
// exactly as the read model does (persist=false).

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/pacing"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

const metricFleetCollectionStates = "relando_engine_fleet_collection_states_total"

// buildFleetCollection projects the collection phase for every host in the
// snapshot and records the per-state host counts. It is pure with respect to the
// database: it reads only snapshot fields.
func (s *Server) buildFleetCollection(snap *fleetSnapshot) error {
	if snap == nil {
		return nil
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		return err
	}
	collection := make(map[string]supply.CollectionState, len(snap.hosts))
	states := map[string]int64{}
	if len(snap.releases) == 0 {
		// No open release means no collection candidate and no release
		// predicate: every host is ready. Skip the per-host resolver pass.
		for _, h := range snap.hosts {
			collection[h.HostID] = readyCollection(h.HostID)
			states[supply.CollectionReady]++
		}
		snap.collection = collection
		s.noteFleetCollectionStates(states)
		return nil
	}
	contracts, providers := supplyContracts(snap.packs, snap.providerStates)
	for _, h := range snap.hosts {
		if !hasObservedState(h.State) {
			// A host that never reported is `missing` and plans nothing; the
			// Engine cannot request reads for a host it has not met yet.
			collection[h.HostID] = readyCollection(h.HostID)
			states[supply.CollectionReady]++
			continue
		}
		projected, err := collectionForHost(h, snap, catalog, contracts, providers)
		if err != nil {
			return fmt.Errorf("fleet collection %s: %w", h.HostID, err)
		}
		collection[h.HostID] = projected
		states[projected.State]++
	}
	snap.collection = collection
	s.noteFleetCollectionStates(states)
	return nil
}

// readyCollection is the empty collection projection for a host the fleet pass
// does not evaluate (no ObservedState yet). Normalize computes the informational
// digest exactly like an evaluated host with no requirements.
func readyCollection(hostID string) supply.CollectionState {
	state := supply.CollectionState{}
	state.Normalize(hostID, matcher.VocabularyVersion)
	return state
}

// collectionForHost projects one host's collection phase from the snapshot
// inputs. The dims and plan are rebuilt exactly as hostPlanInputsForState builds
// them for /due: provider-filtered observations over the host's current state,
// campaign from the cached fleet wave pool.
func collectionForHost(
	h store.HostSnapshotRow,
	snap *fleetSnapshot,
	catalog *paramcatalog.Catalog,
	contracts map[string]supply.ExecutorContract,
	providers []supply.ProviderCandidate,
) (supply.CollectionState, error) {
	observations := snap.observations[h.HostID]
	applied := snap.applied[h.HostID]
	allowed, err := hostObservationFilterForPacks(h.State, snap.packs, snap.catalog, snap.providerStates)
	if err != nil {
		return supply.CollectionState{}, err
	}
	dims := dimsFromStateWithAppliedFiltered(h.State, applied, observations, allowed)
	camp, err := hostCampaignFromSnapshot(dims, applied, snap.entries, snap.releases, snap.waves, h.HostID, nil, snap.selections[h.HostID], snap.servingVocabulary(),
		func(releaseID string) (*pacing.Input, error) {
			return snap.pacing.admissionFor(releaseID, h.HostID), nil
		})
	if err != nil {
		return supply.CollectionState{}, err
	}
	plan := finalizeHostPlan(snap.servingVocabulary(), dims, snap.entries, camp.entries, camp.unmetPredReason, camp.policyReason, camp.blocked)
	return collectionForPlan(h.HostID, plan, camp.releaseID, h.State, observations, dims, catalog, snap.servingVocabulary(), contracts, providers, snap.entries, snap.releases, snap.releaseLocks, snap.admission)
}

// collectionForPlan runs the read-only collection projection for one host plan.
// The resolver input is the one resolveSupplyWithInputs builds, minus the
// persistence side effects.
func collectionForPlan(
	hostID string,
	plan matcher.PlanResult,
	releaseID string,
	stateRaw json.RawMessage,
	observations []supply.Observation,
	dims matcher.DimMap,
	catalog *paramcatalog.Catalog,
	vocab *matcher.Vocabulary,
	contracts map[string]supply.ExecutorContract,
	providers []supply.ProviderCandidate,
	entries []matcher.Entry,
	releases []store.OpenRelease,
	releaseLocks map[string]supply.ReleaseSupplyLock,
	admission *supply.AdmissionView,
) (supply.CollectionState, error) {
	if vocab == nil {
		vocab = matcher.DefaultVocabulary()
	}
	var state hostStateView
	_ = json.Unmarshal(stateRaw, &state)

	steps := make([]supply.StepContract, 0, len(plan.Steps))
	for _, step := range plan.Steps {
		steps = append(steps, supply.StepContract{
			EntryID: step.ID, ExecutorID: step.ExecutorID, ExecutorRev: step.ExecutorRev, Priority: step.Priority,
		})
	}
	collectionEntries := collectionCandidates(plan, entries, releases, releaseID)
	var releasePredicates []matcher.PredicateDoc
	for _, release := range releases {
		if releaseID != "" && release.ReleaseID != releaseID {
			continue
		}
		releasePredicates = append(releasePredicates, release.Predicates...)
	}

	var existing *supply.ReleaseSupplyLock
	if releaseID != "" {
		if lock, found := releaseLocks[releaseID]; found {
			existing = &lock
			providers = filterProvidersByLock(providers, lock)
		}
	}

	resolution, err := supply.Resolve(supply.ResolverInput{
		ReleaseID:         releaseID,
		Catalog:           catalog,
		Steps:             steps,
		Contracts:         contracts,
		Providers:         providers,
		Host:              supply.HostContext{HostID: hostID, ProbeAPI: state.ProbeAPI, VocabularyVersion: state.VocabularyVersion, KnownParameters: state.knownParameters(), Platform: state.Platform, Endpoints: state.Endpoints, Dimensions: map[string]any(dims)},
		Observations:      observations,
		Now:               time.Now().UTC(),
		ProbeDeadline:     30 * time.Second,
		CurrentVocabulary: matcher.VocabularyVersion,
		Vocabulary:        vocab,
		Entries:           collectionEntries,
		ReleasePredicates: releasePredicates,
		ReleaseLock:       existing,
		Admission:         admission,
	})
	if err != nil {
		return supply.CollectionState{}, err
	}
	return resolution.Collection, nil
}

// collectionRowReason names the first collection requirement: the parameter, the
// endpoint and the reason. A collecting host must never explain itself with an
// `unknown dimension` ineligible note, because the Engine already knows the value
// is collectable and is waiting for a read.
func collectionRowReason(collection supply.CollectionState) string {
	if len(collection.Requirements) == 0 {
		return "collecting"
	}
	requirement := collection.Requirements[0]
	if requirement.EndpointID != "" {
		return fmt.Sprintf("collecting %s@%s (%s)", requirement.ParameterID, requirement.EndpointID, requirement.Reason)
	}
	return fmt.Sprintf("collecting %s (%s)", requirement.ParameterID, requirement.Reason)
}

// noteFleetCollectionStates folds one rebuild's per-state host counts into the
// labeled counter.
func (s *Server) noteFleetCollectionStates(states map[string]int64) {
	if s == nil || s.Metrics == nil {
		return
	}
	for state, count := range states {
		if count == 0 {
			continue
		}
		s.Metrics.AddLabel(metricFleetCollectionStates, map[string]string{"state": state}, count)
	}
}
