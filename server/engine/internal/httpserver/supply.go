package httpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

// hostObservationFilterForPacks returns the selected provider for every
// observed catalog parameter on the host, over an already-read pack set (the
// fleet snapshot carries it, so /due stops re-reading it). The
// catalog is the serving revision; nil means the embedded floor. providerStates
// is the admission projection of the provider edges; nil keeps the pre-M4
// behavior for test fixtures.
func hostObservationFilterForPacks(stateRaw json.RawMessage, packs []store.EnabledPack, catalog *paramcatalog.Catalog, providerStates map[string]string) (map[string]supply.ProviderIdentity, error) {
	_, providers := supplyContracts(packs, providerStates)
	return hostObservationFilterWithProviders(stateRaw, providers, catalog)
}

// hostObservationFilterWithProviders is hostObservationFilterForPacks over an
// already-derived provider candidate list, so the fleet pass derives the pack
// contracts once instead of once per host. The catalog is the serving revision;
// nil means the embedded floor (test fixtures).
func hostObservationFilterWithProviders(stateRaw json.RawMessage, providers []supply.ProviderCandidate, catalog *paramcatalog.Catalog) (map[string]supply.ProviderIdentity, error) {
	if catalog == nil {
		var err error
		catalog, err = paramcatalog.Load()
		if err != nil {
			return nil, err
		}
	}
	var state hostStateView
	_ = json.Unmarshal(stateRaw, &state)
	return supply.SelectObservationProviders(catalog, supply.HostContext{
		ProbeAPI: state.ProbeAPI, VocabularyVersion: state.VocabularyVersion,
		Platform: state.Platform, Endpoints: state.Endpoints,
	}, providers), nil
}

// hostLockHint is the persisted host supply-lock digest already read by the
// caller (LoadHostDueInputs). When it matches the effective digest the
// resolver skips the upsert round trip; the conditional upsert remains the
// authority whenever the digest differs, so a stale hint can never suppress a
// real write.
type hostLockHint struct {
	digest string
	known  bool
}

// resolveSupplyWithInputs resolves the per-host supply over the fleet
// snapshot's read-only inputs. releaseID is the selected release ("" when the
// Engine has no release identity for the host); the release lock, the release
// predicates and the collection candidates are scoped to it. It reuses a
// persisted release lock when one exists, so a provider admission does not
// silently change an existing release (D8/T7); when persist is false the read
// model is side-effect free (an existing release lock is still read and honored,
// but nothing is written). Per-host lock and job writes stay here (C6c
// consolidates them).
//
// catalog and vocab are the serving catalog revision (C5/M2); nil means the
// embedded floor. admission/providerStates are the read-only admission
// projection the snapshot carries (C5/M4); nil keeps the pre-M4 resolver
// behavior for test fixtures. The pre-v3 compatibility fence stays the floor
// identity (ResolverInput.CurrentVocabulary = matcher.VocabularyVersion) even
// when the evaluation vocabulary follows a control-plane revision.
func (s *Server) resolveSupplyWithInputs(
	ctx context.Context,
	hostID string,
	plan matcher.PlanResult,
	releaseID string,
	stateRaw json.RawMessage,
	observations []supply.Observation,
	dims matcher.DimMap,
	persist bool,
	catRows []store.CatalogRow,
	entries []matcher.Entry,
	releases []store.OpenRelease,
	packs []store.EnabledPack,
	hostLock hostLockHint,
	catalog *paramcatalog.Catalog,
	vocab *matcher.Vocabulary,
	admission *supply.AdmissionView,
	providerStates map[string]string,
) (supply.Resolution, error) {
	if catalog == nil {
		var err error
		catalog, err = paramcatalog.Load()
		if err != nil {
			return supply.Resolution{}, err
		}
	}
	if vocab == nil {
		vocab = matcher.DefaultVocabulary()
	}
	contracts, providers := supplyContracts(packs, providerStates)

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
	var buildReasons []supply.IneligibleReason
	if releaseID != "" {
		lock, found, err := s.DB.GetReleaseSupplyLock(ctx, releaseID)
		if err != nil {
			return supply.Resolution{}, err
		}
		if found {
			existing = &lock
			providers = filterProvidersByLock(providers, lock)
		} else {
			releaseSteps := releaseSteps(releaseID, releases, catRows)
			built, reasons := supply.BuildReleaseLock(releaseID, catalog, releaseSteps, contracts, providers)
			existing = &built
			buildReasons = reasons
			if persist && len(reasons) == 0 {
				if err := s.DB.UpsertReleaseSupplyLock(ctx, built); err != nil {
					return supply.Resolution{}, err
				}
			}
			providers = filterProvidersByLock(providers, built)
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
		return supply.Resolution{}, err
	}
	for _, reason := range buildReasons {
		// The host resolver emits its own no-provider reason; keep the more
		// specific release-level reasons visible.
		if reason.Code == supply.ReasonNoProvider {
			continue
		}
		resolution.Ineligible = append(resolution.Ineligible, reason)
	}
	if existing != nil && resolution.ReleaseLock.Digest != existing.Digest {
		resolution.Ineligible = append(resolution.Ineligible, supply.IneligibleReason{
			Code:   supply.ReasonLockMismatch,
			Detail: "release supply lock changed; explicit re-resolution required (fail-closed)",
		})
		resolution.EligibleEntryIDs = map[string]struct{}{}
	}
	if persist && resolution.EffectiveLockDigest != "" {
		if hostLock.known && hostLock.digest == resolution.EffectiveLockDigest {
			// The per-host read already saw this digest: a steady host pays no
			// round trip for a write that would not change anything.
			return resolution, nil
		}
		changed, err := s.DB.UpsertHostSupplyLock(ctx, hostID, resolution.EffectiveLockDigest)
		if err != nil {
			return supply.Resolution{}, err
		}
		if changed && s.Metrics != nil {
			s.Metrics.Inc("relando_engine_host_lock_writes_total")
		}
	}
	return resolution, nil
}

// collectionCandidates restricts condition-driven collection to entries that
// belong to an open Release and that the host plan already considered. A host
// blocked before any step is planned has no campaign, so plan candidates plus
// release membership are the reliable set; unrelated catalog entries are never
// collected.
func collectionCandidates(plan matcher.PlanResult, entries []matcher.Entry, releases []store.OpenRelease, releaseID string) []matcher.Entry {
	releaseEntries := map[string]struct{}{}
	for _, release := range releases {
		if releaseID != "" && release.ReleaseID != releaseID {
			continue
		}
		for _, entryID := range release.EntryIDs {
			releaseEntries[entryID] = struct{}{}
		}
	}
	if len(releaseEntries) == 0 {
		return nil
	}
	candidates := map[string]struct{}{}
	add := func(entryID string) {
		if entryID == "" {
			return
		}
		if _, ok := releaseEntries[entryID]; ok {
			candidates[entryID] = struct{}{}
		}
	}
	for _, step := range plan.Steps {
		add(step.ID)
	}
	for _, reason := range plan.Ineligible {
		add(reason.EntryID)
	}
	if len(candidates) == 0 {
		return nil
	}
	out := make([]matcher.Entry, 0, len(candidates))
	for _, entry := range entries {
		if _, ok := candidates[entry.ID]; ok {
			out = append(out, entry)
		}
	}
	return out
}

// releaseSteps builds the release-wide step set from the release's entries,
// independent of the host's current plan. The catalog rows come from the fleet
// snapshot so the resolver does not re-read the catalog.
func releaseSteps(releaseID string, releases []store.OpenRelease, catRows []store.CatalogRow) []supply.StepContract {
	var release *store.OpenRelease
	for i := range releases {
		if releases[i].ReleaseID == releaseID {
			release = &releases[i]
			break
		}
	}
	if release == nil {
		return nil
	}
	byID := map[string]store.CatalogRow{}
	for _, row := range store.LatestActiveCatalog(catRows) {
		byID[row.EntryID] = row
	}
	steps := make([]supply.StepContract, 0, len(release.EntryIDs))
	for _, entryID := range release.EntryIDs {
		row, ok := byID[entryID]
		if !ok {
			continue
		}
		steps = append(steps, supply.StepContract{
			EntryID: entryID, ExecutorID: row.ExecutorRef.ID, ExecutorRev: row.ExecutorRef.Rev,
		})
	}
	return steps
}

func supplyContracts(packs []store.EnabledPack, providerStates map[string]string) (map[string]supply.ExecutorContract, []supply.ProviderCandidate) {
	contracts := map[string]supply.ExecutorContract{}
	providers := []supply.ProviderCandidate{}
	trustEnforced := strings.TrimSpace(os.Getenv("ENGINE_PACK_TRUST")) != ""
	for _, pack := range packs {
		if pack.Provides == nil {
			continue
		}
		rev := pack.Rev
		if rev <= 0 {
			rev = 1
		}
		trust := "lab"
		if pack.SigningKeyID != "" || pack.Signature != nil {
			trust = "signed"
		}
		if trustEnforced && trust != "signed" {
			trust = "untrusted"
		}
		providerRef := fmt.Sprintf("%s@%d", pack.ID, rev)
		for _, executor := range pack.Provides.Executors {
			contracts[executor.ID] = supply.ExecutorContract{
				ID:          executor.ID,
				Rev:         rev,
				ContentHash: pack.ContentHash,
				Requires:    parameterRequirements(executor.Requires),
				Produces:    parameterRequirements(executor.Produces),
			}
		}
		versions := probeContractVersions(pack)
		for _, probe := range pack.Provides.Probes {
			endpointKinds := []string(nil)
			if strings.TrimSpace(probe.EndpointKind) != "" {
				endpointKinds = []string{probe.EndpointKind}
			}
			provider := supply.ProviderCandidate{
				ParameterID:   probe.Parameter,
				ProviderRef:   providerRef,
				ContentHash:   pack.ContentHash,
				SigningKeyID:  pack.SigningKeyID,
				Trust:         trust,
				EndpointKinds: endpointKinds,
				ProbeKind:     probe.Kind,
				Platforms:     append([]string(nil), probe.Platforms...),
				Capabilities:  append([]string(nil), probe.Capabilities...),
				Placement:     probe.Placement,
			}
			if providerStates != nil {
				provider.AdmissionState = providerStates[supply.ProviderAdmissionKey(
					probe.Parameter, versions[probe.Parameter], pack.ID, rev)]
				if provider.AdmissionState == "" {
					// The projection is present and has no row for this edge: a
					// pinned pack is not an admitted provider (C5 M4 decision 3).
					// Project it as proposed so the resolver and the observation
					// gate fail closed with provider-not-admitted instead of
					// treating it as a pre-M4 edge.
					provider.AdmissionState = supply.ProviderStateProposed
				}
			}
			providers = append(providers, provider)
		}
	}
	return contracts, providers
}

// probeContractVersions maps a provided parameter id to the schemaVersion its
// provides contract pins at the pack rev. A probe declaration carries no
// schemaVersion of its own, and the admission projection keys a provider edge by
// (id, schemaVersion, pack, rev).
func probeContractVersions(pack store.EnabledPack) map[string]int {
	if len(pack.ParameterProvides) == 0 {
		return nil
	}
	out := make(map[string]int, len(pack.ParameterProvides))
	for _, decl := range pack.ParameterProvides {
		if current, ok := out[decl.ID]; !ok || decl.SchemaVersion > current {
			out[decl.ID] = decl.SchemaVersion
		}
	}
	return out
}

func parameterRequirements(in []store.ParameterDecl) []supply.ParameterRequirement {
	out := make([]supply.ParameterRequirement, 0, len(in))
	for _, ct := range in {
		out = append(out, supply.ParameterRequirement{
			ID: ct.ID, SchemaVersion: ct.SchemaVersion,
			EndpointKinds: append([]string(nil), ct.EndpointKinds...), Optional: ct.Optional,
		})
	}
	return out
}

func filterProvidersByLock(providers []supply.ProviderCandidate, lock supply.ReleaseSupplyLock) []supply.ProviderCandidate {
	lockHash := make(map[string]string, len(lock.Providers))
	lockKey := make(map[string]string, len(lock.Providers))
	for _, provider := range lock.Providers {
		key := provider.ParameterID + "\x00" + provider.ProviderRef
		lockHash[key] = provider.ContentHash
		lockKey[key] = provider.SigningKeyID
	}
	locked := make(map[string]struct{}, len(lock.Parameters))
	for _, parameter := range lock.Parameters {
		locked[parameter.ID] = struct{}{}
	}
	out := make([]supply.ProviderCandidate, 0, len(providers))
	for _, provider := range providers {
		if _, ok := locked[provider.ParameterID]; !ok {
			// Condition-only collection parameters are not part of the
			// executor lock (D11): the lock pins execution inputs, while the
			// collection projection selects a provider dynamically.
			out = append(out, provider)
			continue
		}
		key := provider.ParameterID + "\x00" + provider.ProviderRef
		want, ok := lockHash[key]
		if !ok {
			continue
		}
		if want != "" && !strings.EqualFold(want, provider.ContentHash) {
			continue
		}
		if wantKey := lockKey[key]; wantKey != "" && !strings.EqualFold(wantKey, provider.SigningKeyID) {
			continue
		}
		out = append(out, provider)
	}
	return out
}

// hostPlanForConfirm returns the Engine plan after supply filtering, the
// effective lock resolution, the selected release id and the confirmed plan
// digest for one host. The fleet-wide wave pool comes from the snapshot; the
// host's own inputs come from one LoadHostDueInputs read, so the confirm path
// does not read the host five times. persist=false is the dry-run path: it
// resolves the release/host supply locks without writing them (dryRun performs
// no writes).
func (s *Server) hostPlanForConfirm(ctx context.Context, hostID string, persist bool) (matcher.PlanResult, supply.Resolution, string, string, error) {
	due, err := s.DB.LoadHostDueInputs(ctx, hostID)
	if err != nil {
		return matcher.PlanResult{}, supply.Resolution{}, "", "", err
	}
	s.noteCollectionStateMissing(due)
	snap, err := s.fleetSnapshotForHost(ctx, hostID)
	if err != nil {
		return matcher.PlanResult{}, supply.Resolution{}, "", "", err
	}
	in, err := s.hostPlanInputsForDue(ctx, hostID, due, snap, nil)
	if err != nil {
		return matcher.PlanResult{}, supply.Resolution{}, "", "", err
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		return matcher.PlanResult{}, supply.Resolution{}, "", "", err
	}
	resolution, err := s.resolveSupplyWithInputs(ctx, hostID, in.plan, in.releaseID, in.stateRaw, in.observations, in.dims, persist,
		snap.catRows, snap.entries, snap.releases, snap.packs,
		hostLockHint{digest: due.HostLockDigest, known: due.HasHostLock},
		catalog, snap.servingVocabulary(), snap.admission, snap.providerStates)
	if err != nil {
		return matcher.PlanResult{}, supply.Resolution{}, "", "", err
	}
	plan := in.plan
	applyResolution(&plan, resolution)
	return plan, resolution, in.releaseID, due.ConfirmedPlanDigest, nil
}

// applyResolution removes blocked steps, recomputes the canonical P14 digest
// over the remaining steps, and appends the supply reasons (P9/P16).
func applyResolution(plan *matcher.PlanResult, resolution supply.Resolution) {
	filtered := make([]matcher.Entry, 0, len(plan.Steps))
	for _, step := range plan.Steps {
		if _, ok := resolution.EligibleEntryIDs[step.ID]; ok {
			filtered = append(filtered, step)
		}
	}
	plan.Steps = filtered
	plan.PlanDigest = matcher.PlanDigest(filtered)
	needsConfirm := false
	for _, step := range filtered {
		if matcher.RequiresConfirmStart(step.Start) {
			needsConfirm = true
			break
		}
	}
	plan.PlanNeedsConfirm = needsConfirm
	for _, reason := range resolution.Ineligible {
		plan.Ineligible = append(plan.Ineligible, matcher.Ineligible{EntryID: reason.EntryID, Reason: reason.Error()})
	}
	// Collecting entries are blocked only by read-only collection requirements:
	// they must not surface as ineligible. Release-level reasons (EntryID "")
	// and every other entry reason are kept.
	if len(resolution.Collection.Entries) > 0 {
		collecting := make(map[string]struct{}, len(resolution.Collection.Entries))
		for _, entry := range resolution.Collection.Entries {
			collecting[entry.EntryID] = struct{}{}
		}
		filteredReasons := make([]matcher.Ineligible, 0, len(plan.Ineligible))
		for _, item := range plan.Ineligible {
			if _, ok := collecting[item.EntryID]; ok {
				continue
			}
			filteredReasons = append(filteredReasons, item)
		}
		plan.Ineligible = filteredReasons
	}
}
