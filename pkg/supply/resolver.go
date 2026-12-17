package supply

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// ExecutorContract is the executor side of the supply graph, projected from a
// v2 pack manifest at the pinned rev.
type ExecutorContract struct {
	ID          string
	Rev         int
	ContentHash string
	Requires    []ParameterRequirement
	Produces    []ParameterRequirement
}

// ParameterRequirement is one requires/produces edge.
type ParameterRequirement struct {
	ID            string
	SchemaVersion int
	EndpointKinds []string
	Optional      bool
}

// ProviderCandidate is a pinned probe provider edge. AdmissionState is the
// admission projection for the edge (C5 M4): `admitted` and the empty
// pre-M4/unprojected value are selectable, `proposed` is inert and `revoked`
// fails closed.
type ProviderCandidate struct {
	ParameterID   string
	ProviderRef   string // pack@rev
	ContentHash   string
	SigningKeyID  string
	Trust         string // signed|trusted|lab|untrusted
	EndpointKinds []string
	ProbeKind     string
	Platforms     []string
	Capabilities  []string
	Placement     string
	// AdmissionState is empty when no admission projection is present (the
	// pre-M4 behavior: a pinned, trusted provider is usable).
	AdmissionState string
}

// StepContract is one plan step and its executor reference.
type StepContract struct {
	EntryID     string
	ExecutorID  string
	ExecutorRev int
	Priority    int
}

// HostContext is the host-side resolver input. Capabilities is optional and is
// only used by tests; the real Engine does not know host grants.
type HostContext struct {
	HostID            string
	ProbeAPI          int
	VocabularyVersion string
	Platform          string
	Endpoints         []Endpoint
	Dimensions        map[string]any
	Capabilities      []string
	// KnownParameters is the resolvable set a probeApi >= 3 Agent reported
	// (C5 M6). It replaces the global vocabulary equality fence with a
	// per-parameter fence. A nil set knows nothing, so every observed
	// parameter is fenced (fail closed); probeApi 2 and older keep the global
	// VocabularyVersion check and ignore this field.
	KnownParameters *KnownParameters
	// Vocabulary is the evaluation vocabulary for this host's predicates. Nil
	// means the embedded floor (M1 behavior); the Engine passes the active
	// catalog revision here from M2.
	Vocabulary *matcher.Vocabulary
}

// ResolverInput is the pure resolver input.
type ResolverInput struct {
	ReleaseID         string
	Catalog           *paramcatalog.Catalog
	Steps             []StepContract
	Contracts         map[string]ExecutorContract
	Providers         []ProviderCandidate
	Host              HostContext
	Observations      []Observation
	Now               time.Time
	ProbeDeadline     time.Duration
	CurrentVocabulary string
	// Vocabulary overrides Host.Vocabulary when set. M1 passes the floor; M2
	// passes the active revision. A nil pair means the embedded floor.
	Vocabulary *matcher.Vocabulary
	// Entries is the candidate entry set for condition-driven collection
	// (D11). The Engine passes the open Release entries; the projection ignores
	// entries that are already executable or whose conditions are false.
	Entries []matcher.Entry
	// ReleasePredicates are the open-release requirements. An unknown
	// collectable clause blocks the release even before any entry is planned.
	ReleasePredicates []matcher.PredicateDoc
	// ReleaseLock, when set, is the persisted release-wide lock. The resolver
	// uses it for the lock output and does not recompute it from host steps.
	ReleaseLock *ReleaseSupplyLock
	// Admission is the read-only admission projection (C5 M4). Nil keeps the
	// pre-M4 behavior: the catalog alone decides, and no admission reason is
	// invented. The Engine fills it from rm.parameter_admission /
	// rm.provider_admission through the fleet snapshot.
	Admission *AdmissionView
}

// Resolution is the deterministic resolver output.
type Resolution struct {
	ReleaseLock         ReleaseSupplyLock
	HostBinding         HostSupplyBinding
	EffectiveLockDigest string
	ProbePlan           ProbePlan
	Collection          CollectionState
	Ineligible          []IneligibleReason
	EligibleEntryIDs    map[string]struct{}
}

type paramResolution struct {
	param        paramcatalog.Parameter
	endpointID   string
	endpointKind string
	provider     *ProviderCandidate
	status       string
	usable       bool
	noProbe      bool
	reason       IneligibleReason
}

// Resolve links catalog contracts, executor requirements, admitted providers,
// host endpoints and observations. It is deterministic: identical inputs
// produce identical locks and plans.
func Resolve(in ResolverInput) (Resolution, error) {
	if in.Catalog == nil {
		return Resolution{}, fmt.Errorf("resolver: nil catalog (fail-closed)")
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	deadline := in.ProbeDeadline
	if deadline <= 0 {
		deadline = 30 * time.Second
	}
	res := Resolution{EligibleEntryIDs: map[string]struct{}{}}
	vocab := in.Vocabulary
	if vocab == nil {
		vocab = in.Host.Vocabulary
	}
	if vocab == nil {
		vocab = matcher.DefaultVocabulary()
	}
	lock := ReleaseSupplyLock{ReleaseID: in.ReleaseID, PolicyVersion: PolicyVersion}
	if in.ReleaseLock != nil {
		lock = *in.ReleaseLock
	}
	binding := HostSupplyBinding{HostID: in.Host.HostID, Endpoints: append([]HostEndpointBinding(nil), endpointBindings(in.Host.Endpoints)...)}

	required := map[string]ParameterRequirement{}
	contracts := map[string]ExecutorContract{}
	for _, step := range in.Steps {
		contract, ok := in.Contracts[step.ExecutorID]
		if !ok {
			if strings.HasPrefix(step.ExecutorID, "ext.") {
				res.Ineligible = append(res.Ineligible, IneligibleReason{
					Code: ReasonExecutorContractMissing, EntryID: step.EntryID,
					Detail: fmt.Sprintf("executor %s has no indexed contract (fail-closed)", step.ExecutorID),
				})
				continue
			}
			// exec.* core executors are contract-free and remain eligible.
			res.EligibleEntryIDs[step.EntryID] = struct{}{}
			continue
		}
		contracts[step.ExecutorID] = contract
		if step.ExecutorRev != 0 && contract.Rev != step.ExecutorRev {
			res.Ineligible = append(res.Ineligible, IneligibleReason{
				Code: ReasonExecutorRevMismatch, EntryID: step.EntryID,
				Detail: fmt.Sprintf("step pins executor rev %d, indexed contract is rev %d", step.ExecutorRev, contract.Rev),
			})
			continue
		}
		for _, req := range contract.Requires {
			if prev, ok := required[req.ID]; ok {
				if prev.SchemaVersion != req.SchemaVersion {
					res.Ineligible = append(res.Ineligible, IneligibleReason{
						Code: ReasonSchemaMismatch, ParameterID: req.ID, EntryID: step.EntryID,
						Detail: fmt.Sprintf("steps require schema versions %d and %d", prev.SchemaVersion, req.SchemaVersion),
					})
					continue
				}
				continue
			}
			required[req.ID] = req
		}
	}

	observations := map[string]Observation{}
	for _, obs := range in.Observations {
		observations[obs.ParameterID+"\x00"+obs.EndpointID] = obs
	}

	// resolveParam is the shared parameter resolution used by executor
	// contracts and by condition-driven collection requirements. It is pure
	// with respect to the resolver input. versionedEdge marks a pack/executor
	// contract edge: deprecation gates it (C5 §1.4), while a bare predicate dim
	// resolves the active version and is not gated by deprecation.
	resolveParam := func(req ParameterRequirement, versionedEdge bool) paramResolution {
		// The admission projection is checked before the catalog lookup: a
		// retired or not-admitted contract is absent from the active document,
		// so only the projection can name the precise reason. A contract absent
		// from the projection falls through to the pre-M4 catalog behavior.
		version := req.SchemaVersion
		if version <= 0 && in.Catalog != nil {
			if active, ok := in.Catalog.Lookup(req.ID); ok {
				version = active.SchemaVersion
			}
		}
		if reason, blocked := admissionBlock(in.Admission, in.Catalog, in.ReleaseLock, req, version, versionedEdge); blocked {
			return paramResolution{reason: reason}
		}
		p, ok := lookupParameter(in.Catalog, req)
		if !ok {
			if active, activeOK := in.Catalog.Lookup(req.ID); activeOK && req.SchemaVersion > 0 && req.SchemaVersion != active.SchemaVersion {
				return paramResolution{
					reason: IneligibleReason{Code: ReasonSchemaMismatch, ParameterID: req.ID, Detail: fmt.Sprintf("executor requires schema %d, catalog has %d", req.SchemaVersion, active.SchemaVersion)},
				}
			}
			return paramResolution{
				reason: IneligibleReason{Code: ReasonParameterMissing, ParameterID: req.ID, Detail: "parameter is not in the catalog"},
			}
		}
		pr := paramResolution{param: p}
		if p.Scope == paramcatalog.ScopeEndpoint {
			endpoint, reason := selectEndpoint(p, req, in.Host.Endpoints)
			if reason.Code != "" {
				pr.reason = reason
				return pr
			}
			pr.endpointID = endpoint.EndpointID
			pr.endpointKind = endpoint.Kind
		}
		if p.Kind != paramcatalog.KindObserved {
			// Derived/manual/internal values have no probe. They must be present
			// in the legacy/effective dimensions.
			if _, ok := lookupDimension(in.Host.Dimensions, p.ID); ok {
				pr.usable = true
				pr.status = EffectiveOK
			} else {
				pr.reason = IneligibleReason{Code: ReasonParameterMissing, ParameterID: p.ID, Detail: "no observation or dimension for a non-observed parameter"}
			}
			return pr
		}
		// Old Agents are fenced even when a fresh observation exists: they
		// cannot maintain the catalogued-parameter contract (D10/T5). A
		// probeApi 2 Agent proves nothing per parameter, so it keeps the global
		// vocabulary equality fence; a probeApi >= 3 Agent reports its
		// resolvable set and only the parameters outside it are fenced (C5 M6).
		if reason, fenced := vocabularyFence(in, p); fenced {
			reason.EndpointID = pr.endpointID
			pr.reason = reason
			pr.noProbe = true
			return pr
		}
		provider, reason := selectProvider(p, req, pr.endpointID, pr.endpointKind, in.Host.Platform, in.Providers)
		if reason.Code != "" {
			pr.reason = reason
			return pr
		}
		pr.provider = provider
		obs, ok := observations[p.ID+"\x00"+pr.endpointID]
		if ok {
			identity := ProviderIdentity{
				ProviderRef: provider.ProviderRef, ContentHash: provider.ContentHash, SigningKeyID: provider.SigningKeyID,
			}
			if !identity.Matches(obs) {
				ok = false
			}
		}
		var obsPtr *Observation
		if ok {
			obsPtr = &obs
		}
		freshness, _ := p.FreshnessDuration()
		status, statusReason := EffectiveStatus(obsPtr, freshness, now)
		pr.status = status
		switch status {
		case EffectiveOK:
			pr.usable = true
		case EffectiveMissing:
			pr.reason = IneligibleReason{Code: ReasonProbeRequired, ParameterID: p.ID, EndpointID: pr.endpointID, Detail: statusReason}
		case EffectiveStale:
			pr.reason = IneligibleReason{Code: ReasonProbeStale, ParameterID: p.ID, EndpointID: pr.endpointID, Detail: statusReason}
		case EffectiveError:
			pr.reason = IneligibleReason{Code: ReasonProbeError, ParameterID: p.ID, EndpointID: pr.endpointID, Detail: statusReason}
		default:
			pr.reason = IneligibleReason{Code: ReasonProbeUnknown, ParameterID: p.ID, EndpointID: pr.endpointID, Detail: statusReason}
		}
		if !pr.usable {
			if provider.Placement != "" && provider.Placement != PlacementHost {
				pr.reason = IneligibleReason{Code: ReasonUnsupportedPlacement, ParameterID: p.ID, EndpointID: pr.endpointID, Detail: provider.Placement}
				pr.noProbe = true
			} else if len(in.Host.Capabilities) > 0 {
				for _, required := range provider.Capabilities {
					if !contains(in.Host.Capabilities, required) {
						pr.reason = IneligibleReason{Code: ReasonCapabilityNotGranted, ParameterID: p.ID, EndpointID: pr.endpointID, Detail: "host does not grant " + required}
						pr.noProbe = true
						break
					}
				}
			}
		}
		return pr
	}

	resolved := map[string]paramResolution{}
	for _, req := range required {
		resolved[req.ID] = resolveParam(req, true)
	}

	// Step eligibility and ineligible reasons.
	reasonSeen := map[string]struct{}{}
	addReason := func(reason IneligibleReason) {
		key := reason.Code + "\x00" + reason.ParameterID + "\x00" + reason.EndpointID + "\x00" + reason.EntryID
		if _, dup := reasonSeen[key]; dup {
			return
		}
		reasonSeen[key] = struct{}{}
		res.Ineligible = append(res.Ineligible, reason)
	}
	for _, reason := range res.Ineligible {
		reasonSeen[reason.Code+"\x00"+reason.ParameterID+"\x00"+reason.EndpointID+"\x00"+reason.EntryID] = struct{}{}
	}
	for _, step := range in.Steps {
		contract, ok := contracts[step.ExecutorID]
		if !ok {
			continue
		}
		eligible := true
		for _, req := range contract.Requires {
			pr, ok := resolved[req.ID]
			if !ok {
				eligible = false
				addReason(IneligibleReason{Code: ReasonParameterMissing, ParameterID: req.ID, EntryID: step.EntryID, Detail: "requirement was not resolved (fail-closed)"})
				continue
			}
			if pr.param.ID != "" && req.SchemaVersion != pr.param.SchemaVersion {
				eligible = false
				addReason(IneligibleReason{Code: ReasonSchemaMismatch, ParameterID: req.ID, EntryID: step.EntryID, Detail: fmt.Sprintf("step requires schema %d, resolved %d", req.SchemaVersion, pr.param.SchemaVersion)})
				continue
			}
			if req.Optional && !pr.usable {
				continue
			}
			if !pr.usable {
				eligible = false
				reason := pr.reason
				reason.EntryID = step.EntryID
				addReason(reason)
			}
		}
		if eligible {
			res.EligibleEntryIDs[step.EntryID] = struct{}{}
		}
	}

	// Collection projection (D11). Condition-driven requirements come from the
	// unresolved clauses of candidate entries and open-release predicates;
	// executor-contract requirements come from the probe-* reasons already
	// attached to planned steps. An entry is collecting only when every
	// unresolved input that blocks it is a catalogued observed parameter with an
	// admitted host provider.
	conditionResolved := map[string]paramResolution{}
	dims := matcher.DimMap(in.Host.Dimensions)

	// collectClauses resolves the relevant unknown clauses to requirement ids.
	// It returns nil when any clause is not collectable; the returned reasons
	// then carry the resolver's specific no-provider/endpoint/fence cause.
	collectClauses := func(clauses []matcher.Clause) (map[string]struct{}, []IneligibleReason) {
		requirements := map[string]struct{}{}
		var reasons []IneligibleReason
		for _, clause := range clauses {
			parameter, ok := in.Catalog.ParameterForDim(clause.Dim)
			if !ok || parameter.Kind != paramcatalog.KindObserved || parameter.WriteAuthority != paramcatalog.WriteAuthorityProbeOnly {
				return nil, reasons
			}
			pr, ok := conditionResolved[parameter.ID]
			if !ok {
				pr = resolveParam(ParameterRequirement{ID: parameter.ID, SchemaVersion: parameter.SchemaVersion}, false)
				conditionResolved[parameter.ID] = pr
			}
			if pr.usable {
				continue
			}
			if pr.provider == nil || pr.noProbe {
				if pr.reason.Code != "" {
					reasons = append(reasons, pr.reason)
				}
				return nil, reasons
			}
			if _, ok := collectionReason(pr.status); !ok {
				reasons = append(reasons, pr.reason)
				return nil, reasons
			}
			requirements[RequirementID(pr.param.ID, pr.endpointID)] = struct{}{}
		}
		return requirements, nil
	}

	entryRequirements := map[string]map[string]struct{}{}
	for _, entry := range in.Entries {
		if _, eligible := res.EligibleEntryIDs[entry.ID]; eligible {
			continue
		}
		// Invalid entries stay ineligible with their fail-closed reason (P9);
		// they are never reclassified as collecting.
		if matcher.ValidatePredicateVersion(entry.SchemaVersion) != nil ||
			matcher.ValidateOfferMode(entry.Offer) != nil ||
			matcher.ValidateStartMode(entry.Start) != nil {
			continue
		}
		doc := entry.When
		truth, _, err := matcher.EvalExprVocab(vocab, doc, dims)
		if err != nil || truth == matcher.TruthFalse {
			continue
		}
		if truth == matcher.TruthTrue {
			doc = entry.Requires
			truth, _, err = matcher.EvalExprVocab(vocab, doc, dims)
			if err != nil || truth != matcher.TruthUnknown {
				continue
			}
		}
		clauses, err := matcher.RelevantUnknownClausesVocab(vocab, doc, dims)
		if err != nil {
			continue
		}
		requirements, reasons := collectClauses(clauses)
		if requirements == nil {
			for _, reason := range reasons {
				reason.EntryID = entry.ID
				addReason(reason)
			}
			continue
		}
		if len(requirements) > 0 {
			entryRequirements[entry.ID] = requirements
		}
	}

	// Release-level predicates follow the same collectable rule. A release
	// blocked only by a collectable condition is collecting even though no
	// entry is collecting yet; its requirement has no entry blocks.
	releaseRequirements := map[string]struct{}{}
	for _, doc := range in.ReleasePredicates {
		truth, _, err := matcher.EvalExprVocab(vocab, doc, dims)
		if err != nil || truth != matcher.TruthUnknown {
			continue
		}
		clauses, err := matcher.RelevantUnknownClausesVocab(vocab, doc, dims)
		if err != nil {
			continue
		}
		requirements, _ := collectClauses(clauses)
		for requirementID := range requirements {
			releaseRequirements[requirementID] = struct{}{}
		}
	}

	reasonsByEntry := map[string][]IneligibleReason{}
	for _, reason := range res.Ineligible {
		if reason.EntryID != "" {
			reasonsByEntry[reason.EntryID] = append(reasonsByEntry[reason.EntryID], reason)
		}
	}
	for _, step := range in.Steps {
		if _, eligible := res.EligibleEntryIDs[step.EntryID]; eligible {
			continue
		}
		if _, collecting := entryRequirements[step.EntryID]; collecting {
			continue
		}
		reasons := reasonsByEntry[step.EntryID]
		if len(reasons) == 0 {
			continue
		}
		requirements := map[string]struct{}{}
		allProbe := true
		for _, reason := range reasons {
			if !isProbeReason(reason.Code) {
				allProbe = false
				break
			}
			pr, ok := resolved[reason.ParameterID]
			if !ok || pr.provider == nil || pr.noProbe {
				allProbe = false
				break
			}
			if _, ok := collectionReason(pr.status); !ok {
				allProbe = false
				break
			}
			requirements[RequirementID(pr.param.ID, pr.endpointID)] = struct{}{}
		}
		if allProbe && len(requirements) > 0 {
			entryRequirements[step.EntryID] = requirements
		}
	}

	requirementParams := map[string]paramResolution{}
	for _, pr := range resolved {
		if pr.param.ID != "" {
			requirementParams[RequirementID(pr.param.ID, pr.endpointID)] = pr
		}
	}
	for _, pr := range conditionResolved {
		requirementParams[RequirementID(pr.param.ID, pr.endpointID)] = pr
	}
	blocks := map[string][]string{}
	for entryID, requirements := range entryRequirements {
		for requirementID := range requirements {
			blocks[requirementID] = append(blocks[requirementID], entryID)
		}
	}
	allRequirements := map[string]struct{}{}
	for requirementID := range blocks {
		allRequirements[requirementID] = struct{}{}
	}
	for requirementID := range releaseRequirements {
		allRequirements[requirementID] = struct{}{}
	}
	collection := CollectionState{}
	for requirementID := range allRequirements {
		pr, ok := requirementParams[requirementID]
		if !ok || pr.provider == nil {
			continue
		}
		reason, ok := collectionReason(pr.status)
		if !ok {
			continue
		}
		collection.Requirements = append(collection.Requirements, CollectionRequirement{
			ID: requirementID, ParameterID: pr.param.ID, EndpointID: pr.endpointID,
			ProviderRef: pr.provider.ProviderRef, Reason: reason,
			Detail: CollectionDetail(pr.reason.Detail), Blocks: blocks[requirementID],
		})
	}
	for entryID, requirements := range entryRequirements {
		ids := make([]string, 0, len(requirements))
		for requirementID := range requirements {
			ids = append(ids, requirementID)
		}
		collection.Entries = append(collection.Entries, CollectionEntry{
			EntryID: entryID, Status: CollectionCollecting, Requirements: ids,
		})
	}
	collection.Normalize(in.Host.HostID, in.CurrentVocabulary)
	res.Collection = collection

	// Lock parameters/providers/executors. When a release-wide lock is
	// supplied, keep it as-is and only build the host binding.
	for _, req := range required {
		p, ok := lookupParameter(in.Catalog, req)
		if !ok {
			continue
		}
		if in.ReleaseLock == nil {
			lock.Parameters = append(lock.Parameters, LockParameter{
				ID: p.ID, SchemaVersion: p.SchemaVersion, Scope: p.Scope,
				EndpointKinds: append([]string(nil), p.EndpointKinds...), Freshness: p.Freshness,
				ContractDigest: paramcatalog.ContractDigest(p),
			})
		}
		if pr, ok := resolved[req.ID]; ok && pr.provider != nil {
			if in.ReleaseLock == nil {
				lock.Providers = append(lock.Providers, LockProvider{
					ParameterID: p.ID, ProviderRef: pr.provider.ProviderRef,
					ContentHash: pr.provider.ContentHash, SigningKeyID: pr.provider.SigningKeyID,
					Trust: pr.provider.Trust, EndpointKinds: append([]string(nil), pr.provider.EndpointKinds...),
				})
			}
			binding.Bindings = append(binding.Bindings, ParameterBinding{
				ParameterID: p.ID, EndpointID: pr.endpointID, ProviderRef: pr.provider.ProviderRef,
			})
		}
	}
	if in.ReleaseLock == nil {
		for _, contract := range contracts {
			lock.Executors = append(lock.Executors, LockExecutor{
				ID: contract.ID, Rev: contract.Rev, ContentHash: contract.ContentHash,
				Requires: lockParams(contract.Requires), Produces: lockParams(contract.Produces),
			})
		}
		lock.Normalize()
	}
	binding.Normalize()
	res.ReleaseLock = lock
	res.HostBinding = binding
	res.EffectiveLockDigest = EffectiveLockDigest(lock.Digest, binding.Digest)

	// Probe plan: one request per unresolved observed parameter with a provider.
	requests := map[string]ProbeRequest{}
	for _, req := range required {
		pr, ok := resolved[req.ID]
		if !ok || pr.provider == nil || pr.usable || pr.noProbe {
			continue
		}
		reason := "required"
		switch pr.status {
		case EffectiveStale:
			reason = "stale"
		case EffectiveError:
			reason = "error"
		case EffectiveMissing:
			reason = "missing"
		}
		key := pr.param.ID + "\x00" + pr.endpointID + "\x00" + pr.provider.ProviderRef
		requests[key] = ProbeRequest{
			ParameterID: pr.param.ID, SchemaVersion: pr.param.SchemaVersion,
			ProviderRef: pr.provider.ProviderRef, ProviderContentHash: pr.provider.ContentHash,
			ProviderSigningKeyID: pr.provider.SigningKeyID, EndpointID: pr.endpointID,
			Placement: PlacementHost, Deadline: now.Add(deadline).Format(time.RFC3339Nano),
			TTL: pr.param.Freshness, Reason: reason,
			ContractDigest: paramcatalog.ContractDigest(pr.param),
		}
	}
	// Condition-driven requirements are probed only when they actually block a
	// collecting entry or release; a requirement that cannot unblock anything
	// would just add read load.
	for requirementID := range allRequirements {
		pr, ok := requirementParams[requirementID]
		if !ok || pr.provider == nil || pr.usable || pr.noProbe {
			continue
		}
		reason, ok := collectionReason(pr.status)
		if !ok {
			continue
		}
		key := pr.param.ID + "\x00" + pr.endpointID + "\x00" + pr.provider.ProviderRef
		requests[key] = ProbeRequest{
			ParameterID: pr.param.ID, SchemaVersion: pr.param.SchemaVersion,
			ProviderRef: pr.provider.ProviderRef, ProviderContentHash: pr.provider.ContentHash,
			ProviderSigningKeyID: pr.provider.SigningKeyID, EndpointID: pr.endpointID,
			Placement: PlacementHost, Deadline: now.Add(deadline).Format(time.RFC3339Nano),
			TTL: pr.param.Freshness, Reason: reason,
			ContractDigest: paramcatalog.ContractDigest(pr.param),
		}
	}
	plan := ProbePlan{
		SchemaVersion: 1, VocabularyVersion: in.CurrentVocabulary,
		LockDigest: res.EffectiveLockDigest, HostID: in.Host.HostID,
		Requests: make([]ProbeRequest, 0, len(requests)),
	}
	for _, request := range requests {
		plan.Requests = append(plan.Requests, request)
	}
	plan.Normalize()
	res.ProbePlan = plan
	sort.Slice(res.Ineligible, func(i, j int) bool {
		a, b := res.Ineligible[i], res.Ineligible[j]
		if a.EntryID != b.EntryID {
			return a.EntryID < b.EntryID
		}
		if a.ParameterID != b.ParameterID {
			return a.ParameterID < b.ParameterID
		}
		return a.Code < b.Code
	})
	return res, nil
}

// vocabularyFence applies the Agent vocabulary compatibility fence to one
// observed parameter. It is the single place where the probe runtime version
// selects the fence:
//
//   - probeApi < 2: the Agent cannot probe at all (agent-probe-unsupported);
//   - probeApi 2: global equality of the Agent's floor identity with the
//     Engine's compatibility reference (the pre-v3 fence, unchanged);
//   - probeApi >= 3: the per-parameter known set (C5 M6). A parameter the Agent
//     did not report, or a known id at a different schemaVersion, is fenced
//     alone; unrelated parameters and steps keep working.
//
// The returned reason carries the parameter id and detail; the caller fills the
// endpoint id and marks the parameter noProbe.
func vocabularyFence(in ResolverInput, p paramcatalog.Parameter) (IneligibleReason, bool) {
	switch {
	case in.Host.ProbeAPI < ProbeAPICollection:
		return IneligibleReason{
			Code: ReasonAgentProbeUnsupported, ParameterID: p.ID,
			Detail: "Agent does not advertise the probe runtime",
		}, true
	case in.Host.ProbeAPI < ProbeAPIVocabulary:
		if in.CurrentVocabulary != "" && in.Host.VocabularyVersion != in.CurrentVocabulary {
			return IneligibleReason{
				Code: ReasonAgentVocabularyUnknown, ParameterID: p.ID,
				Detail: "Agent vocabulary does not match the Engine catalog",
			}, true
		}
		return IneligibleReason{}, false
	default:
		if in.Host.KnownParameters.Has(p.ID, p.SchemaVersion) {
			return IneligibleReason{}, false
		}
		detail := "Agent known set does not contain " + AdmissionKey(p.ID, p.SchemaVersion)
		switch {
		case in.Host.KnownParameters == nil:
			detail = "Agent did not report knownParameters (fail-closed)"
		case in.Host.KnownParameters.Truncated:
			detail += " (reported set is truncated)"
		}
		return IneligibleReason{Code: ReasonAgentVocabularyUnknown, ParameterID: p.ID, Detail: detail}, true
	}
}

// SelectObservationProviders returns the deterministic provider selected for
// every observed/probe-only catalog parameter on this host. The Engine uses it
// to filter observation overlays so a foreign enabled provider cannot satisfy a
// predicate-only condition (D11). Parameters with no provider, an ambiguous
// provider, a missing/ambiguous endpoint, or an incompatible platform are
// omitted; their observations are ignored (fail closed).
func SelectObservationProviders(catalog *paramcatalog.Catalog, host HostContext, providers []ProviderCandidate) map[string]ProviderIdentity {
	if catalog == nil {
		return nil
	}
	out := map[string]ProviderIdentity{}
	for _, p := range catalog.Parameters {
		if p.Kind != paramcatalog.KindObserved {
			continue
		}
		endpointID, endpointKind := "", ""
		if p.Scope == paramcatalog.ScopeEndpoint {
			endpoint, reason := selectEndpoint(p, ParameterRequirement{}, host.Endpoints)
			if reason.Code != "" {
				continue
			}
			endpointID, endpointKind = endpoint.EndpointID, endpoint.Kind
		}
		matching := matchingProviders(p, endpointID, endpointKind, host.Platform, providers)
		if len(matching) == 0 {
			continue
		}
		sort.Slice(matching, func(i, j int) bool { return matching[i].ProviderRef < matching[j].ProviderRef })
		primary := matching[0]
		identity := ProviderIdentity{
			ProviderRef: primary.ProviderRef, ContentHash: primary.ContentHash, SigningKeyID: primary.SigningKeyID,
		}
		for _, provider := range matching[1:] {
			identity.Alternatives = append(identity.Alternatives, ProviderIdentity{
				ProviderRef: provider.ProviderRef, ContentHash: provider.ContentHash, SigningKeyID: provider.SigningKeyID,
			})
		}
		out[ObservationKey(p.ID, endpointID)] = identity
	}
	return out
}

// matchingProviders returns every admitted provider compatible with the
// parameter, endpoint and platform. It is the non-ambiguous counterpart of
// selectProvider used by the observation filter. A projected `proposed` or
// `revoked` edge is not admitted, so its observations are ignored (fail
// closed); an empty state is an unprojected candidate (pre-M4 behavior).
func matchingProviders(p paramcatalog.Parameter, endpointID, endpointKind, hostPlatform string, providers []ProviderCandidate) []ProviderCandidate {
	var matching []ProviderCandidate
	for _, provider := range providers {
		if provider.ParameterID != p.ID {
			continue
		}
		switch provider.AdmissionState {
		case ProviderStateProposed, ProviderStateRevoked:
			continue
		}
		if provider.Trust != "signed" && provider.Trust != "trusted" && provider.Trust != "lab" {
			continue
		}
		if provider.ProviderRef == "" {
			continue
		}
		if provider.ProbeKind != "" && !packmanifest.IsProbeKind(provider.ProbeKind) {
			continue
		}
		if provider.Placement != "" && provider.Placement != PlacementHost {
			continue
		}
		if !platformCompatible(provider, hostPlatform) {
			continue
		}
		if !endpointCompatible(provider, endpointKind) {
			continue
		}
		matching = append(matching, provider)
	}
	return matching
}

// BuildReleaseLock builds the release-wide base of the SupplyChainLock from
// the release's full entry/executor set, independent of one host's plan. The
// caller persists it only when no release-level reason remains.
func BuildReleaseLock(releaseID string, catalog *paramcatalog.Catalog, steps []StepContract, contracts map[string]ExecutorContract, providers []ProviderCandidate) (ReleaseSupplyLock, []IneligibleReason) {
	lock := ReleaseSupplyLock{ReleaseID: releaseID, PolicyVersion: PolicyVersion}
	var reasons []IneligibleReason
	required := map[string]ParameterRequirement{}
	seenExec := map[string]struct{}{}
	for _, step := range steps {
		contract, ok := contracts[step.ExecutorID]
		if !ok {
			if strings.HasPrefix(step.ExecutorID, "ext.") {
				reasons = append(reasons, IneligibleReason{
					Code: ReasonExecutorContractMissing, EntryID: step.EntryID,
					Detail: fmt.Sprintf("executor %s has no indexed contract (fail-closed)", step.ExecutorID),
				})
			}
			continue
		}
		if step.ExecutorRev != 0 && contract.Rev != step.ExecutorRev {
			reasons = append(reasons, IneligibleReason{
				Code: ReasonExecutorRevMismatch, EntryID: step.EntryID,
				Detail: fmt.Sprintf("step pins executor rev %d, indexed contract is rev %d", step.ExecutorRev, contract.Rev),
			})
			continue
		}
		for _, req := range contract.Requires {
			required[req.ID] = req
		}
		if _, dup := seenExec[contract.ID]; !dup {
			seenExec[contract.ID] = struct{}{}
			lock.Executors = append(lock.Executors, LockExecutor{
				ID: contract.ID, Rev: contract.Rev, ContentHash: contract.ContentHash,
				Requires: lockParams(contract.Requires), Produces: lockParams(contract.Produces),
			})
		}
	}
	for _, req := range required {
		// Resolve the pinned contract: a deprecated version stays resolvable
		// for an existing lock (C5 §1.4). The admission gate above already
		// rejects a deprecated/retired versioned edge when the projection is
		// present; this path keeps the pre-M4 catalog behavior.
		p, ok := lookupParameter(catalog, req)
		if !ok {
			if active, activeOK := catalog.Lookup(req.ID); activeOK && req.SchemaVersion > 0 {
				reasons = append(reasons, IneligibleReason{Code: ReasonSchemaMismatch, ParameterID: req.ID, Detail: fmt.Sprintf("executor requires schema %d, catalog has %d", req.SchemaVersion, active.SchemaVersion)})
			} else {
				reasons = append(reasons, IneligibleReason{Code: ReasonParameterMissing, ParameterID: req.ID, Detail: "parameter is not in the catalog"})
			}
			continue
		}
		lock.Parameters = append(lock.Parameters, LockParameter{
			ID: p.ID, SchemaVersion: p.SchemaVersion, Scope: p.Scope,
			EndpointKinds: append([]string(nil), p.EndpointKinds...), Freshness: p.Freshness,
			ContractDigest: paramcatalog.ContractDigest(p),
		})
		if p.Kind != paramcatalog.KindObserved {
			continue
		}
		selected, reason := selectReleaseProviders(p, req, providers)
		if reason.Code != "" {
			reasons = append(reasons, reason)
			continue
		}
		for _, provider := range selected {
			lock.Providers = append(lock.Providers, LockProvider{
				ParameterID: p.ID, ProviderRef: provider.ProviderRef,
				ContentHash: provider.ContentHash, SigningKeyID: provider.SigningKeyID,
				Trust: provider.Trust, EndpointKinds: append([]string(nil), provider.EndpointKinds...),
			})
		}
	}
	lock.Normalize()
	return lock, reasons
}

// selectReleaseProviders chooses the release-lock provider set. A
// platform-disjoint provider set is kept as a whole and narrowed per host by
// selectProvider; any other ambiguity fails closed.
func selectReleaseProviders(p paramcatalog.Parameter, req ParameterRequirement, providers []ProviderCandidate) ([]ProviderCandidate, IneligibleReason) {
	kinds := p.EndpointKinds
	if len(req.EndpointKinds) > 0 {
		kinds = req.EndpointKinds
	}
	var matching, incompatible, untrusted, notAdmitted, revoked []ProviderCandidate
	for _, provider := range providers {
		if provider.ParameterID != p.ID {
			continue
		}
		// A release lock must not pin a non-admitted edge (C5 §1.3/§1.4).
		switch provider.AdmissionState {
		case ProviderStateProposed:
			notAdmitted = append(notAdmitted, provider)
			continue
		case ProviderStateRevoked:
			revoked = append(revoked, provider)
			continue
		}
		if provider.Trust != "signed" && provider.Trust != "trusted" && provider.Trust != "lab" {
			untrusted = append(untrusted, provider)
			continue
		}
		if provider.ProviderRef == "" {
			untrusted = append(untrusted, provider)
			continue
		}
		if provider.ProbeKind != "" && !packmanifest.IsProbeKind(provider.ProbeKind) {
			incompatible = append(incompatible, provider)
			continue
		}
		if provider.Placement != "" && provider.Placement != PlacementHost {
			incompatible = append(incompatible, provider)
			continue
		}
		if len(provider.EndpointKinds) > 0 {
			matched := false
			for _, kind := range kinds {
				if contains(provider.EndpointKinds, kind) {
					matched = true
					break
				}
			}
			if !matched {
				incompatible = append(incompatible, provider)
				continue
			}
		}
		matching = append(matching, provider)
	}
	switch len(matching) {
	case 0:
		switch {
		case len(revoked) > 0:
			return nil, IneligibleReason{Code: ReasonProviderRevoked, ParameterID: p.ID, Detail: "provider edge is revoked (fail-closed)"}
		case len(notAdmitted) > 0:
			return nil, IneligibleReason{Code: ReasonProviderNotAdmitted, ParameterID: p.ID, Detail: "provider edge is not admitted (fail-closed)"}
		case len(untrusted) > 0:
			return nil, IneligibleReason{Code: ReasonProviderUntrusted, ParameterID: p.ID, Detail: "only untrusted/unpinned providers are available"}
		case len(incompatible) > 0:
			return nil, IneligibleReason{Code: ReasonProviderIncompatible, ParameterID: p.ID, Detail: "no provider matches the parameter endpoint kind/placement"}
		default:
			return nil, IneligibleReason{Code: ReasonNoProvider, ParameterID: p.ID, Detail: "no admitted provider for endpoint kind " + strings.Join(kinds, ",")}
		}
	case 1:
		return matching, IneligibleReason{}
	default:
		if !platformDisjoint(matching) {
			sort.Slice(matching, func(i, j int) bool { return matching[i].ProviderRef < matching[j].ProviderRef })
			return nil, IneligibleReason{Code: ReasonProviderAmbiguous, ParameterID: p.ID, Detail: fmt.Sprintf("multiple admitted providers: %s, %s", matching[0].ProviderRef, matching[1].ProviderRef)}
		}
		sort.Slice(matching, func(i, j int) bool { return matching[i].ProviderRef < matching[j].ProviderRef })
		return matching, IneligibleReason{}
	}
}

// platformDisjoint reports whether every provider declares a non-empty platform
// set and no two sets overlap. Such a set can be locked at release scope and
// narrowed per host.
func platformDisjoint(providers []ProviderCandidate) bool {
	for i := range providers {
		if len(providers[i].Platforms) == 0 {
			return false
		}
		for j := i + 1; j < len(providers); j++ {
			for _, platform := range providers[i].Platforms {
				if contains(providers[j].Platforms, platform) {
					return false
				}
			}
		}
	}
	return true
}

func selectEndpoint(p paramcatalog.Parameter, req ParameterRequirement, endpoints []Endpoint) (Endpoint, IneligibleReason) {
	kinds := p.EndpointKinds
	if len(req.EndpointKinds) > 0 {
		kinds = req.EndpointKinds
	}
	allowed := map[string]struct{}{}
	for _, kind := range kinds {
		allowed[kind] = struct{}{}
	}
	var matches []Endpoint
	for _, endpoint := range endpoints {
		if len(allowed) == 0 {
			matches = append(matches, endpoint)
			continue
		}
		if _, ok := allowed[endpoint.Kind]; ok {
			matches = append(matches, endpoint)
		}
	}
	switch len(matches) {
	case 0:
		return Endpoint{}, IneligibleReason{Code: ReasonEndpointMissing, ParameterID: p.ID, Detail: "no endpoint of kind " + strings.Join(kinds, ",")}
	case 1:
		return matches[0], IneligibleReason{}
	default:
		return Endpoint{}, IneligibleReason{Code: ReasonEndpointAmbiguous, ParameterID: p.ID, Detail: fmt.Sprintf("%d endpoints of kind %s; bind exactly one", len(matches), strings.Join(kinds, ","))}
	}
}

func selectProvider(p paramcatalog.Parameter, req ParameterRequirement, endpointID, endpointKind, hostPlatform string, providers []ProviderCandidate) (*ProviderCandidate, IneligibleReason) {
	var matching, incompatible, untrusted, notAdmitted, revoked []ProviderCandidate
	for _, provider := range providers {
		if provider.ParameterID != p.ID {
			continue
		}
		// A non-admitted edge is inert; a revoked edge fails closed (C5
		// §1.3). An empty state is an unprojected candidate and keeps the
		// pre-M4 behavior.
		switch provider.AdmissionState {
		case ProviderStateProposed:
			notAdmitted = append(notAdmitted, provider)
			continue
		case ProviderStateRevoked:
			revoked = append(revoked, provider)
			continue
		}
		if provider.Trust != "signed" && provider.Trust != "trusted" && provider.Trust != "lab" {
			untrusted = append(untrusted, provider)
			continue
		}
		if provider.ProviderRef == "" {
			untrusted = append(untrusted, provider)
			continue
		}
		if provider.ProbeKind != "" && !packmanifest.IsProbeKind(provider.ProbeKind) {
			incompatible = append(incompatible, provider)
			continue
		}
		if provider.Placement != "" && provider.Placement != PlacementHost {
			incompatible = append(incompatible, provider)
			continue
		}
		if !platformCompatible(provider, hostPlatform) {
			incompatible = append(incompatible, provider)
			continue
		}
		if !endpointCompatible(provider, endpointKind) {
			incompatible = append(incompatible, provider)
			continue
		}
		matching = append(matching, provider)
	}
	switch len(matching) {
	case 0:
		switch {
		case len(revoked) > 0:
			return nil, IneligibleReason{Code: ReasonProviderRevoked, ParameterID: p.ID, Detail: "provider edge is revoked (fail-closed)"}
		case len(notAdmitted) > 0:
			return nil, IneligibleReason{Code: ReasonProviderNotAdmitted, ParameterID: p.ID, Detail: "provider edge is not admitted (fail-closed)"}
		case len(untrusted) > 0:
			return nil, IneligibleReason{Code: ReasonProviderUntrusted, ParameterID: p.ID, Detail: "only untrusted/unpinned providers are available"}
		case len(incompatible) > 0:
			return nil, IneligibleReason{Code: ReasonProviderIncompatible, ParameterID: p.ID, Detail: "no provider matches the endpoint kind/placement"}
		default:
			return nil, IneligibleReason{Code: ReasonNoProvider, ParameterID: p.ID, Detail: "no admitted provider for endpoint kind " + strings.Join(p.EndpointKinds, ",")}
		}
	case 1:
		selected := matching[0]
		return &selected, IneligibleReason{}
	default:
		sort.Slice(matching, func(i, j int) bool { return matching[i].ProviderRef < matching[j].ProviderRef })
		return nil, IneligibleReason{Code: ReasonProviderAmbiguous, ParameterID: p.ID, Detail: fmt.Sprintf("multiple admitted providers: %s, %s", matching[0].ProviderRef, matching[1].ProviderRef)}
	}
}

func endpointCompatible(provider ProviderCandidate, endpointKind string) bool {
	if endpointKind == "" {
		return len(provider.EndpointKinds) == 0
	}
	return len(provider.EndpointKinds) > 0 && contains(provider.EndpointKinds, endpointKind)
}

// platformCompatible fails closed when a provider is platform-restricted and
// the host has not reported a matching platform.
func platformCompatible(provider ProviderCandidate, hostPlatform string) bool {
	if len(provider.Platforms) == 0 {
		return true
	}
	if strings.TrimSpace(hostPlatform) == "" {
		return false
	}
	return contains(provider.Platforms, hostPlatform)
}

func lockParams(reqs []ParameterRequirement) []LockParameter {
	out := make([]LockParameter, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, LockParameter{ID: req.ID, SchemaVersion: req.SchemaVersion, EndpointKinds: append([]string(nil), req.EndpointKinds...)})
	}
	return out
}

func endpointBindings(endpoints []Endpoint) []HostEndpointBinding {
	out := make([]HostEndpointBinding, 0, len(endpoints))
	for _, endpoint := range endpoints {
		out = append(out, HostEndpointBinding(endpoint))
	}
	return out
}

// lookupParameter resolves a requirement to its exact contract. A versioned
// requirement uses LookupVersion so a deprecated pinned version still resolves
// for an existing lock (C5 §1.4); an unversioned requirement keeps the active
// lookup. The admission projection is applied before this call.
func lookupParameter(catalog *paramcatalog.Catalog, req ParameterRequirement) (paramcatalog.Parameter, bool) {
	if catalog == nil {
		return paramcatalog.Parameter{}, false
	}
	if req.SchemaVersion > 0 {
		return catalog.LookupVersion(req.ID, req.SchemaVersion)
	}
	return catalog.Lookup(req.ID)
}

func lookupDimension(dims map[string]any, id string) (any, bool) {
	if dims == nil {
		return nil, false
	}
	if v, ok := dims[id]; ok {
		return v, true
	}
	// Legacy alias for sql.shared is sql.
	if id == "sql.shared" {
		if v, ok := dims["sql"]; ok {
			return v, true
		}
	}
	return nil, false
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
