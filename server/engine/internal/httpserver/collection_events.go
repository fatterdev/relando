package httpserver

// Collection transition events (D11 follow-up, 2026-11-18).
//
// The collection digest is informational: planDigest and supplyLockDigest still
// gate execution (P14 unchanged), and an event never gates or advances a plan.
// The per-host /due path is the only writer: it compares the freshly computed
// projection digest with the persisted one (read in the same LoadHostDueInputs
// statement) and, on a change, writes the new row and one audit event in a
// single transaction. The digest hashes requirement identity/provider/reason/
// blocks, not the display-only detail or the vocabulary version, so a stale
// relative-age tick or an Engine vocabulary/build bump is not a transition. The
// fleet pass and GET /parameters never call this code, so a read model can
// never emit host events.
//
// Steady state costs zero database work: when the digest is unchanged (or a
// ready host has never had a row) the hook returns before touching the pool.
// The store's CAS is the race guard for duplicate and concurrent /due calls.
//
// rm.host_collection_state is optional at runtime: LoadHostDueInputs degrades
// to no transition detection when the table is missing (SQLSTATE 42P01) and
// reports the degradation so the metric below counts it. The audit surface
// must never take /due down.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

const (
	// metricCollectionTransitions counts audit events actually written, labeled
	// by the new collection state.
	metricCollectionTransitions = "relando_engine_collection_transitions_total"
	// metricCollectionTransitionErrors counts transition-write failures. A
	// failure never fails /due: collection is informational and converges on the
	// next Agent tick.
	metricCollectionTransitionErrors = "relando_engine_collection_transition_errors_total"
	// metricCollectionStateMissing counts /due and /parameters reads that
	// degraded because rm.host_collection_state is missing (42P01).
	metricCollectionStateMissing = "relando_engine_collection_state_missing_total"

	// Payload caps (A6). The requirement count is always the full count; the
	// emitted array, each detail and each block list are bounded so an event can
	// never become a secret/PII dump or flood the audit surface.
	collectionPayloadRequirementCap = 20
	collectionPayloadDetailCap      = 256
	collectionPayloadBlocksCap      = 10
	collectionPayloadBytesCap       = 8 << 10

	// collectionTransitionLogWindow suppresses repeated failure logs for one
	// host. The metric still counts every failure.
	collectionTransitionLogWindow = time.Minute
	// collectionTransitionLogHostsCap bounds the per-host gate map at fleet
	// scale; expired entries are pruned first and the oldest entry is dropped
	// when every host is inside the window.
	collectionTransitionLogHostsCap = 4096
)

// collectionTransitionLog is the per-host failure-log gate. A broken optional
// table or a persistent write failure must not flood the Engine log at fleet
// scale; one line per host per window is enough to investigate. The map is
// bounded by collectionTransitionLogHostsCap.
type collectionTransitionLog struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (g *collectionTransitionLog) shouldLog(hostID string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.last == nil {
		g.last = make(map[string]time.Time)
	}
	if last, ok := g.last[hostID]; ok && now.Sub(last) < collectionTransitionLogWindow {
		return false
	}
	if len(g.last) >= collectionTransitionLogHostsCap {
		oldestID := ""
		var oldestAt time.Time
		for id, at := range g.last {
			if now.Sub(at) >= collectionTransitionLogWindow {
				delete(g.last, id)
				continue
			}
			if oldestID == "" || at.Before(oldestAt) {
				oldestAt, oldestID = at, id
			}
		}
		if len(g.last) >= collectionTransitionLogHostsCap && oldestID != "" {
			// A dropped host may log once more on its next failure; that is
			// preferable to an unbounded map.
			delete(g.last, oldestID)
		}
	}
	g.last[hostID] = now
	return true
}

// collectionTransitionPayload is the audit payload of one collection-digest
// transition. It deliberately carries no observation values and no secret
// material: requirements are the capped, already-redacted projection.
type collectionTransitionPayload struct {
	// PreviousState is absent on the first event (there is no previous state).
	PreviousState    string                         `json:"previousState,omitempty"`
	PreviousDigest   string                         `json:"previousDigest"`
	State            string                         `json:"state"`
	Digest           string                         `json:"digest"`
	ReleaseID        string                         `json:"releaseId"`
	RequirementCount int                            `json:"requirementCount"`
	Requirements     []collectionRequirementSummary `json:"requirements"`
	Truncated        bool                           `json:"truncated"`
	Trigger          string                         `json:"trigger"`
}

// collectionRequirementSummary is both the payload requirement shape and the
// shape persisted in rm.host_collection_state.requirements.
type collectionRequirementSummary struct {
	ParameterID string   `json:"parameterId"`
	EndpointID  string   `json:"endpointId,omitempty"`
	ProviderRef string   `json:"providerRef"`
	Reason      string   `json:"reason"`
	Detail      string   `json:"detail,omitempty"`
	Blocks      []string `json:"blocks,omitempty"`
}

// recordCollectionTransition emits at most one audit event for one /due call.
// It is a no-op in steady state (same digest) and for a host that has always
// been ready (first-event rule: no row, no event). Failures are counted on
// every occurrence and logged at most once per host per minute; they are never
// returned, because /due availability must not depend on the audit write.
func (s *Server) recordCollectionTransition(ctx context.Context, hostID string, due store.HostDueInputs, collection supply.CollectionState, releaseID string) {
	if s == nil || s.DB == nil || hostID == "" {
		return
	}
	if due.CollectionStateDegraded {
		// The optional rm.host_collection_state table is absent; transition
		// detection is disabled. The read path already counted
		// relando_engine_collection_state_missing_total, so the writer must not
		// touch the pool (an INSERT would fail with 42P01 every tick).
		return
	}
	prev := due.CollectionSnapshot()
	if !prev.HasRow && collection.State != supply.CollectionCollecting {
		// A host that has never been collecting produces no row and no event:
		// this avoids an O(H) burst of "ready" events at registration and keeps
		// steady ready hosts at zero writes.
		return
	}
	if prev.HasRow && prev.Digest == collection.Digest {
		// Steady collecting and steady ready: zero database work. The digest
		// excludes the display-only detail, so a relative-age tick is not a
		// transition.
		return
	}
	trigger := collectionTransitionTrigger(prev, collection, releaseID)
	if trigger == "" {
		// Defensive: the digest guard above already handled the no-transition
		// case, including a release-only change with an identical digest.
		return
	}
	payload, requirements, err := buildCollectionTransitionPayload(prev, collection, releaseID, trigger)
	if err != nil {
		s.noteCollectionTransitionError(hostID, err)
		return
	}
	wrote, err := s.DB.RecordCollectionTransition(ctx, hostID, prev, store.CollectionSnapshot{
		Digest:       collection.Digest,
		State:        collection.State,
		ReleaseID:    releaseID,
		Requirements: requirements,
	}, payload)
	if err != nil {
		s.noteCollectionTransitionError(hostID, err)
		return
	}
	if wrote && s.Metrics != nil {
		s.Metrics.IncLabel(metricCollectionTransitions, map[string]string{"state": collection.State})
	}
}

func (s *Server) noteCollectionTransitionError(hostID string, err error) {
	if s.Metrics != nil {
		s.Metrics.Inc(metricCollectionTransitionErrors)
	}
	if s.collectionLog.shouldLog(hostID, time.Now()) {
		log.Printf("host collection transition %s: %v", hostID, err)
	}
}

// noteCollectionStateMissing counts a degraded read caused by a missing
// rm.host_collection_state (the store logs the condition once per process).
func (s *Server) noteCollectionStateMissing(due store.HostDueInputs) {
	if !due.CollectionStateDegraded || s.Metrics == nil {
		return
	}
	s.Metrics.Inc(metricCollectionStateMissing)
}

// collectionTransitionTrigger classifies a digest change. The trigger is a
// classification hint for operators, not a protocol field: the digest is
// authoritative, and the precedence is deterministic and tested.
//
// Precedence: initial (no previous row) → release (release id changed) →
// provider (same requirement id, different providerRef) → plan (new requirement
// ids or newly blocked entries appear, none removed) → observation
// (requirements removed, reason change, or collecting→ready) → digest.
//
// The function returns "" when the digest did not change: no event may be
// emitted. A release-only change (same digest, different release) is therefore
// not a transition; the caller's digest guard would also skip it.
//
// The persisted previous summary is capped at 20 requirements, so the final
// "digest" fallback is reachable only when the changed requirement fell outside
// that cap; otherwise the digest hashes exactly the fields compared above (plus
// the host id, fixed per host).
func collectionTransitionTrigger(prev store.CollectionSnapshot, next supply.CollectionState, releaseID string) string {
	if !prev.HasRow {
		return "initial"
	}
	if prev.Digest == next.Digest {
		return ""
	}
	if prev.ReleaseID != releaseID {
		return "release"
	}
	prevByID := collectionSummariesByID(decodeCollectionSummaries(prev.Requirements))
	nextByID := collectionSummariesByID(summarizeCollectionRequirements(next.Requirements))
	providerChanged := false
	for id, prevReq := range prevByID {
		if nextReq, ok := nextByID[id]; ok && nextReq.ProviderRef != prevReq.ProviderRef {
			providerChanged = true
			break
		}
	}
	if providerChanged {
		return "provider"
	}
	added, removed, reasonChanged, blocksChanged := false, false, false, false
	for id, nextReq := range nextByID {
		prevReq, ok := prevByID[id]
		if !ok {
			added = true
			continue
		}
		if nextReq.Reason != prevReq.Reason {
			reasonChanged = true
		}
		if !sameStringSet(prevReq.Blocks, nextReq.Blocks) {
			blocksChanged = true
		}
	}
	for id := range prevByID {
		if _, ok := nextByID[id]; !ok {
			removed = true
			break
		}
	}
	if !removed && (added || blocksChanged) {
		return "plan"
	}
	if removed || reasonChanged || next.State == supply.CollectionReady {
		return "observation"
	}
	return "digest"
}

// sameStringSet compares two block lists as sets (both are normalized/sorted
// by the projection, but the comparison must not depend on that).
func sameStringSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]struct{}, len(a))
	for _, item := range a {
		seen[item] = struct{}{}
	}
	for _, item := range b {
		if _, ok := seen[item]; !ok {
			return false
		}
	}
	return true
}

// buildCollectionTransitionPayload caps and marshals the audit payload and the
// requirement summary persisted beside the digest. The persisted summary is the
// emitted one, so the row can never hold more than the audit surface.
func buildCollectionTransitionPayload(prev store.CollectionSnapshot, next supply.CollectionState, releaseID, trigger string) (json.RawMessage, json.RawMessage, error) {
	if next.Digest == "" {
		return nil, nil, fmt.Errorf("collection projection has no digest")
	}
	requirements, truncated := capCollectionRequirements(next.Requirements)
	payload := collectionTransitionPayload{
		PreviousState:    prev.State,
		PreviousDigest:   prev.Digest,
		State:            next.State,
		Digest:           next.Digest,
		ReleaseID:        releaseID,
		RequirementCount: len(next.Requirements),
		Requirements:     requirements,
		Truncated:        truncated,
		Trigger:          trigger,
	}
	for {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, err
		}
		if len(raw) <= collectionPayloadBytesCap {
			summary, err := json.Marshal(payload.Requirements)
			if err != nil {
				return nil, nil, err
			}
			return raw, summary, nil
		}
		if len(payload.Requirements) == 0 {
			return nil, nil, fmt.Errorf("collection transition payload exceeds %d bytes", collectionPayloadBytesCap)
		}
		// Defensive total-size guard: halve the array until it fits. The count
		// stays the full requirement count and truncated reports the drop.
		payload.Requirements = payload.Requirements[:len(payload.Requirements)/2]
		payload.Truncated = true
	}
}

// capCollectionRequirements applies the per-field caps (20 requirements, 256
// chars of detail, 10 blocks) and reports whether anything was dropped.
func capCollectionRequirements(requirements []supply.CollectionRequirement) ([]collectionRequirementSummary, bool) {
	truncated := len(requirements) > collectionPayloadRequirementCap
	limit := len(requirements)
	if limit > collectionPayloadRequirementCap {
		limit = collectionPayloadRequirementCap
	}
	out := make([]collectionRequirementSummary, 0, limit)
	for _, requirement := range requirements[:limit] {
		detail, cut := capCollectionDetail(requirement.Detail)
		if cut {
			truncated = true
		}
		blocks := requirement.Blocks
		if len(blocks) > collectionPayloadBlocksCap {
			blocks = blocks[:collectionPayloadBlocksCap]
			truncated = true
		}
		out = append(out, collectionRequirementSummary{
			ParameterID: requirement.ParameterID,
			EndpointID:  requirement.EndpointID,
			ProviderRef: requirement.ProviderRef,
			Reason:      requirement.Reason,
			Detail:      detail,
			Blocks:      append([]string(nil), blocks...),
		})
	}
	return out, truncated
}

// capCollectionDetail bounds one detail at 256 characters including the
// ellipsis. Details are already whitespace-collapsed and Agent-redacted
// (supply.CollectionDetail), so this is a size cap, not a redaction step.
func capCollectionDetail(detail string) (string, bool) {
	if len(detail) <= collectionPayloadDetailCap {
		return detail, false
	}
	runes := []rune(detail)
	if len(runes) <= collectionPayloadDetailCap {
		return detail, false
	}
	return string(runes[:collectionPayloadDetailCap-3]) + "...", true
}

// summarizeCollectionRequirements maps a normalized projection into the payload
// shape without caps; callers that emit it must use capCollectionRequirements.
func summarizeCollectionRequirements(requirements []supply.CollectionRequirement) []collectionRequirementSummary {
	out := make([]collectionRequirementSummary, 0, len(requirements))
	for _, requirement := range requirements {
		out = append(out, collectionRequirementSummary{
			ParameterID: requirement.ParameterID,
			EndpointID:  requirement.EndpointID,
			ProviderRef: requirement.ProviderRef,
			Reason:      requirement.Reason,
			Detail:      requirement.Detail,
			Blocks:      requirement.Blocks,
		})
	}
	return out
}

func decodeCollectionSummaries(raw json.RawMessage) []collectionRequirementSummary {
	if len(raw) == 0 {
		return nil
	}
	var out []collectionRequirementSummary
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func collectionSummariesByID(summaries []collectionRequirementSummary) map[string]collectionRequirementSummary {
	out := make(map[string]collectionRequirementSummary, len(summaries))
	for _, summary := range summaries {
		out[supply.RequirementID(summary.ParameterID, summary.EndpointID)] = summary
	}
	return out
}
