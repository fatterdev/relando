package httpserver

// O2 next action and attention projection (fleet operations contract §5).
//
// The projection is per request, never part of the cached fleet pass: job
// state, open intents and health change without a control-plane mutation. The
// fleet pass itself stays read-only (I4). The pure nextaction-v1 package owns
// the codes, priorities, attention order and the fail-closed rules; this file
// only maps the Fleet read model to explicit facts. Every decision fact is
// known or explicitly unknown: a value the Engine cannot derive is passed as
// nextaction.Unknown, never guessed.

import (
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/nextaction"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

// nextActionInput is the per-host Fleet read model the next-action projection
// consumes. fleetSnapshot assembles it from the same values it renders in the
// row, so the action can never disagree with the row's state and flags.
type nextActionInput struct {
	state           string
	stateReason     string
	plan            matcher.PlanResult
	campaign        []string
	collection      supply.CollectionState
	policyReason    string
	liveness        string
	stale           bool
	jobStuck        bool
	progressStuck   bool
	actionStuck     bool
	terminal        store.TerminalJobSummary
	hasTerminal     bool
	releaseEntryIDs []string
	confirmedDigest string
	activeJobs      []map[string]any
	openActions     []store.OperatorAction
	lastSeenAt      *time.Time
	// stateSince is the O3 durable projection's `since` when it describes this
	// row (same state and release); the zero time means no projection, and the
	// core §5.4 fallback chain applies.
	stateSince time.Time
	now        time.Time
}

// projectNextAction maps the Fleet read model to nextaction-v1 facts and
// projects the operator's next action. The facts mirror the row exactly:
// State/StateReason come from fleetRowState, the stuck flags and liveness from
// the O5 projection, the terminal job from BulkFleetJobs and the open intent
// from BulkOpenOperatorActions.
func projectNextAction(in nextActionInput) nextaction.Projection {
	planConfirmed := planIsConfirmed(in.plan, in.confirmedDigest)
	facts := nextaction.Facts{
		State:                       nextaction.Known(in.state),
		StateReason:                 in.stateReason,
		PlanNeedsConfirm:            nextaction.Known(in.plan.PlanNeedsConfirm),
		PlanConfirmed:               nextaction.Known(planConfirmed),
		CollectionState:             knownCollectionState(in.collection.State),
		IneligibleBlocking:          nextaction.Known(ineligibleBlocking(in.plan, in.campaign, in.collection.Entries)),
		PolicyReason:                nextaction.Known(in.policyReason),
		Liveness:                    nextaction.Known(in.liveness),
		Stale:                       nextaction.Known(in.stale),
		JobStuck:                    nextaction.Known(in.jobStuck),
		ProgressStuck:               nextaction.Known(in.progressStuck),
		ActionStuck:                 nextaction.Known(in.actionStuck),
		LatestJobFailed:             nextaction.Known(latestJobFailedInPlan(in.terminal, in.hasTerminal, in.plan, in.releaseEntryIDs)),
		ActiveJob:                   nextaction.Known(len(in.activeJobs) > 0),
		ConfirmedPlanWaitingOnAgent: nextaction.Known(planConfirmed && len(in.plan.Steps) > 0),
		OpenAction:                  nextaction.Known(len(in.openActions) > 0),
		// StateSince is O3's durable state entry time. The caller passes it only
		// when the projection describes this exact row (same state and release);
		// otherwise the zero time lets nextaction-v1 apply the spec §5.4 chain:
		// oldest non-terminal job updatedAt, then lastSeenAt, then Now.
		StateSince:         in.stateSince,
		OldestJobUpdatedAt: oldestActiveJobAt(in.activeJobs),
		LastSeenAt:         lastSeenTime(in.lastSeenAt),
		Now:                in.now,
	}
	return nextaction.Project(facts)
}

// planIsConfirmed reports whether the host's current plan digest is confirmed.
// The empty digest is never confirmed: an empty plan has no steps to run. This
// is the same predicate fleetRowState uses for the queued state.
func planIsConfirmed(plan matcher.PlanResult, confirmedDigest string) bool {
	return plan.PlanDigest != "" && confirmedDigest == plan.PlanDigest
}

// knownCollectionState normalizes the collection projection for the fact. The
// fleet pass always projects `collecting` or `ready`; anything else (a snapshot
// built before the projection existed) is unknown, never `ready`.
func knownCollectionState(state string) nextaction.Fact[string] {
	switch state {
	case supply.CollectionCollecting, supply.CollectionReady:
		return nextaction.Known(state)
	default:
		return nextaction.Unknown[string]()
	}
}

// ineligibleBlocking reports whether the plan has an ineligible reason that
// blocks the host's eligibility (spec §5.2 fix-eligibility). It does not treat
// every ineligible note as blocking:
//
//   - a `release policy:` note is a policy limit (review-policy), not an
//     eligibility failure;
//   - an ineligible note for an entry the collection phase is still reading
//     (a collecting entry) is never an eligibility failure: collecting entries
//     are removed from ineligible by design (P16/D11) and are not executable;
//   - an `unknown dimension` note for an entry outside the host's campaign is
//     informational (the catalog carries an unrelated entry the host cannot
//     evaluate); the Fleet reason already names it, but it is not an operator
//     eligibility action.
//
// Everything else is blocking: a plan-level reason (unmet release predicate,
// matcher error), any note for a campaign entry, and any `requires` failure.
// The classification is fail-closed: an unrecognized reason shape is blocking.
func ineligibleBlocking(plan matcher.PlanResult, campaign []string, collecting []supply.CollectionEntry) bool {
	if len(plan.Ineligible) == 0 {
		return false
	}
	inCampaign := make(map[string]struct{}, len(campaign))
	for _, entryID := range campaign {
		inCampaign[entryID] = struct{}{}
	}
	collectingEntries := make(map[string]struct{}, len(collecting))
	for _, entry := range collecting {
		collectingEntries[entry.EntryID] = struct{}{}
	}
	for _, item := range plan.Ineligible {
		if strings.HasPrefix(item.Reason, "release policy: ") {
			continue
		}
		if item.EntryID == "" {
			return true
		}
		if _, ok := collectingEntries[item.EntryID]; ok {
			continue
		}
		if _, ok := inCampaign[item.EntryID]; ok {
			return true
		}
		if strings.HasPrefix(item.Reason, "requires") {
			return true
		}
		if !strings.HasPrefix(item.Reason, "unknown dimension ") {
			// Fail closed: an unrecognized ineligible reason is a blocker.
			return true
		}
	}
	return false
}

// latestJobFailedInPlan is the qualified spec §5.2 review-failure condition:
// the latest terminal InstallJob failed for an entry that is still in the
// plan. A terminal job without an entry id is treated as still pending, the
// same qualification fleetRowState uses for the `failed` state.
func latestJobFailedInPlan(term store.TerminalJobSummary, hasTerminal bool, plan matcher.PlanResult, releaseEntryIDs ...[]string) bool {
	if !hasTerminal || term.State != "failed" {
		return false
	}
	if term.EntryID == "" {
		return true
	}
	for _, step := range plan.Steps {
		if step.ID == term.EntryID {
			return true
		}
	}
	// A policy gate can empty the executable plan while the failed entry is
	// still part of the selected release (O4 admission). Keep the failure
	// visible so the row and the next-action projection agree.
	for _, ids := range releaseEntryIDs {
		for _, id := range ids {
			if id == term.EntryID {
				return true
			}
		}
	}
	return false
}

// lastSeenTime dereferences the optional last-seen timestamp.
func lastSeenTime(at *time.Time) time.Time {
	if at == nil || at.IsZero() {
		return time.Time{}
	}
	return at.UTC()
}
