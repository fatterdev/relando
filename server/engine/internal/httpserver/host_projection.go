package httpserver

// Host projection writer (O3).
//
// The Fleet projection is the durable source of `stateSince` and of the
// transition ledger behind release flow. It is written only on the two
// authenticated per-host paths the contract allows:
//
//   - GET /hosts/{hostId}/due, after the plan's install jobs are synchronized;
//   - PUT /hosts/{hostId}/state, after the ObservedState upsert.
//
// The fleet pass, /fleet, /fleet/stream, /parameters and the read-only
// `?release=` drill-down never call this code (I4).
//
// The writer is not a classifier. It computes the state with the exact
// fleetRowState used by FleetView and hands that vocabulary to
// store.RecordHostProjection, which decides whether a row update and/or a
// transition is due. A projection failure is counted and logged, never
// returned: /due availability and state reporting must not depend on an
// additive telemetry table (the collection-transition precedent).
//
// Write budget: the writer performs no database read or write for an unchanged
// projection on the /due path (the hint statement already returned the current
// row, and the writer compares it before calling the store); when it is called,
// the store's advisory-lock transaction reads the current row and returns
// without a write. A reason/plan-digest/release re-attribution updates the
// current row without a transition; only a state change appends one transition
// row. The report path additionally reads the per-host plan, which is the same
// cached fleet pass the Agent's next /due would build/read, so a cold cache is
// paid once rather than twice.

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

const (
	// metricHostProjectionTransitions counts state changes actually appended to
	// the ledger, labeled by the new Fleet state.
	metricHostProjectionTransitions = "relando_engine_host_projection_transitions_total"
	// metricHostProjectionErrors counts projection read/write failures,
	// including the additive hint read that supplies them. A failure is
	// fail-open by contract: the next per-host path retries.
	metricHostProjectionErrors = "relando_engine_host_projection_errors_total"
)

// hostProjectionObservation is one per-host projection read model. State is the
// raw ObservedState document; Plan is the matcher-only plan (the same plan the
// Fleet pass classifies), not the supply-filtered /due response plan.
type hostProjectionObservation struct {
	HostID          string
	State           json.RawMessage
	Plan            matcher.PlanResult
	Collection      supply.CollectionState
	Jobs            []map[string]any
	ConfirmedDigest string
	Campaign        []string
	// ReleaseEntryIDs is the selected release's campaign before admission. A
	// policy gate can empty Plan; a terminal failure in the release stays
	// visible as the Fleet `failed` state.
	ReleaseEntryIDs []string
	ReleaseID       string
	PolicyReason    string
	Source          string
}

// hostProjectionResult carries the values the O7 notification transition reuses
// from the O3 projection: the projected state and the terminal job summary are
// already computed here, so the notification hook does not read them twice.
// OK is false when the projection could not be computed (a read/write failure or
// a disabled writer); the caller then skips notifications for this observation.
type hostProjectionResult struct {
	State        string
	Reason       string
	Terminal     store.TerminalJobSummary
	HasTerminal  bool
	Transitioned bool
	OK           bool
}

// recordHostProjection persists one observation. It reads the latest terminal
// install job because the Fleet `failed` state depends on it, then delegates
// the state decision to fleetRowState and the write decision to the store.
//
// hints is the C6c follow-up read of the same per-host rows (one statement).
// When it is loaded it supplies the terminal job and the current projection, so
// a steady observation performs neither the terminal-job query nor a
// RecordHostProjection round trip. The skip is taken only when every compared
// field equals the persisted row, which is exactly the condition under which
// RecordHostProjection writes nothing (unchanged, or a stale observation older
// than the last write). A differing projection always calls the store, which
// keeps the stale-write guard, the advisory lock and the transition append.
func (s *Server) recordHostProjection(ctx context.Context, obs hostProjectionObservation, hints store.HostDueHints) hostProjectionResult {
	if s == nil || s.DB == nil || obs.HostID == "" {
		return hostProjectionResult{}
	}
	var (
		term    store.TerminalJobSummary
		hasTerm bool
	)
	if hints.Loaded {
		if hints.TerminalJob != nil {
			term, hasTerm = *hints.TerminalJob, true
		}
	} else {
		var err error
		term, hasTerm, err = s.DB.LatestTerminalJob(ctx, obs.HostID)
		if err != nil {
			s.noteHostProjectionError(obs.HostID, obs.Source, err)
			return hostProjectionResult{}
		}
	}
	state, reason := fleetRowState(
		store.HostSnapshotRow{HostID: obs.HostID, State: obs.State},
		obs.Plan, obs.Collection, obs.Jobs, term, hasTerm,
		obs.ConfirmedDigest, obs.Campaign, obs.ReleaseEntryIDs,
	)
	if hints.Loaded && projectionUnchanged(hints.Projection, obs, state, reason) {
		// The persisted projection already carries this observation, so the
		// store would return without a write (and without a transition). The
		// transition counter stays untouched for the same reason.
		return hostProjectionResult{
			State: state, Reason: reason, Terminal: term, HasTerminal: hasTerm, OK: true,
		}
	}
	transitioned, err := s.DB.RecordHostProjection(ctx, store.HostProjectionInput{
		HostID:     obs.HostID,
		ReleaseID:  obs.ReleaseID,
		State:      state,
		Reason:     reason,
		PlanDigest: obs.Plan.PlanDigest,
		Source:     obs.Source,
		At:         time.Now().UTC(),
	})
	if err != nil {
		s.noteHostProjectionError(obs.HostID, obs.Source, err)
		return hostProjectionResult{State: state, Reason: reason, Terminal: term, HasTerminal: hasTerm}
	}
	if transitioned && s.Metrics != nil {
		s.Metrics.IncLabel(metricHostProjectionTransitions, map[string]string{"state": state})
	}
	return hostProjectionResult{
		State: state, Reason: reason, Terminal: term, HasTerminal: hasTerm,
		Transitioned: transitioned, OK: true,
	}
}

// projectionUnchanged reports whether the persisted projection hint already
// carries the observation, field for field. It mirrors the comparison
// RecordHostProjection makes under its advisory lock: when state, release,
// reason and plan digest all match, the store writes nothing (unchanged) and
// also appends no transition. A nil hint (no row yet) never matches.
//
// The hint is a point-in-time read. A concurrent writer that moved the row
// between the hint read and this comparison is not observed here, but the
// skipped write could only have restated the same values: the next per-host
// observation reads the newer row and reconciles it through the store.
func projectionUnchanged(hint *store.HostProjectionHint, obs hostProjectionObservation, state, reason string) bool {
	if hint == nil {
		return false
	}
	return hint.State == state &&
		hint.ReleaseID == obs.ReleaseID &&
		hint.Reason == reason &&
		hint.PlanDigest == obs.Plan.PlanDigest
}

// recordHostReportProjection projects a host after PUT /hosts/{id}/state.
//
// The report path has no plan in hand. The correct projection is still the
// FleetView state, so this reads the same per-host read model /due uses: the
// one-statement host inputs, the cached fleet pass, and the host's jobs. The
// plan is the matcher-only plan (identical to the Fleet pass), and the
// collection phase is the last persisted projection (collection is read-only
// and informational; the next /due recomputes it). Recomputing the full supply
// resolution here would duplicate /due work on every Agent report for a field
// that never gates execution (P14 unchanged).
//
// Bounded: one host read, the shared cached fleet pass, active jobs and one
// O3/O7 hint statement (terminal job, projection, attention and open intents).
// A cold fleet cache is the same build the Agent's next /due would trigger, so
// it is not duplicated work. Any failure is counted and logged, and the report
// still returns 204.
func (s *Server) recordHostReportProjection(ctx context.Context, hostID string) {
	if s == nil || s.DB == nil || hostID == "" {
		return
	}
	due, err := s.DB.LoadHostDueInputs(ctx, hostID)
	if err != nil {
		s.noteHostProjectionError(hostID, store.HostProjectionSourceReport, err)
		return
	}
	// A report must not publish a fleet pass: a pass built while other hosts
	// are still registering omits them from /fleet until the TTL (and a direct
	// DB seed in a test cannot invalidate it). Peek at an existing pass when
	// there is one; otherwise build the read model locally without publishing
	// it, so the report projection is complete and the cache stays untouched.
	snap := s.fleetSnapshotPeek()
	if snap == nil {
		var err error
		snap, err = s.buildFleetSnapshot(ctx, nil)
		if err != nil {
			s.noteHostProjectionError(hostID, store.HostProjectionSourceReport, err)
			return
		}
	}
	in, err := s.hostPlanInputsForDue(ctx, hostID, due, snap, nil)
	if err != nil {
		s.noteHostProjectionError(hostID, store.HostProjectionSourceReport, err)
		return
	}
	jobs, err := s.DB.ListInstallJobs(ctx, hostID)
	if err != nil {
		s.noteHostProjectionError(hostID, store.HostProjectionSourceReport, err)
		return
	}
	// The report path is not the hot /due path, but it observes the same rows:
	// one hint statement replaces the terminal-job, projection, attention and
	// open-intent reads. A hint failure degrades to those readers.
	hints, hintErr := s.DB.LoadHostDueHints(ctx, hostID)
	if hintErr != nil {
		s.noteHostProjectionError(hostID, store.HostProjectionSourceReport, hintErr)
		hints = store.HostDueHints{}
	}
	proj := s.recordHostProjection(ctx, hostProjectionObservation{
		HostID:          hostID,
		State:           due.State,
		Plan:            in.plan,
		Collection:      supply.CollectionState{State: due.CollectionState},
		Jobs:            jobs,
		ConfirmedDigest: due.ConfirmedPlanDigest,
		Campaign:        in.campaign,
		ReleaseEntryIDs: in.releaseEntryIDs,
		ReleaseID:       in.releaseID,
		PolicyReason:    in.policyReason,
		Source:          store.HostProjectionSourceReport,
	}, hints)
	if !proj.OK {
		return
	}
	// O7: a report is a per-host observation, so it may transition a host into
	// attention. The report itself refreshed last_seen_at, so liveness is
	// derived from the report time (never a false `silent` right after a
	// report).
	now := time.Now().UTC()
	s.recordHostNotifications(ctx, hostNotificationInput{
		HostID:           hostID,
		State:            proj.State,
		Plan:             in.plan,
		Collection:       supply.CollectionState{State: due.CollectionState},
		Jobs:             jobs,
		Terminal:         proj.Terminal,
		HasTerminal:      proj.HasTerminal,
		ConfirmedDigest:  due.ConfirmedPlanDigest,
		Campaign:         in.campaign,
		ReleaseEntryIDs:  in.releaseEntryIDs,
		PolicyReason:     in.policyReason,
		Health:           snap.hostHealth(hostID),
		LastSeenAt:       &now,
		PrevAttention:    hints.Attention,
		HasPrevAttention: hints.Loaded,
		OpenActions:      s.hostOpenActions(ctx, hostID, hints),
		Now:              now,
	})
}

// noteHostProjectionError counts every failure and logs at most once per host
// per minute so a missing optional table or a persistent write failure cannot
// flood the Engine log at fleet scale.
func (s *Server) noteHostProjectionError(hostID, source string, err error) {
	if s.Metrics != nil {
		s.Metrics.IncLabel(metricHostProjectionErrors, map[string]string{"source": source})
	}
	if s.projectionLog.shouldLog(hostID, time.Now()) {
		log.Printf("host projection %s (%s): %v", hostID, source, err)
	}
}
