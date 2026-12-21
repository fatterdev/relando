package scenario

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/fatterdev/relando/server/demo/internal/engine"
)

// Health is the service/Engine readiness projection.
type Health struct {
	OK         bool      `json:"ok"`
	Ready      bool      `json:"ready"`
	SetupError string    `json:"setupError,omitempty"`
	Engine     bool      `json:"engine"`
	CycleID    string    `json:"cycleId,omitempty"`
	StartedAt  time.Time `json:"startedAt"`
}

// Health probes the Engine and reports the setup/cycle state.
func (s *Service) Health(ctx context.Context) Health {
	engineOK := false
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	if err := s.Engine.Health(probeCtx); err == nil {
		engineOK = true
	}
	cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	h := Health{
		OK:         engineOK && s.ready,
		Ready:      s.ready,
		SetupError: s.setupErr,
		Engine:     engineOK,
		StartedAt:  s.started,
	}
	if s.cycle != nil {
		h.CycleID = s.cycle.ID
	}
	return h
}

// CurrentCycle returns the active cycle, if any.
func (s *Service) CurrentCycle() *Cycle {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cycle
}

// State builds the UI snapshot from the live Engine fleet.
func (s *Service) State(ctx context.Context) (State, error) {
	cycle := s.CurrentCycle()
	if cycle == nil {
		return State{}, fmt.Errorf("no active cycle")
	}
	fleet, err := s.Engine.GetFleet(ctx, cycle.ReleaseID)
	engineOK := err == nil
	if err != nil {
		fleet = engine.Fleet{}
	}
	rows := make(map[string]engine.FleetRow, len(fleet.Hosts))
	for _, row := range fleet.Hosts {
		if strings.HasPrefix(row.HostID, cycle.Prefix) {
			rows[row.HostID] = row
		}
	}
	states := make([]HostState, 0, len(cycle.Hosts))
	counts := map[string]int{}
	pending := make([]string, 0, 4)
	for _, h := range cycle.Hosts {
		row, ok := rows[h.ID]
		if !ok {
			row = engine.FleetRow{HostID: h.ID, State: "missing"}
		}
		hs := hostState(cycle, h, row)
		states = append(states, hs)
		counts[hs.State]++
		if hs.PlanNeedsConfirm && hs.PlanLen > 0 && hs.State != "failed" {
			pending = append(pending, h.ID)
		}
	}
	// The demo guides the operator through the canary and the waves: one host
	// first, then fleetCap-sized groups. The plan/confirm and digests are the
	// Engine's; the group is the demo's narrative. While a wave is executing,
	// there is nothing new to confirm.
	confirmable := []string{}
	switch {
	case counts["queued"]+counts["installing"] > 0:
	case counts["satisfied"] == 0 && len(pending) > 0:
		confirmable = append(confirmable, pending[0])
	case len(pending) > 0:
		n := len(pending)
		if n > 4 {
			n = 4
		}
		confirmable = append(confirmable, pending[:n]...)
	}
	s.mu.Lock()
	artifact := s.artifact
	s.mu.Unlock()
	return State{
		CycleID:     cycle.ID,
		ReleaseID:   cycle.ReleaseID,
		Build:       cycle.Build,
		EntryRev:    cycle.EntryRev,
		Label:       cycle.Label,
		StartedAt:   cycle.StartedAt,
		Hosts:       states,
		Counts:      counts,
		Trace:       cycle.Trace(),
		Scenario:    scenarioInfo(cycle, artifact),
		Confirmable: confirmable,
		EngineOK:    engineOK,
	}, nil
}

func hostState(cycle *Cycle, h *Host, row engine.FleetRow) HostState {
	observed, _, _, _ := h.Flags()
	version := ""
	if observed {
		version = h.Version
	}
	return HostState{
		HostID:                 h.ID,
		Name:                   h.Spec.Name,
		Version:                version,
		State:                  row.State,
		Reason:                 row.Reason,
		PlanLen:                row.PlanLen,
		PlanDigest:             row.PlanDigest,
		PlanNeedsConfirm:       row.PlanNeedsConfirm,
		LastSeenAt:             row.LastSeenAt,
		Collecting:             row.Collecting,
		CollectionState:        row.CollectionState,
		CollectionRequirements: row.CollectionRequirements,
		CollectingEntries:      row.CollectingEntries,
		NextAction:             row.NextAction,
		NextActionReason:       row.NextActionReason,
		PolicyReason:           row.PolicyReason,
		Liveness:               row.Liveness,
		StateSince:             row.StateSince,
		Fail:                   h.Spec.Fail,
		Late:                   h.Spec.Late,
		Ineligible:             h.Spec.Ineligible,
	}
}

func scenarioInfo(cycle *Cycle, artifact engine.Artifact) Scenario {
	expected := Expected{Total: len(cycle.Hosts)}
	specs := make([]HostSpec, 0, len(cycle.Hosts))
	for _, h := range cycle.Hosts {
		specs = append(specs, h.Spec)
		switch {
		case h.Spec.Ineligible:
			expected.Ineligible++
		case h.Spec.Collecting:
			expected.Collecting++
			expected.Eligible++
		default:
			expected.Eligible++
		}
		if h.Spec.Late {
			expected.Late++
		}
	}
	return Scenario{
		EntryID:      entryID,
		EntryRev:     cycle.EntryRev,
		Build:        cycle.Build,
		ReleaseLabel: cycle.Label,
		Policy:       map[string]any{"canaryPercent": 10, "fleetCap": 4},
		Artifact: ArtifactInfo{
			ContentHash: artifact.ContentHash,
			StorageURI:  artifact.StorageURI,
			Size:        artifact.Size,
		},
		Hosts:    specs,
		Expected: expected,
	}
}

// HostDetail returns the selected host's real Engine diagnosis.
func (s *Service) HostDetail(ctx context.Context, hostID string) (HostDetail, error) {
	cycle := s.CurrentCycle()
	if cycle == nil {
		return HostDetail{}, fmt.Errorf("no active cycle")
	}
	h := cycle.HostByID(hostID)
	if h == nil {
		return HostDetail{}, fmt.Errorf("host %s is not in this cycle", hostID)
	}
	fleet, err := s.Engine.GetFleet(ctx, cycle.ReleaseID)
	if err != nil {
		return HostDetail{}, err
	}
	row := engine.FleetRow{HostID: hostID, State: "missing"}
	for _, candidate := range fleet.Hosts {
		if candidate.HostID == hostID {
			row = candidate
			break
		}
	}
	due, dueErr := s.Engine.Due(ctx, hostID)
	if dueErr != nil {
		due = engine.Due{}
	}
	parameters, _ := s.Engine.GetParameters(ctx, hostID, cycle.ReleaseID)
	history, _ := s.Engine.GetHistory(ctx, hostID)
	return HostDetail{
		Host:       hostState(cycle, h, row),
		Due:        due,
		Parameters: parameters,
		History:    history,
	}, nil
}

// Confirm proxies the operator's batch confirm (dry-run or real) with the
// digests the visitor actually saw.
func (s *Service) Confirm(ctx context.Context, req engine.BatchConfirmRequest) (engine.BatchConfirmResponse, error) {
	cycle := s.CurrentCycle()
	if cycle == nil {
		return engine.BatchConfirmResponse{}, fmt.Errorf("no active cycle")
	}
	if len(req.HostIDs) == 0 {
		return engine.BatchConfirmResponse{}, fmt.Errorf("no hosts selected")
	}
	for _, id := range req.HostIDs {
		if cycle.HostByID(id) == nil {
			return engine.BatchConfirmResponse{}, fmt.Errorf("host %s is not in this cycle", id)
		}
	}
	out, err := s.Engine.ConfirmBatch(ctx, req)
	if err != nil {
		return out, err
	}
	kind := "plan.confirm"
	title := "Plan confirmed"
	detail := fmt.Sprintf("%d confirmed · %d queued · %d skipped",
		len(out.ConfirmedHosts), out.JobsQueued, len(out.Skipped))
	if req.DryRun {
		kind = "plan.preview"
		title = "Confirmation preview"
		detail = fmt.Sprintf("%d confirmable · %d skipped", len(out.Confirmable), len(out.Skipped))
	}
	cycle.Append(Event{Actor: "operator", Kind: kind,
		Title:  title,
		Detail: detail,
		Payload: map[string]any{
			"dryRun":         req.DryRun,
			"confirmedHosts": out.ConfirmedHosts,
			"jobsQueued":     out.JobsQueued,
			"skipped":        out.Skipped,
			"confirmable":    out.Confirmable,
		}})
	return out, nil
}
