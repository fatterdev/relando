package httpserver

// O3 read surface: release flow and one host's state transitions.
//
// Both endpoints are read-only projections of rm.host_state_current /
// rm.host_state_transition. They never write (I4); the per-host /due and report
// paths own the ledger. Reporting days are UTC in v1 (a reporting timezone is a
// future configuration, not a field here).

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

type releaseFlowDayJSON struct {
	Day       string `json:"day"`
	Entered   int    `json:"entered"`
	Satisfied int    `json:"satisfied"`
	Failed    int    `json:"failed"`
	Reentered int    `json:"reentered"`
}

type releaseRegressionJSON struct {
	HostID    string `json:"hostId"`
	At        string `json:"at"`
	FromState string `json:"fromState"`
	ToState   string `json:"toState"`
	Reason    string `json:"reason,omitempty"`
}

type releaseFlowJSON struct {
	ReleaseID   string                  `json:"releaseId"`
	From        string                  `json:"from"`
	To          string                  `json:"to"`
	Stock       map[string]int          `json:"stock"`
	Flow        []releaseFlowDayJSON    `json:"flow"`
	Regressions []releaseRegressionJSON `json:"regressions"`
}

type hostTransitionJSON struct {
	ID         int64  `json:"id"`
	HostID     string `json:"hostId"`
	ReleaseID  string `json:"releaseId,omitempty"`
	FromState  string `json:"fromState"`
	ToState    string `json:"toState"`
	At         string `json:"at"`
	Reason     string `json:"reason,omitempty"`
	PlanDigest string `json:"planDigest,omitempty"`
	Source     string `json:"source"`
}

type hostTransitionsJSON struct {
	HostID      string               `json:"hostId"`
	Transitions []hostTransitionJSON `json:"transitions"`
}

// flowDaysFromQuery parses `?days=`. The default is 14; anything outside 1..90
// is a client error, never a silently clamped window.
func flowDaysFromQuery(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("days"))
	if raw == "" {
		return store.DefaultReleaseFlowDays, nil
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 1 || days > store.MaxReleaseFlowDays {
		return 0, fmt.Errorf("days must be an integer between 1 and %d", store.MaxReleaseFlowDays)
	}
	return days, nil
}

// hostTransitionLimitFromQuery parses `?limit=`. The store applies the 200 cap,
// so a larger explicit value is clamped rather than rejected.
func hostTransitionLimitFromQuery(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return store.DefaultHostTransitionLimit, nil
	}
	limit, err := strconv.Atoi(raw)
	if err != nil || limit < 1 {
		return 0, fmt.Errorf("limit must be a positive integer (cap %d)", store.MaxHostTransitionLimit)
	}
	return limit, nil
}

// getReleaseFlow returns the release-scoped stock, dense UTC daily flow, and
// regressions. An unknown or closed release is 400, consistent with the
// per-host `?release=` drill-down: a flow for a release that is not open has no
// operational meaning.
func (s *Server) getReleaseFlow(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("releaseId"))
	if err != nil {
		http.Error(w, "bad releaseId", http.StatusBadRequest)
		return
	}
	days, err := flowDaysFromQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	found, closed, err := s.DB.GetReleaseState(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "release not found", http.StatusBadRequest)
		return
	}
	if closed {
		http.Error(w, "release is closed", http.StatusBadRequest)
		return
	}
	flow, err := s.DB.ReleaseFlow(r.Context(), id.String(), days, time.Now().UTC())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := releaseFlowJSON{
		ReleaseID:   flow.ReleaseID,
		From:        flow.From.UTC().Format(time.RFC3339),
		To:          flow.To.UTC().Format(time.RFC3339),
		Stock:       flow.Stock,
		Flow:        make([]releaseFlowDayJSON, 0, len(flow.Flow)),
		Regressions: make([]releaseRegressionJSON, 0, len(flow.Regressions)),
	}
	if out.Stock == nil {
		out.Stock = map[string]int{}
	}
	for _, day := range flow.Flow {
		out.Flow = append(out.Flow, releaseFlowDayJSON{
			Day:       day.Day.UTC().Format("2006-01-02"),
			Entered:   day.Entered,
			Satisfied: day.Satisfied,
			Failed:    day.Failed,
			Reentered: day.Reentered,
		})
	}
	for _, regression := range flow.Regressions {
		out.Regressions = append(out.Regressions, releaseRegressionJSON{
			HostID:    regression.HostID,
			At:        regression.At.UTC().Format(time.RFC3339),
			FromState: regression.FromState,
			ToState:   regression.ToState,
			Reason:    regression.Reason,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// getHostTransitions returns one host's Fleet-state transitions newest-first.
// An unknown host has no rows and therefore an empty list; the endpoint never
// exposes a write surface.
func (s *Server) getHostTransitions(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	limit, err := hostTransitionLimitFromQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rows, err := s.DB.ListHostTransitions(r.Context(), hostID, limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := hostTransitionsJSON{
		HostID:      hostID,
		Transitions: make([]hostTransitionJSON, 0, len(rows)),
	}
	for _, row := range rows {
		out.Transitions = append(out.Transitions, hostTransitionJSON{
			ID:         row.ID,
			HostID:     row.HostID,
			ReleaseID:  row.ReleaseID,
			FromState:  row.FromState,
			ToState:    row.ToState,
			At:         row.At.UTC().Format(time.RFC3339),
			Reason:     row.Reason,
			PlanDigest: row.PlanDigest,
			Source:     row.Source,
		})
	}
	writeJSON(w, http.StatusOK, out)
}
