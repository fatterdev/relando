package httpserver

// O5 Agent health and step progress.
//
// Health is a separate heartbeat (D6): the control goroutine posts it and the
// execution goroutine must not block it. Liveness is derived here, never
// stored, and every residual combination is `unknown` (A4, I5).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

const (
	healthPayloadMaxBytes = 8 << 10
	healthRateLimit       = 5 * time.Second
	progressRateLimit     = 2 * time.Second
	healthErrorMaxBytes   = 2048
	healthStepMaxBytes    = 256
)

// liveness values (spec §2.7/§8.3). `unknown` is the fail-closed residual.
const (
	livenessLive        = "live"
	livenessPollingOnly = "polling-only"
	livenessSilent      = "silent"
	livenessNever       = "never"
	livenessUnknown     = "unknown"
)

var livenessValues = map[string]struct{}{
	livenessLive: {}, livenessPollingOnly: {}, livenessSilent: {},
	livenessNever: {}, livenessUnknown: {},
}

// healthPayload is the Agent heartbeat body. Every field is optional so an old
// Agent that starts sending a partial heartbeat is accepted; missing signals
// stay unknown rather than optimistic.
type healthPayload struct {
	Version          string          `json:"version"`
	LastTickAt       *time.Time      `json:"lastTickAt"`
	TickLagSeconds   *int            `json:"tickLagSeconds"`
	QueueDepth       *int            `json:"queueDepth"`
	Lease            string          `json:"lease"`
	CurrentStep      string          `json:"currentStep"`
	LastError        string          `json:"lastError"`
	ProbeHealth      json.RawMessage `json:"probeHealth"`
	DiskFreeBytes    *int64          `json:"diskFreeBytes"`
	SQLiteOK         *bool           `json:"sqliteOk"`
	ClockSkewSeconds *int            `json:"clockSkewSeconds"`
	Capabilities     json.RawMessage `json:"capabilities"`
}

// progressPayload is one step-level progress update (1-based, A5).
type progressPayload struct {
	StepIndex int        `json:"stepIndex"`
	StepTotal int        `json:"stepTotal"`
	Label     string     `json:"label"`
	Pct       *int       `json:"pct"`
	At        *time.Time `json:"at"`
}

// rateLimiter is a tiny per-key throttle. It is in-memory and per Engine
// instance: the endpoint contract is "do not let a broken Agent flood the DB",
// not a billing quota.
type rateLimiter struct {
	mu       sync.Mutex
	min      time.Duration
	lastSeen map[string]time.Time
}

func (l *rateLimiter) allow(key string, now time.Time) bool {
	if l == nil || l.min <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastSeen == nil {
		l.lastSeen = map[string]time.Time{}
	}
	if last, ok := l.lastSeen[key]; ok && now.Sub(last) < l.min {
		return false
	}
	l.lastSeen[key] = now
	if len(l.lastSeen) > 10000 {
		cutoff := now.Add(-10 * l.min)
		for k, ts := range l.lastSeen {
			if ts.Before(cutoff) {
				delete(l.lastSeen, k)
			}
		}
	}
	return true
}

// healthLimiter and progressLimiter are process-wide so tests and the server
// share the same instance per Server.
func (s *Server) healthLimiterFor() *rateLimiter {
	if s.healthLimiter == nil {
		s.healthLimiter = &rateLimiter{min: healthRateLimit}
	}
	return s.healthLimiter
}

func (s *Server) progressLimiterFor() *rateLimiter {
	if s.progressLimiter == nil {
		s.progressLimiter = &rateLimiter{min: progressRateLimit}
	}
	return s.progressLimiter
}

func (s *Server) postHostHealth(w http.ResponseWriter, r *http.Request) {
	hostID := strings.TrimSpace(r.PathValue("hostId"))
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	if !s.healthLimiterFor().allow(hostID, now) {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "health heartbeat rate limited", http.StatusTooManyRequests)
		return
	}
	body := http.MaxBytesReader(w, r.Body, healthPayloadMaxBytes)
	var payload healthPayload
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		http.Error(w, "invalid health payload: "+err.Error(), http.StatusBadRequest)
		return
	}
	lease := strings.TrimSpace(payload.Lease)
	if lease == "" {
		lease = "unknown"
	}
	switch lease {
	case "held", "free", "unknown":
	default:
		http.Error(w, "lease must be held|free|unknown (fail-closed)", http.StatusBadRequest)
		return
	}
	if len(payload.LastError) > healthErrorMaxBytes {
		payload.LastError = payload.LastError[:healthErrorMaxBytes]
	}
	if len(payload.CurrentStep) > healthStepMaxBytes {
		payload.CurrentStep = payload.CurrentStep[:healthStepMaxBytes]
	}
	if len(payload.ProbeHealth) > healthPayloadMaxBytes/2 || len(payload.Capabilities) > healthPayloadMaxBytes/2 {
		http.Error(w, "health JSON field exceeds cap (fail-closed)", http.StatusRequestEntityTooLarge)
		return
	}
	h := store.HostHealth{
		HostID:           hostID,
		Version:          payload.Version,
		LastTickAt:       payload.LastTickAt,
		TickLagSeconds:   payload.TickLagSeconds,
		QueueDepth:       payload.QueueDepth,
		Lease:            lease,
		CurrentStep:      payload.CurrentStep,
		LastError:        payload.LastError,
		ProbeHealth:      payload.ProbeHealth,
		DiskFreeBytes:    payload.DiskFreeBytes,
		SQLiteOK:         payload.SQLiteOK,
		ClockSkewSeconds: payload.ClockSkewSeconds,
		Capabilities:     payload.Capabilities,
	}
	if err := s.DB.UpsertHostHealth(r.Context(), h); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_host_health_total")
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) postJobProgress(w http.ResponseWriter, r *http.Request) {
	hostID := strings.TrimSpace(r.PathValue("hostId"))
	jobID, err := uuid.Parse(r.PathValue("jobId"))
	if err != nil {
		http.Error(w, "bad jobId", http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	body := http.MaxBytesReader(w, r.Body, healthPayloadMaxBytes)
	var payload progressPayload
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		http.Error(w, "invalid progress payload: "+err.Error(), http.StatusBadRequest)
		return
	}
	if payload.StepTotal < 1 || payload.StepIndex < 1 || payload.StepIndex > payload.StepTotal {
		http.Error(w, fmt.Sprintf("stepIndex %d must be within 1..%d (fail-closed)", payload.StepIndex, payload.StepTotal), http.StatusBadRequest)
		return
	}
	if payload.Pct != nil && (*payload.Pct < 0 || *payload.Pct > 100) {
		http.Error(w, "pct must be within 0..100 (fail-closed)", http.StatusBadRequest)
		return
	}
	// Rate-limit only well-formed updates: an invalid request is rejected on
	// its merits and must not consume the quota of the next valid one.
	if !s.progressLimiterFor().allow(hostID+"\x00"+jobID.String(), now) {
		w.Header().Set("Retry-After", "2")
		http.Error(w, "job progress rate limited", http.StatusTooManyRequests)
		return
	}
	if len(payload.Label) > healthStepMaxBytes {
		payload.Label = payload.Label[:healthStepMaxBytes]
	}
	if err := s.DB.SetJobProgress(r.Context(), hostID, jobID.String(), payload.StepIndex, payload.StepTotal, payload.Label, payload.Pct); err != nil {
		status := http.StatusBadRequest
		if !strings.Contains(err.Error(), "not found") {
			status = http.StatusInternalServerError
		}
		http.Error(w, err.Error(), status)
		return
	}
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_job_progress_total")
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// getHostHealth returns the latest health row plus the derived liveness. A host
// with no heartbeat is a 200 with null fields and `unknown`/`never` liveness,
// so the Portal can explain the gap instead of showing an error.
func (s *Server) getHostHealth(w http.ResponseWriter, r *http.Request) {
	hostID := strings.TrimSpace(r.PathValue("hostId"))
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	h, found, err := s.DB.GetHostHealth(r.Context(), hostID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	lastSeen, err := s.DB.GetHostLastSeen(r.Context(), hostID)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrHostNotFound) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	now := time.Now().UTC()
	var health *store.HostHealth
	if found {
		health = &h
	}
	liveness, healthAge := deriveLiveness(health, lastSeen, now, s.StaleAfter)
	out := map[string]any{
		"hostId":           hostID,
		"liveness":         liveness,
		"lastObservedAt":   lastSeen,
		"healthAgeSeconds": healthAge,
		"reportedAt":       nil,
		"lastDueAt":        nil,
		"version":          "",
		"lastTickAt":       nil,
		"tickLagSeconds":   nil,
		"queueDepth":       nil,
		"lease":            "unknown",
		"currentStep":      "",
		"lastError":        "",
		"probeHealth":      nil,
		"diskFreeBytes":    nil,
		"sqliteOk":         nil,
		"clockSkewSeconds": nil,
		"capabilities":     nil,
	}
	if health != nil {
		out["reportedAt"] = health.ReportedAt
		out["lastDueAt"] = health.LastDueAt
		out["version"] = health.Version
		out["lastTickAt"] = health.LastTickAt
		out["tickLagSeconds"] = health.TickLagSeconds
		out["queueDepth"] = health.QueueDepth
		if health.Lease != "" {
			out["lease"] = health.Lease
		}
		out["currentStep"] = health.CurrentStep
		out["lastError"] = health.LastError
		if len(health.ProbeHealth) > 0 {
			out["probeHealth"] = health.ProbeHealth
		}
		out["diskFreeBytes"] = health.DiskFreeBytes
		out["sqliteOk"] = health.SQLiteOK
		out["clockSkewSeconds"] = health.ClockSkewSeconds
		if len(health.Capabilities) > 0 {
			out["capabilities"] = health.Capabilities
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// progressProjection picks the step progress to show for a host: the installing
// job first, else the most recently updated active job. A job with no progress
// ever reported uses its updatedAt as the age baseline (spec §8.4), so a job
// that starts and then goes quiet is still `progressStuck`.
type progressView struct {
	stepIndex  *int
	stepTotal  *int
	label      string
	ageSeconds int64
	stuck      bool
}

func progressProjection(jobs []map[string]any, now time.Time, stuckAfter time.Duration) progressView {
	var picked map[string]any
	var pickedAt time.Time
	for _, job := range jobs {
		state, _ := job["state"].(string)
		updated, _ := job["updatedAt"].(time.Time)
		if state == "installing" {
			picked = job
			break
		}
		if picked == nil || updated.After(pickedAt) {
			picked = job
			pickedAt = updated
		}
	}
	if picked == nil {
		return progressView{}
	}
	var view progressView
	if v, ok := picked["progressStepIndex"].(int); ok {
		view.stepIndex = &v
	}
	if v, ok := picked["progressStepTotal"].(int); ok {
		view.stepTotal = &v
	}
	if v, ok := picked["progressLabel"].(string); ok {
		view.label = v
	}
	baseline, _ := picked["lastProgressAt"].(time.Time)
	if baseline.IsZero() {
		baseline, _ = picked["updatedAt"].(time.Time)
	}
	if !baseline.IsZero() {
		age := now.Sub(baseline.UTC())
		if age < 0 {
			age = 0
		}
		view.ageSeconds = int64(age.Seconds())
		view.stuck = stuckAfter > 0 && age > stuckAfter
	}
	return view
}

// deriveLiveness implements the binding §8.3 table. Any combination not in the
// table is `unknown`, never `live`.
func deriveLiveness(health *store.HostHealth, observedAt *time.Time, now time.Time, staleAfter time.Duration) (string, int64) {
	healthPresent := health != nil && health.ReportedAt != nil
	var dueAt *time.Time
	if health != nil {
		dueAt = health.LastDueAt
	}
	everSeen := observedAt != nil || healthPresent || dueAt != nil
	if !everSeen {
		return livenessNever, 0
	}
	fresh := func(at *time.Time) bool {
		if at == nil || at.IsZero() {
			return false
		}
		if staleAfter <= 0 {
			return true
		}
		return now.Sub(at.UTC()) <= staleAfter
	}
	observedFresh := fresh(observedAt)
	dueFresh := fresh(dueAt)
	var age int64
	if healthPresent {
		age = int64(now.Sub(health.ReportedAt.UTC()).Seconds())
		if age < 0 {
			age = 0
		}
	}
	switch {
	case !observedFresh && !dueFresh:
		return livenessSilent, age
	case !observedFresh && dueFresh:
		return livenessPollingOnly, age
	case observedFresh && dueFresh && healthPresent:
		return livenessLive, age
	case observedFresh && dueFresh && !healthPresent:
		return livenessUnknown, age
	default:
		return livenessUnknown, age
	}
}

// touchHostDue records /due activity at most once per interval per host. The
// in-memory throttle keeps the steady /due path free of the extra statement
// (C6c budget); the store conditional update is the multi-instance backstop.
func (s *Server) touchHostDue(ctx context.Context, hostID string) {
	if s.DB == nil || hostID == "" {
		return
	}
	now := time.Now()
	s.dueTouchMu.Lock()
	if s.dueTouch == nil {
		s.dueTouch = map[string]time.Time{}
	}
	if last, ok := s.dueTouch[hostID]; ok && now.Sub(last) < s.healthTouchInterval() {
		s.dueTouchMu.Unlock()
		return
	}
	s.dueTouch[hostID] = now
	if len(s.dueTouch) > 20000 {
		cutoff := now.Add(-2 * s.healthTouchInterval())
		for k, ts := range s.dueTouch {
			if ts.Before(cutoff) {
				delete(s.dueTouch, k)
			}
		}
	}
	s.dueTouchMu.Unlock()
	if err := s.DB.TouchHostDue(ctx, hostID, s.healthTouchInterval()); err != nil {
		s.dueTouchMu.Lock()
		delete(s.dueTouch, hostID)
		s.dueTouchMu.Unlock()
		log.Printf("host due touch: %v", err)
	}
}

func (s *Server) healthTouchInterval() time.Duration {
	if s.HealthTouchInterval > 0 {
		return s.HealthTouchInterval
	}
	return time.Minute
}

// livenessFilterFromQuery parses the optional comma-separated `liveness`
// filter. An unknown value is a client error, never a silently empty fleet.
func livenessFilterFromQuery(r *http.Request) (map[string]struct{}, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("liveness"))
	if raw == "" {
		return nil, nil
	}
	out := map[string]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		value := strings.TrimSpace(part)
		if value == "" {
			continue
		}
		if _, ok := livenessValues[value]; !ok {
			return nil, fmt.Errorf("unknown liveness %q", value)
		}
		out[value] = struct{}{}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
