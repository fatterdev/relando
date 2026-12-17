// Package health produces the Agent's O5 heartbeat and step progress.
//
// The heartbeat is a separate control goroutine: Snapshot reads atomics/locks
// and never touches the execution path, so a long download, backup, or SQL
// step cannot starve it (I8). Progress is step-level only in v1 (D6): the plan
// executor calls BeginStep/EndStep and the goroutine publishes while a step is
// active.
package health

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/fatterdev/relando/agent/internal/metrics"
)

// Version is the Agent build identity reported in the heartbeat.
var Version = "dev"

// Snapshot is the heartbeat body (O5 §8.2). Pointer fields are omitted when the
// Agent did not observe them; unknown is never reported as zero.
type Snapshot struct {
	Version          string          `json:"version,omitempty"`
	LastTickAt       *time.Time      `json:"lastTickAt,omitempty"`
	TickLagSeconds   *int            `json:"tickLagSeconds,omitempty"`
	QueueDepth       *int            `json:"queueDepth,omitempty"`
	Lease            string          `json:"lease,omitempty"`
	CurrentStep      string          `json:"currentStep,omitempty"`
	LastError        string          `json:"lastError,omitempty"`
	ProbeHealth      json.RawMessage `json:"probeHealth,omitempty"`
	DiskFreeBytes    *int64          `json:"diskFreeBytes,omitempty"`
	SQLiteOK         *bool           `json:"sqliteOk,omitempty"`
	ClockSkewSeconds *int            `json:"clockSkewSeconds,omitempty"`
	Capabilities     json.RawMessage `json:"capabilities,omitempty"`
}

// ProgressReporter is implemented by the Engine client. Both methods are
// best-effort: the caller logs and continues on error.
type ProgressReporter interface {
	PostHealth(ctx context.Context, hostID string, snap any) error
	PostJobProgress(ctx context.Context, hostID, jobID string, stepIndex, stepTotal int, label string, pct *int) error
}

type progressState struct {
	jobID     string
	stepIndex int
	stepTotal int
	label     string
	pct       *int
	active    bool
	updatedAt time.Time
}

// Tracker is the in-memory control state. All fields are guarded by mu; the
// snapshot path copies them under the lock and returns immediately.
type Tracker struct {
	version string

	mu           sync.Mutex
	lastTickAt   time.Time
	queueDepth   *int
	lease        string
	currentStep  string
	lastError    string
	probeHealth  json.RawMessage
	sqliteOK     *bool
	capabilities json.RawMessage
	progress     progressState

	interval         time.Duration
	progressInterval time.Duration
	signal           chan struct{}
}

// New returns a tracker. Non-positive intervals fall back to the O5 defaults.
func New(version string, interval, progressInterval time.Duration) *Tracker {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if progressInterval <= 0 {
		progressInterval = 15 * time.Second
	}
	if version == "" {
		version = Version
	}
	return &Tracker{
		version:          version,
		interval:         interval,
		progressInterval: progressInterval,
		signal:           make(chan struct{}, 1),
		lease:            "unknown",
	}
}

// Tick marks the start of one control tick.
func (t *Tracker) Tick() {
	t.mu.Lock()
	t.lastTickAt = time.Now().UTC()
	t.mu.Unlock()
}

// RecordTick records the control-loop observations for the next heartbeat.
func (t *Tracker) RecordTick(queueDepth int, lease string) {
	t.mu.Lock()
	depth := queueDepth
	t.queueDepth = &depth
	if lease == "" {
		lease = "unknown"
	}
	t.lease = lease
	t.mu.Unlock()
}

// SetLastError records the last tick error, capped to keep the heartbeat small.
func (t *Tracker) SetLastError(err error) {
	t.mu.Lock()
	if err == nil {
		t.lastError = ""
	} else {
		msg := err.Error()
		if len(msg) > 2048 {
			msg = msg[:2048]
		}
		t.lastError = msg
	}
	t.mu.Unlock()
}

// SetProbeHealth records the probe runtime summary.
func (t *Tracker) SetProbeHealth(ok bool, failing int, lastError string) {
	doc, _ := json.Marshal(map[string]any{"ok": ok, "failing": failing, "lastError": lastError})
	t.mu.Lock()
	t.probeHealth = doc
	t.mu.Unlock()
}

// SetSQLiteOK records the local store health.
func (t *Tracker) SetSQLiteOK(ok bool) {
	t.mu.Lock()
	t.sqliteOK = &ok
	t.mu.Unlock()
}

// SetCapabilities records the bounded capability document (probeApi,
// vocabularyVersion, features, ...). Invalid JSON is dropped, never guessed.
func (t *Tracker) SetCapabilities(doc json.RawMessage) {
	if len(doc) == 0 || !json.Valid(doc) {
		return
	}
	t.mu.Lock()
	t.capabilities = append(json.RawMessage(nil), doc...)
	t.mu.Unlock()
}

// Snapshot copies the current control state. It never blocks on I/O.
func (t *Tracker) Snapshot() Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	snap := Snapshot{
		Version:      t.version,
		QueueDepth:   t.queueDepth,
		Lease:        t.lease,
		CurrentStep:  t.currentStep,
		LastError:    t.lastError,
		ProbeHealth:  t.probeHealth,
		SQLiteOK:     t.sqliteOK,
		Capabilities: t.capabilities,
	}
	if !t.lastTickAt.IsZero() {
		at := t.lastTickAt
		snap.LastTickAt = &at
		lag := int(time.Since(at).Seconds())
		if lag < 0 {
			lag = 0
		}
		snap.TickLagSeconds = &lag
	}
	return snap
}

// BeginStep starts a step-level progress window. jobID may be empty when the
// Engine did not return a job id; the local journal still records the step.
func (t *Tracker) BeginStep(jobID string, stepIndex, stepTotal int, label string) {
	if stepTotal < 1 || stepIndex < 1 || stepIndex > stepTotal {
		return
	}
	t.mu.Lock()
	t.progress = progressState{
		jobID:     jobID,
		stepIndex: stepIndex,
		stepTotal: stepTotal,
		label:     label,
		active:    true,
		updatedAt: time.Now().UTC(),
	}
	t.currentStep = label
	t.mu.Unlock()
	t.wake()
}

// EndStep closes the progress window; the final state is published once.
func (t *Tracker) EndStep(jobID string, stepIndex, stepTotal int, label string) {
	if stepTotal < 1 || stepIndex < 1 || stepIndex > stepTotal {
		return
	}
	t.mu.Lock()
	t.progress = progressState{
		jobID:     jobID,
		stepIndex: stepIndex,
		stepTotal: stepTotal,
		label:     label,
		active:    false,
		updatedAt: time.Now(),
	}
	t.currentStep = label
	t.mu.Unlock()
	t.wake()
}

func (t *Tracker) wake() {
	select {
	case t.signal <- struct{}{}:
	default:
	}
}

// Start launches the heartbeat/progress goroutine and returns a stop function
// that cancels and waits for it. The goroutine owns its own HTTP calls.
func (t *Tracker) Start(ctx context.Context, hostID string, rep ProgressReporter) func() {
	if rep == nil || hostID == "" {
		return func() {}
	}
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.run(runCtx, hostID, rep)
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}

func (t *Tracker) run(ctx context.Context, hostID string, rep ProgressReporter) {
	// Send one heartbeat immediately so a short-lived Agent (AGENT_ONCE=1) is
	// visible before it exits; the ticker then keeps the row fresh.
	t.sendHealth(ctx, hostID, rep)
	healthTicker := time.NewTicker(t.interval)
	defer healthTicker.Stop()
	progressTicker := time.NewTicker(t.progressInterval)
	defer progressTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-healthTicker.C:
			t.sendHealth(ctx, hostID, rep)
		case <-progressTicker.C:
			t.sendProgress(ctx, hostID, rep, false)
		case <-t.signal:
			t.sendProgress(ctx, hostID, rep, true)
		}
	}
}

func (t *Tracker) sendHealth(ctx context.Context, hostID string, rep ProgressReporter) {
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := rep.PostHealth(callCtx, hostID, t.Snapshot()); err != nil {
		metrics.Inc("relando_agent_health_failures_total")
		log.Printf("health heartbeat: %v", err)
		return
	}
	metrics.Inc("relando_agent_health_reports_total")
}

func (t *Tracker) sendProgress(ctx context.Context, hostID string, rep ProgressReporter, boundary bool) {
	t.mu.Lock()
	p := t.progress
	t.mu.Unlock()
	if p.jobID == "" || p.stepTotal < 1 {
		return
	}
	// The periodic ticker re-sends an active step every interval; a boundary
	// signal sends once. A finished step is sent once more and then stays
	// quiet until the next BeginStep.
	if !boundary && !p.active {
		return
	}
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := rep.PostJobProgress(callCtx, hostID, p.jobID, p.stepIndex, p.stepTotal, p.label, p.pct); err != nil {
		metrics.Inc("relando_agent_progress_failures_total")
		log.Printf("step progress: %v", err)
		return
	}
	metrics.Inc("relando_agent_progress_reports_total")
}
