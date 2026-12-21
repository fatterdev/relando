package scenario

import (
	"sync"
	"time"

	"github.com/fatterdev/relando/server/demo/internal/engine"
)

// HostSpec is one deterministic demo host.
type HostSpec struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Collecting starts without a db.engine.version observation.
	Collecting bool `json:"collecting,omitempty"`
	// Fail reports a precheck failure instead of succeeding.
	Fail bool `json:"fail,omitempty"`
	// Late delays the first state report until the canary succeeds.
	Late bool `json:"late,omitempty"`
	// Ineligible marks a SQL Server 2019 host.
	Ineligible bool `json:"ineligible,omitempty"`
}

// Host is one live host in a cycle.
type Host struct {
	Spec HostSpec
	ID   string

	mu       sync.Mutex
	Version  string
	Observed bool
	Applied  bool
	Reported bool
	Failed   bool
}

// Mark sets one host flag under the host lock.
func (h *Host) Mark(observed, applied, reported, failed *bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if observed != nil {
		h.Observed = *observed
	}
	if applied != nil {
		h.Applied = *applied
	}
	if reported != nil {
		h.Reported = *reported
	}
	if failed != nil {
		h.Failed = *failed
	}
}

// Flags returns the host flags under the host lock.
func (h *Host) Flags() (observed, applied, reported, failed bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Observed, h.Applied, h.Reported, h.Failed
}

// Event is one curated protocol moment shown in the trace.
type Event struct {
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"` // engine | agent | operator | demo
	Kind    string    `json:"kind"`
	HostID  string    `json:"hostId,omitempty"`
	Title   string    `json:"title"`
	Detail  string    `json:"detail,omitempty"`
	Payload any       `json:"payload,omitempty"`
}

// Cycle is one exclusive demo session's release and fleet.
type Cycle struct {
	ID        string
	Prefix    string
	Build     string
	EntryRev  int
	ReleaseID string
	Label     string
	StartedAt time.Time
	Hosts     []*Host

	mu     sync.Mutex
	trace  []Event
	cancel func()
}

// Append adds one trace event, capped to the newest 200.
func (c *Cycle) Append(ev Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	}
	c.trace = append(c.trace, ev)
	if len(c.trace) > 200 {
		c.trace = c.trace[len(c.trace)-200:]
	}
}

// Trace returns a copy of the trace.
func (c *Cycle) Trace() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Event, len(c.trace))
	copy(out, c.trace)
	return out
}

// HostByID returns the host with the full Engine id.
func (c *Cycle) HostByID(id string) *Host {
	for _, h := range c.Hosts {
		if h.ID == id {
			return h
		}
	}
	return nil
}

// Friendly strips the cycle prefix for display.
func (c *Cycle) Friendly(id string) string {
	if len(id) >= len(c.Prefix) && id[:len(c.Prefix)] == c.Prefix {
		return id[len(c.Prefix):]
	}
	return id
}

// HostState is one row in the demo fleet view.
type HostState struct {
	HostID                 string `json:"hostId"`
	Name                   string `json:"name"`
	Version                string `json:"version"`
	State                  string `json:"state"`
	Reason                 string `json:"reason,omitempty"`
	PlanLen                int    `json:"planLen"`
	PlanDigest             string `json:"planDigest,omitempty"`
	PlanNeedsConfirm       bool   `json:"planNeedsConfirm"`
	LastSeenAt             string `json:"lastSeenAt,omitempty"`
	Collecting             bool   `json:"collecting,omitempty"`
	CollectionState        string `json:"collectionState,omitempty"`
	CollectionRequirements int    `json:"collectionRequirements,omitempty"`
	CollectingEntries      int    `json:"collectingEntries,omitempty"`
	NextAction             string `json:"nextAction,omitempty"`
	NextActionReason       string `json:"nextActionReason,omitempty"`
	PolicyReason           string `json:"policyReason,omitempty"`
	Liveness               string `json:"liveness,omitempty"`
	StateSince             string `json:"stateSince,omitempty"`
	Fail                   bool   `json:"fail,omitempty"`
	Late                   bool   `json:"late,omitempty"`
	Ineligible             bool   `json:"ineligible,omitempty"`
}

// Scenario is the static release story shown next to the live fleet.
type Scenario struct {
	EntryID      string         `json:"entryId"`
	EntryRev     int            `json:"entryRev"`
	Build        string         `json:"build"`
	ReleaseLabel string         `json:"releaseLabel"`
	Policy       map[string]any `json:"policy"`
	Artifact     ArtifactInfo   `json:"artifact"`
	Hosts        []HostSpec     `json:"hosts"`
	Expected     Expected       `json:"expected"`
}

// ArtifactInfo is the baseline artifact identity.
type ArtifactInfo struct {
	ContentHash string `json:"contentHash"`
	StorageURI  string `json:"storageUri"`
	Size        int64  `json:"size"`
}

// Expected is the scenario's intended impact.
type Expected struct {
	Total      int `json:"total"`
	Eligible   int `json:"eligible"`
	Ineligible int `json:"ineligible"`
	Collecting int `json:"collecting"`
	Late       int `json:"late"`
}

// State is the demo UI's polled snapshot.
type State struct {
	CycleID     string         `json:"cycleId"`
	ReleaseID   string         `json:"releaseId"`
	Build       string         `json:"build"`
	EntryRev    int            `json:"entryRev"`
	Label       string         `json:"label"`
	StartedAt   time.Time      `json:"startedAt"`
	Hosts       []HostState    `json:"hosts"`
	Counts      map[string]int `json:"counts"`
	Trace       []Event        `json:"trace"`
	Scenario    Scenario       `json:"scenario"`
	Confirmable []string       `json:"confirmable"`
	EngineOK    bool           `json:"engineOk"`
}

// HostDetail is the selected host's real Engine diagnosis.
type HostDetail struct {
	Host       HostState         `json:"host"`
	Due        engine.Due        `json:"due"`
	Parameters engine.Parameters `json:"parameters"`
	History    engine.History    `json:"history"`
}

// StartResult is the internal cycle-start response.
type StartResult struct {
	CycleID   string `json:"cycleId"`
	ReleaseID string `json:"releaseId"`
	Build     string `json:"build"`
	EntryRev  int    `json:"entryRev"`
}
