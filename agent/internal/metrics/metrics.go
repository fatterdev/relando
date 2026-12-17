// Package metrics is a dependency-free, process-wide counter/gauge registry
// for the Relando Agent. The Agent is a short-lived CLI process; metrics are
// written as a JSON snapshot to AGENT_METRICS_FILE at the end of each tick so
// lab smoke tests can assert what happened without a metrics server.
package metrics

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// EnvFile names the optional JSON snapshot output path.
const EnvFile = "AGENT_METRICS_FILE"

// Snapshot is the JSON document written to EnvFile.
type Snapshot struct {
	GeneratedAt time.Time         `json:"generatedAt"`
	Counters    map[string]int64  `json:"counters"`
	Gauges      map[string]int64  `json:"gauges"`
	Labels      map[string]string `json:"labels,omitempty"`
	// LabeledCounters holds per-label counter dimensions, for example
	// LabeledCounters["relando_agent_handler_sandbox_fallbacks_total"]["cgroup_only"].
	// Counters keeps the flat aggregate for existing consumers; the labeled map
	// is omitted from JSON when no labeled counter exists.
	LabeledCounters map[string]map[string]int64 `json:"labeledCounters,omitempty"`
}

type registry struct {
	mu       sync.Mutex
	counters map[string]int64
	gauges   map[string]int64
	labels   map[string]string
	labeled  map[string]map[string]int64
}

var defaultRegistry = &registry{
	counters: map[string]int64{},
	gauges:   map[string]int64{},
	labels:   map[string]string{},
	labeled:  map[string]map[string]int64{},
}

// Inc adds one to a counter.
func Inc(name string) { Add(name, 1) }

// Add adds delta to a counter.
func Add(name string, delta int64) {
	if name == "" || delta == 0 {
		return
	}
	defaultRegistry.mu.Lock()
	defaultRegistry.counters[name] += delta
	defaultRegistry.mu.Unlock()
}

// SetGauge sets a gauge.
func SetGauge(name string, value int64) {
	if name == "" {
		return
	}
	defaultRegistry.mu.Lock()
	defaultRegistry.gauges[name] = value
	defaultRegistry.mu.Unlock()
}

// SetLabel sets a process-level label (for example pack trust mode).
func SetLabel(name, value string) {
	if name == "" {
		return
	}
	defaultRegistry.mu.Lock()
	defaultRegistry.labels[name] = value
	defaultRegistry.mu.Unlock()
}

// IncLabeled adds one to a labeled counter dimension.
func IncLabeled(name, label string) { AddLabeled(name, label, 1) }

// AddLabeled adds delta to a labeled counter dimension. The flat counter is a
// separate aggregate; callers that need both increment both.
func AddLabeled(name, label string, delta int64) {
	if name == "" || label == "" || delta == 0 {
		return
	}
	defaultRegistry.mu.Lock()
	series := defaultRegistry.labeled[name]
	if series == nil {
		series = map[string]int64{}
		defaultRegistry.labeled[name] = series
	}
	series[label] += delta
	defaultRegistry.mu.Unlock()
}

// Current returns a copy of the current registry.
func Current() Snapshot {
	defaultRegistry.mu.Lock()
	defer defaultRegistry.mu.Unlock()
	out := Snapshot{
		GeneratedAt:     time.Now().UTC(),
		Counters:        make(map[string]int64, len(defaultRegistry.counters)),
		Gauges:          make(map[string]int64, len(defaultRegistry.gauges)),
		Labels:          make(map[string]string, len(defaultRegistry.labels)),
		LabeledCounters: make(map[string]map[string]int64, len(defaultRegistry.labeled)),
	}
	for k, v := range defaultRegistry.counters {
		out.Counters[k] = v
	}
	for k, v := range defaultRegistry.gauges {
		out.Gauges[k] = v
	}
	for k, v := range defaultRegistry.labels {
		out.Labels[k] = v
	}
	for name, series := range defaultRegistry.labeled {
		copied := make(map[string]int64, len(series))
		for label, v := range series {
			copied[label] = v
		}
		out.LabeledCounters[name] = copied
	}
	return out
}

// WriteFile writes a JSON snapshot atomically. An empty path is a no-op.
func WriteFile(path string) error {
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(Current(), "", "  ")
	if err != nil {
		return fmt.Errorf("metrics snapshot: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("metrics directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".relando-metrics-*.tmp")
	if err != nil {
		return fmt.Errorf("metrics temp: %w", err)
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		cleanup()
		return fmt.Errorf("metrics write: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("metrics close: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return fmt.Errorf("metrics rename: %w", err)
	}
	return nil
}

// Reset clears the registry. Tests use it; production never calls it.
func Reset() {
	defaultRegistry.mu.Lock()
	defaultRegistry.counters = map[string]int64{}
	defaultRegistry.gauges = map[string]int64{}
	defaultRegistry.labels = map[string]string{}
	defaultRegistry.labeled = map[string]map[string]int64{}
	defaultRegistry.mu.Unlock()
}

// SortedCounterNames is a test/diagnostic helper.
func SortedCounterNames() []string {
	defaultRegistry.mu.Lock()
	defer defaultRegistry.mu.Unlock()
	names := make([]string, 0, len(defaultRegistry.counters))
	for name := range defaultRegistry.counters {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
