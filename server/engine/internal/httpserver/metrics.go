package httpserver

import (
	"fmt"
	"io"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Metrics is a small, dependency-free counter/gauge registry for the lab
// Engine. It exposes Prometheus text format at GET /metrics and deliberately
// avoids a metrics SDK so the Engine stays a single static binary.
type Metrics struct {
	mu       sync.Mutex
	counters map[string]int64
	gauges   map[string]int64
	// floats holds fractional gauges (e.g. sub-second cache ages) that an
	// int64 gauge cannot express.
	floats  map[string]float64
	started time.Time
	// lastGC is the runtime.MemStats.NumGC value already folded into the
	// monotonic relando_engine_go_gc_cycles_total counter.
	lastGC uint64
}

// NewMetrics builds an empty registry with the process start timestamp.
func NewMetrics() *Metrics {
	m := &Metrics{
		counters: map[string]int64{},
		gauges:   map[string]int64{},
		started:  time.Now(),
	}
	m.gauges["relando_engine_start_time_seconds"] = m.started.Unix()
	return m
}

// Inc adds one to a counter.
func (m *Metrics) Inc(name string) { m.Add(name, 1) }

// Add adds delta to a counter.
func (m *Metrics) Add(name string, delta int64) {
	if m == nil || strings.TrimSpace(name) == "" || delta == 0 {
		return
	}
	m.mu.Lock()
	m.counters[name] += delta
	m.mu.Unlock()
}

// IncLabel adds one to a labeled counter. The rendered series is
// name{k="v",...}; label keys are sorted for deterministic output.
func (m *Metrics) IncLabel(name string, labels map[string]string) {
	m.AddLabel(name, labels, 1)
}

// AddLabel adds delta to a labeled counter. The rendered series is
// name{k="v",...}; label keys are sorted for deterministic output.
func (m *Metrics) AddLabel(name string, labels map[string]string, delta int64) {
	if m == nil || strings.TrimSpace(name) == "" || delta == 0 {
		return
	}
	key := renderSeries(name, labels)
	m.mu.Lock()
	m.counters[key] += delta
	m.mu.Unlock()
}

// SetGauge sets a gauge value.
func (m *Metrics) SetGauge(name string, value int64) {
	if m == nil || strings.TrimSpace(name) == "" {
		return
	}
	m.mu.Lock()
	m.gauges[name] = value
	m.mu.Unlock()
}

// SetGaugeFloat sets a fractional gauge value. Fractional gauges are rendered
// with their full precision and take precedence over an integer gauge with the
// same name.
func (m *Metrics) SetGaugeFloat(name string, value float64) {
	if m == nil || strings.TrimSpace(name) == "" {
		return
	}
	m.mu.Lock()
	if m.floats == nil {
		m.floats = map[string]float64{}
	}
	m.floats[name] = value
	m.mu.Unlock()
}

// RefreshRuntimeGauges samples the Go runtime at scrape time and publishes the
// process gauges. Sampling on scrape keeps the Engine free of a background
// metrics loop; the GC counter is folded into a monotonic total so a scrape
// never resets it.
//
// The MemStats read happens under the mutex: concurrent scrapes would otherwise
// interleave lastGC updates and over-count the GC total.
func (m *Metrics) RefreshRuntimeGauges() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gauges == nil {
		m.gauges = map[string]int64{}
	}
	if m.counters == nil {
		m.counters = map[string]int64{}
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.gauges["relando_engine_go_goroutines"] = int64(runtime.NumGoroutine())
	m.gauges["relando_engine_go_heap_alloc_bytes"] = int64(ms.HeapAlloc)
	m.gauges["relando_engine_go_heap_sys_bytes"] = int64(ms.HeapSys)
	m.gauges["relando_engine_go_sys_bytes"] = int64(ms.Sys)
	// MemStats.NumGC is monotonic for the process lifetime (it is never
	// reset), so folding the delta into the exposed total is always
	// non-negative and needs no wrap branch.
	if cycles := uint64(ms.NumGC); cycles >= m.lastGC {
		m.counters["relando_engine_go_gc_cycles_total"] += int64(cycles - m.lastGC)
		m.lastGC = cycles
	}
}

// Snapshot returns a copy of the current counters and gauges.
func (m *Metrics) Snapshot() (map[string]int64, map[string]int64) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	counters := make(map[string]int64, len(m.counters))
	for k, v := range m.counters {
		counters[k] = v
	}
	gauges := make(map[string]int64, len(m.gauges))
	for k, v := range m.gauges {
		gauges[k] = v
	}
	return counters, gauges
}

// FloatSnapshot returns a copy of the current fractional gauges.
func (m *Metrics) FloatSnapshot() map[string]float64 {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	floats := make(map[string]float64, len(m.floats))
	for k, v := range m.floats {
		floats[k] = v
	}
	return floats
}

// WritePrometheus writes the registry in Prometheus text exposition format.
// Labels are already part of the stored series name.
func (m *Metrics) WritePrometheus(w io.Writer) {
	counters, gauges := m.Snapshot()
	floats := m.FloatSnapshot()
	keys := make([]string, 0, len(counters)+len(gauges)+len(floats))
	for key := range counters {
		keys = append(keys, key)
	}
	for key := range gauges {
		keys = append(keys, key)
	}
	for key := range floats {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if value, ok := floats[key]; ok {
			_, _ = fmt.Fprintf(w, "%s %s\n", key, strconv.FormatFloat(value, 'g', -1, 64))
			continue
		}
		if value, ok := counters[key]; ok {
			_, _ = fmt.Fprintf(w, "%s %d\n", key, value)
			continue
		}
		_, _ = fmt.Fprintf(w, "%s %d\n", key, gauges[key])
	}
}

func renderSeries(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(name)
	b.WriteByte('{')
	for i, key := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(key)
		b.WriteString(`="`)
		b.WriteString(escapeLabel(labels[key]))
		b.WriteByte('"')
	}
	b.WriteByte('}')
	return b.String()
}

func escapeLabel(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	value = strings.ReplaceAll(value, "\n", `\n`)
	return value
}
