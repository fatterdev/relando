package httpserver

import (
	"bytes"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestMetricsCountersAndPrometheus(t *testing.T) {
	m := NewMetrics()
	m.Inc("relando_engine_ticks_total")
	m.Add("relando_engine_ticks_total", 2)
	m.IncLabel("relando_engine_http_requests_total", map[string]string{"status": "200", "method": "GET"})
	m.SetGauge("relando_engine_start_time_seconds", 123)

	counters, gauges := m.Snapshot()
	if counters["relando_engine_ticks_total"] != 3 {
		t.Fatalf("ticks counter = %d, want 3", counters["relando_engine_ticks_total"])
	}
	if gauges["relando_engine_start_time_seconds"] != 123 {
		t.Fatalf("start gauge = %d, want 123", gauges["relando_engine_start_time_seconds"])
	}

	var buf bytes.Buffer
	m.WritePrometheus(&buf)
	out := buf.String()
	for _, want := range []string{
		"relando_engine_ticks_total 3",
		`relando_engine_http_requests_total{method="GET",status="200"} 1`,
		"relando_engine_start_time_seconds 123",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("metrics output missing %q:\n%s", want, out)
		}
	}
}

func TestMetricsLabelEscaping(t *testing.T) {
	m := NewMetrics()
	m.IncLabel("relando_engine_test_total", map[string]string{"path": "a\"b\\c\nd"})
	var buf bytes.Buffer
	m.WritePrometheus(&buf)
	if !strings.Contains(buf.String(), `path="a\"b\\c\nd"`) {
		t.Fatalf("label escaping failed:\n%s", buf.String())
	}
}

// Fractional gauges keep sub-second precision and take precedence over an
// integer gauge with the same series name.
func TestMetricsFloatGauge(t *testing.T) {
	m := NewMetrics()
	m.SetGauge("relando_engine_test_seconds", 9)
	m.SetGaugeFloat("relando_engine_test_seconds", 0.125)
	m.SetGaugeFloat("relando_engine_test_ratio", 0)

	floats := m.FloatSnapshot()
	if got := floats["relando_engine_test_seconds"]; got != 0.125 {
		t.Fatalf("float snapshot = %v, want 0.125", got)
	}
	var buf bytes.Buffer
	m.WritePrometheus(&buf)
	out := buf.String()
	if !strings.Contains(out, "relando_engine_test_seconds 0.125\n") {
		t.Fatalf("float gauge not rendered with precision:\n%s", out)
	}
	if strings.Contains(out, "relando_engine_test_seconds 9\n") {
		t.Fatalf("integer and fractional series must not both be rendered:\n%s", out)
	}
	if !strings.Contains(out, "relando_engine_test_ratio 0\n") {
		t.Fatalf("zero float gauge missing:\n%s", out)
	}
}

func TestRuntimeGaugesRefreshAtScrape(t *testing.T) {
	m := NewMetrics()
	m.RefreshRuntimeGauges()
	var first bytes.Buffer
	m.WritePrometheus(&first)
	firstGC := metricValue(t, first.String(), "relando_engine_go_gc_cycles_total")

	m.RefreshRuntimeGauges()
	var second bytes.Buffer
	m.WritePrometheus(&second)
	out := second.String()
	for _, name := range []string{
		"relando_engine_go_goroutines",
		"relando_engine_go_heap_alloc_bytes",
		"relando_engine_go_heap_sys_bytes",
		"relando_engine_go_sys_bytes",
		"relando_engine_go_gc_cycles_total",
	} {
		value := metricValue(t, out, name)
		if value < 0 {
			t.Fatalf("%s = %d, want >= 0\n%s", name, value, out)
		}
	}
	if got := metricValue(t, out, "relando_engine_go_gc_cycles_total"); got < firstGC {
		t.Fatalf("gc cycles went backwards: first %d, second %d", firstGC, got)
	}
	if got := metricValue(t, out, "relando_engine_go_heap_alloc_bytes"); got == 0 {
		t.Fatalf("heap alloc gauge is zero, want a live sample\n%s", out)
	}
}

func TestFleetEvalCounters(t *testing.T) {
	s := &Server{Metrics: NewMetrics()}
	s.noteFleetEval(3)
	s.noteFleetEval(2)
	counters, _ := s.Metrics.Snapshot()
	if counters["relando_engine_fleet_evals_total"] != 2 {
		t.Fatalf("fleet evals = %d, want 2", counters["relando_engine_fleet_evals_total"])
	}
	if counters["relando_engine_fleet_eval_hosts_total"] != 5 {
		t.Fatalf("fleet eval hosts = %d, want 5", counters["relando_engine_fleet_eval_hosts_total"])
	}
	var buf bytes.Buffer
	s.Metrics.WritePrometheus(&buf)
	for _, want := range []string{
		"relando_engine_fleet_evals_total 2",
		"relando_engine_fleet_eval_hosts_total 5",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("metrics output missing %q:\n%s", want, buf.String())
		}
	}

	// A nil registry and a nil server must stay safe no-ops.
	var nilServer *Server
	nilServer.noteFleetEval(1)
	(&Server{}).noteFleetEval(1)
}

// TestRuntimeGaugesConcurrentRefresh pins the GC counter against concurrent
// scrapes: MemStats.NumGC is monotonic, so the exposed total must be
// non-decreasing and must equal the last observed NumGC exactly.
func TestRuntimeGaugesConcurrentRefresh(t *testing.T) {
	m := NewMetrics()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				m.RefreshRuntimeGauges()
			}
		}()
	}
	wg.Wait()
	counters, _ := m.Snapshot()
	afterConcurrent := counters["relando_engine_go_gc_cycles_total"]

	// The counter after a controlled refresh equals NumGC read inside that
	// refresh, so it lies between the test's own reads around it.
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	m.RefreshRuntimeGauges()
	counters, _ = m.Snapshot()
	final := counters["relando_engine_go_gc_cycles_total"]
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	if final < afterConcurrent {
		t.Fatalf("gc total went backwards: %d -> %d", afterConcurrent, final)
	}
	if final < int64(before.NumGC) || final > int64(after.NumGC) {
		t.Fatalf("gc total %d outside the test's NumGC window [%d,%d]", final, before.NumGC, after.NumGC)
	}
}

// metricValue reads one unlabeled series value from Prometheus text output.
func metricValue(t *testing.T, out, name string) int64 {
	t.Helper()
	prefix := name + " "
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		raw := strings.TrimSpace(strings.TrimPrefix(line, prefix))
		var value int64
		if _, err := fmt.Sscanf(raw, "%d", &value); err != nil {
			t.Fatalf("metric %s value %q: %v", name, raw, err)
		}
		return value
	}
	t.Fatalf("metrics output missing %q:\n%s", name, out)
	return 0
}

func TestStatusRecorderKeepsStatus(t *testing.T) {
	rec := &statusRecorder{ResponseWriter: &discardWriter{}, status: 200}
	rec.WriteHeader(418)
	if rec.status != 418 {
		t.Fatalf("status = %d, want 418", rec.status)
	}
}

type discardWriter struct{}

func (discardWriter) Header() http.Header       { return http.Header{} }
func (discardWriter) Write([]byte) (int, error) { return 0, nil }
func (discardWriter) WriteHeader(int)           {}
