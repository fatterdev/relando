package metrics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSnapshotAndWriteFile(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Inc("relando_agent_ticks_total")
	Add("relando_agent_ticks_total", 2)
	SetGauge("relando_agent_compile_cache_enabled", 1)
	SetLabel("pack_trust", "required")

	snap := Current()
	if snap.Counters["relando_agent_ticks_total"] != 3 {
		t.Fatalf("ticks = %d, want 3", snap.Counters["relando_agent_ticks_total"])
	}
	if snap.Gauges["relando_agent_compile_cache_enabled"] != 1 {
		t.Fatalf("cache gauge = %d, want 1", snap.Gauges["relando_agent_compile_cache_enabled"])
	}
	if snap.Labels["pack_trust"] != "required" {
		t.Fatalf("label = %q", snap.Labels["pack_trust"])
	}

	path := filepath.Join(t.TempDir(), "metrics.json")
	if err := WriteFile(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Snapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Counters["relando_agent_ticks_total"] != 3 {
		t.Fatalf("written ticks = %d, want 3", got.Counters["relando_agent_ticks_total"])
	}
}

func TestWriteFileEmptyPathIsNoop(t *testing.T) {
	if err := WriteFile(""); err != nil {
		t.Fatalf("empty path: %v", err)
	}
}

func TestSortedCounterNames(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Inc("b")
	Inc("a")
	names := SortedCounterNames()
	if len(names) != 2 || names[0] != "a" || names[1] != "b" {
		t.Fatalf("names = %v", names)
	}
}

// TestLabeledCounters pins the per-label dimensions: AddLabeled/IncLabeled
// aggregate per label, the flat counter stays a separate aggregate, and
// Current exposes the labeled map.
func TestLabeledCounters(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	IncLabeled("relando_agent_handler_sandbox_fallbacks_total", "cgroup_only")
	IncLabeled("relando_agent_handler_sandbox_fallbacks_total", "cgroup_only")
	AddLabeled("relando_agent_handler_sandbox_fallbacks_total", "process_group", 3)
	AddLabeled("relando_agent_handler_sandbox_setup_failures_total", "appcontainer", 1)

	snap := Current()
	fallbacks := snap.LabeledCounters["relando_agent_handler_sandbox_fallbacks_total"]
	if fallbacks["cgroup_only"] != 2 {
		t.Fatalf("cgroup_only = %d, want 2", fallbacks["cgroup_only"])
	}
	if fallbacks["process_group"] != 3 {
		t.Fatalf("process_group = %d, want 3", fallbacks["process_group"])
	}
	failures := snap.LabeledCounters["relando_agent_handler_sandbox_setup_failures_total"]
	if failures["appcontainer"] != 1 {
		t.Fatalf("appcontainer = %d, want 1", failures["appcontainer"])
	}
	// The flat aggregate is independent: callers that want both increment both.
	if got := snap.Counters["relando_agent_handler_sandbox_fallbacks_total"]; got != 0 {
		t.Fatalf("flat fallback counter = %d, want 0 (labeled only)", got)
	}
	// Empty names/labels and zero deltas are no-ops.
	AddLabeled("", "x", 1)
	AddLabeled("x", "", 1)
	AddLabeled("x", "y", 0)
	if _, ok := Current().LabeledCounters["x"]; ok {
		t.Fatal("invalid labeled counter was recorded")
	}
}

// TestLabeledCountersJSONRoundTrip proves the labeled map survives WriteFile and
// that the existing flat counters keep their shape.
func TestLabeledCountersJSONRoundTrip(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Inc("relando_agent_handler_sandbox_fallbacks_total")
	IncLabeled("relando_agent_handler_sandbox_fallbacks_total", "cgroup_only")
	SetLabel("handler_sandbox", "namespaces_seccomp")

	path := filepath.Join(t.TempDir(), "metrics.json")
	if err := WriteFile(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Snapshot
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Counters["relando_agent_handler_sandbox_fallbacks_total"] != 1 {
		t.Fatalf("flat counter = %d, want 1", got.Counters["relando_agent_handler_sandbox_fallbacks_total"])
	}
	if got.LabeledCounters["relando_agent_handler_sandbox_fallbacks_total"]["cgroup_only"] != 1 {
		t.Fatalf("labeled counter = %v, want cgroup_only=1", got.LabeledCounters)
	}
	if got.Labels["handler_sandbox"] != "namespaces_seccomp" {
		t.Fatalf("handler_sandbox label = %q", got.Labels["handler_sandbox"])
	}
}

// TestLabeledCountersOmittedWhenEmpty keeps the JSON backward compatible: a
// snapshot with no labeled counter does not grow a labeledCounters key.
func TestLabeledCountersOmittedWhenEmpty(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	Inc("relando_agent_ticks_total")
	data, err := json.Marshal(Current())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["labeledCounters"]; ok {
		t.Fatalf("empty snapshot unexpectedly contains labeledCounters: %s", data)
	}
}

// TestLabeledCountersReset proves Reset clears labeled dimensions.
func TestLabeledCountersReset(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	IncLabeled("relando_agent_handler_sandbox_fallbacks_total", "cgroup_only")
	Reset()
	if snap := Current(); len(snap.LabeledCounters) != 0 {
		t.Fatalf("labeled counters survived Reset: %v", snap.LabeledCounters)
	}
	IncLabeled("relando_agent_handler_sandbox_fallbacks_total", "cgroup_only")
	if got := Current().LabeledCounters["relando_agent_handler_sandbox_fallbacks_total"]["cgroup_only"]; got != 1 {
		t.Fatalf("post-reset cgroup_only = %d, want 1", got)
	}
}

// TestLabeledCountersCopyIsolation proves Current deep-copies the labeled maps:
// mutating a snapshot must not affect the registry (or another snapshot).
func TestLabeledCountersCopyIsolation(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	IncLabeled("relando_agent_handler_sandbox_fallbacks_total", "cgroup_only")

	first := Current()
	first.LabeledCounters["relando_agent_handler_sandbox_fallbacks_total"]["cgroup_only"] = 99
	first.LabeledCounters["injected"] = map[string]int64{"x": 1}

	second := Current()
	if got := second.LabeledCounters["relando_agent_handler_sandbox_fallbacks_total"]["cgroup_only"]; got != 1 {
		t.Fatalf("registry mutated through snapshot: cgroup_only = %d, want 1", got)
	}
	if _, ok := second.LabeledCounters["injected"]; ok {
		t.Fatal("snapshot map injection reached the registry")
	}
}

// TestLabeledCountersConcurrent exercises the mutex under -race.
func TestLabeledCountersConcurrent(t *testing.T) {
	Reset()
	t.Cleanup(Reset)
	const workers = 8
	const perWorker = 100
	done := make(chan struct{}, workers)
	for i := 0; i < workers; i++ {
		go func() {
			for j := 0; j < perWorker; j++ {
				IncLabeled("relando_agent_handler_sandbox_fallbacks_total", "cgroup_only")
				Inc("relando_agent_handler_sandbox_fallbacks_total")
				_ = Current()
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < workers; i++ {
		<-done
	}
	snap := Current()
	if got := snap.LabeledCounters["relando_agent_handler_sandbox_fallbacks_total"]["cgroup_only"]; got != workers*perWorker {
		t.Fatalf("cgroup_only = %d, want %d", got, workers*perWorker)
	}
	if got := snap.Counters["relando_agent_handler_sandbox_fallbacks_total"]; got != workers*perWorker {
		t.Fatalf("flat counter = %d, want %d", got, workers*perWorker)
	}
}
