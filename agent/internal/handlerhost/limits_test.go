package handlerhost

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
)

// TestRequireOSLimitsRun proves the high-risk/unsigned route can require the
// platform OS limits: the Windows job object always applies; on Linux the
// cgroup v2 caps must be available or the invocation fails closed (the test
// skips only when the developer environment lacks a writable cgroup v2).
func TestRequireOSLimitsRun(t *testing.T) {
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:          "ext.test.pack@1#oslimits",
		ExecRev:         1,
		Code:            okModule(""),
		Params:          []byte(`{}`),
		RequireOSLimits: true,
		Broker:          testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		if runtime.GOOS == "linux" && (strings.Contains(err.Error(), "cgroup v2 limits required") ||
			strings.Contains(err.Error(), "required for this invocation but unavailable")) {
			t.Skipf("full Linux sandbox unavailable in this environment: %v", err)
		}
		t.Fatalf("require OS limits run: %v", err)
	}
	if out.Status != 0 {
		t.Fatalf("status = %d", out.Status)
	}
}

// TestPeakMemoryMetric proves the post-exit peak-memory gauge is populated for
// a real child invocation (Windows peak working set, Linux ru_maxrss).
func TestPeakMemoryMetric(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("peak-memory metric is implemented for Windows and Linux")
	}
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#peak",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		t.Fatalf("peak-memory run: %v", err)
	}
	if out.Status != 0 {
		t.Fatalf("status = %d", out.Status)
	}
	peak := metrics.Current().Gauges["relando_agent_handler_host_peak_memory_bytes"]
	if peak <= 0 {
		t.Fatalf("peak memory gauge = %d, want > 0", peak)
	}
}
