package executor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/handlerhost"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// fakeHostRunner is the handlerhost.Runner test seam: it records routing
// without spawning a child. The isolation config still requires HostPath to
// be set (the routing gate); the path itself is never touched.
type fakeHostRunner struct {
	calls          int
	preflightCalls int
	err            error
}

func (f *fakeHostRunner) Run(context.Context, wasmrun.Invocation) (wasmrun.Outcome, error) {
	f.calls++
	if f.err != nil {
		return wasmrun.Outcome{}, f.err
	}
	return wasmrun.Outcome{Status: 0, Logs: []string{"fake-subprocess"}}, nil
}

func (f *fakeHostRunner) PreflightModule(context.Context, []byte, string, string, []packmanifest.Capability, bool) error {
	f.preflightCalls++
	return f.err
}

// loadWasmFixture reads a wasmrun testdata fixture from the executor tests.
func loadWasmFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "wasmrun", "testdata", name))
	if err != nil {
		t.Fatalf("read wasm fixture %s: %v", name, err)
	}
	return data
}

func TestInvocationHighRisk(t *testing.T) {
	cases := []struct {
		name    string
		caps    []packmanifest.Capability
		imports []packmanifest.Capability
		want    bool
	}{
		{"low caps", []packmanifest.Capability{packmanifest.CapFSRead}, nil, false},
		{"high entry capability", []packmanifest.Capability{packmanifest.CapStoreExec}, nil, true},
		{"high module import only", nil, []packmanifest.Capability{packmanifest.CapNetHTTP}, true},
		{"medium import", nil, []packmanifest.Capability{packmanifest.CapResolveSecret}, false},
	}
	for _, tc := range cases {
		if got := invocationHighRisk(tc.caps, tc.imports); got != tc.want {
			t.Fatalf("%s: highRisk = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestInvokePackWasmRoutes(t *testing.T) {
	t.Setenv(capability.EnvPackHandlers, "1")
	ctx := context.Background()
	code := loadWasmFixture(t, "apply_ok.wasm")
	newInv := func() wasmrun.Invocation {
		return wasmrun.Invocation{
			ExecID:  "exec.test",
			ExecRev: 1,
			Code:    code,
			Params:  []byte(`{"k":"v"}`),
			Broker: capability.NewBroker(capability.BrokerOptions{
				Profile: &capability.Profile{},
				Logf:    func(string, ...any) {},
			}),
		}
	}

	fake := &fakeHostRunner{}
	sub := &Runner{
		Isolation:   handlerhost.Config{Mode: handlerhost.ModeSubprocess, HostPath: "injected"},
		HandlerHost: fake,
	}
	if _, err := sub.invokePackWasm(ctx, newInv(), false, false); err != nil {
		t.Fatalf("subprocess route: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("fake host calls = %d, want 1", fake.calls)
	}

	inproc := &Runner{HandlerHost: fake}
	if _, err := inproc.invokePackWasm(ctx, newInv(), true, false); err != nil {
		t.Fatalf("in-process route: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("in-process route must not call the host (calls = %d)", fake.calls)
	}

	auto := &Runner{
		Isolation:   handlerhost.Config{Mode: handlerhost.ModeAuto, HostPath: "injected"},
		HandlerHost: fake,
	}
	if _, err := auto.invokePackWasm(ctx, newInv(), false, false); err != nil {
		t.Fatalf("auto low-risk route: %v", err)
	}
	if fake.calls != 1 {
		t.Fatalf("auto low-risk must stay in process (calls = %d)", fake.calls)
	}
	if _, err := auto.invokePackWasm(ctx, newInv(), true, false); err != nil {
		t.Fatalf("auto high-risk route: %v", err)
	}
	if fake.calls != 2 {
		t.Fatalf("auto high-risk must route to the host (calls = %d)", fake.calls)
	}
	if _, err := auto.invokePackWasm(ctx, newInv(), false, true); err != nil {
		t.Fatalf("auto unsigned route: %v", err)
	}
	if fake.calls != 3 {
		t.Fatalf("auto unsigned low-risk must route to the host (calls = %d)", fake.calls)
	}

	missing := &Runner{Isolation: handlerhost.Config{Mode: handlerhost.ModeSubprocess}}
	if _, err := missing.invokePackWasm(ctx, newInv(), false, false); err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("subprocess without a child binary must fail closed, got %v", err)
	}

	autoMissing := &Runner{Isolation: handlerhost.Config{Mode: handlerhost.ModeAuto}}
	if _, err := autoMissing.invokePackWasm(ctx, newInv(), true, false); err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("auto high-risk without a child binary must fail closed, got %v", err)
	}
	if _, err := autoMissing.invokePackWasm(ctx, newInv(), false, true); err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("auto unsigned without a child binary must fail closed, got %v", err)
	}
}

func TestInvokePackWasmRequiresHandlerGate(t *testing.T) {
	t.Setenv(capability.EnvPackHandlers, "")
	fake := &fakeHostRunner{}
	run := &Runner{
		Isolation:   handlerhost.Config{Mode: handlerhost.ModeSubprocess, HostPath: "injected"},
		HandlerHost: fake,
	}
	_, err := run.invokePackWasm(context.Background(), wasmrun.Invocation{
		ExecID:  "exec.gated",
		ExecRev: 1,
		Code:    loadWasmFixture(t, "apply_ok.wasm"),
		Params:  []byte(`{}`),
		Broker:  capability.NewBroker(capability.BrokerOptions{Logf: func(string, ...any) {}}),
	}, false, false)
	if err == nil || !strings.Contains(err.Error(), capability.EnvPackHandlers) {
		t.Fatalf("expected the feature gate failure, got %v", err)
	}
	if fake.calls != 0 {
		t.Fatalf("gate must fail before routing (calls = %d)", fake.calls)
	}
}

func TestChildPreflightRoutes(t *testing.T) {
	fake := &fakeHostRunner{}
	auto := &Runner{
		Isolation:   handlerhost.Config{Mode: handlerhost.ModeAuto, HostPath: "injected"},
		HandlerHost: fake,
	}
	low := packruntime.HandlerRef{PackSigned: true, Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	child, err := auto.childPreflight(low, nil)
	if err != nil || child != nil {
		t.Fatalf("auto signed low-risk preflight must stay in process, child = %v err = %v", child, err)
	}
	unsignedLow := packruntime.HandlerRef{Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	child, err = auto.childPreflight(unsignedLow, nil)
	if err != nil || child == nil {
		t.Fatalf("auto unsigned low-risk preflight must route to the child, child = %v err = %v", child, err)
	}
	high := packruntime.HandlerRef{Capabilities: []packmanifest.Capability{packmanifest.CapStoreExec}}
	child, err = auto.childPreflight(high, nil)
	if err != nil || child == nil {
		t.Fatalf("auto high-risk preflight must route to the child, child = %v err = %v", child, err)
	}
	highImport := packruntime.HandlerRef{Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	child, err = auto.childPreflight(highImport, []packmanifest.Capability{packmanifest.CapNetTCP})
	if err != nil || child == nil {
		t.Fatalf("high-risk module import must route preflight to the child, child = %v err = %v", child, err)
	}

	noPath := &Runner{Isolation: handlerhost.Config{Mode: handlerhost.ModeAuto}}
	if _, err := noPath.childPreflight(high, nil); err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("auto high-risk without a child binary must fail closed, got %v", err)
	}
}
