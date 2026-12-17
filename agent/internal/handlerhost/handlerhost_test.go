package handlerhost

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/metrics"

	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

func counterValue(name string) int64 {
	return metrics.Current().Counters[name]
}

func labeledCounterValue(name, label string) int64 {
	return metrics.Current().LabeledCounters[name][label]
}

func TestRunOK(t *testing.T) {
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#handler",
		ExecRev: 1,
		Code:    okModule("ok"),
		Params:  []byte(`{"k":"v"}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out.Status != 0 {
		t.Fatalf("status = %d, want 0", out.Status)
	}
	if len(out.Logs) != 1 || out.Logs[0] != "ok" {
		t.Fatalf("logs = %v, want [ok]", out.Logs)
	}
}

func TestLogTruncation(t *testing.T) {
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#log",
		ExecRev: 1,
		Code:    payloadLogModule(capability.MaxLogBytes+128, false),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(out.Logs) != 1 {
		t.Fatalf("logs = %d, want 1", len(out.Logs))
	}
	if len(out.Logs[0]) != capability.MaxLogBytes {
		t.Fatalf("log length = %d, want %d (parent re-applies the cap)", len(out.Logs[0]), capability.MaxLogBytes)
	}
}

func TestFailCapture(t *testing.T) {
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#fail",
		ExecRev: 1,
		Code:    failModule("boom", 3),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "failed status=3: boom") {
		t.Fatalf("expected status/fail error, got %v", err)
	}
	if out.Status != 3 || out.Fail != "boom" {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestSecretRedaction(t *testing.T) {
	const value = "TOP_SECRET_VALUE_999"
	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	broker := testBroker(t, profile, secretEntry(), map[string]string{"dbCred": value})
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#secret",
		ExecRev: 1,
		Code:    secretCallModule("dbCred", 2048, 256, true),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapResolveSecret},
		Broker:  broker,
	})
	if err == nil {
		t.Fatal("expected the size-probe status error")
	}
	if out.Status != int32(len(value)) {
		t.Fatalf("status = %d, want %d", out.Status, len(value))
	}
	joined := strings.Join(out.Logs, "\n")
	if strings.Contains(joined, value) {
		t.Fatalf("secret leaked into captured logs: %q", joined)
	}
	if !strings.Contains(joined, capability.Redacted) {
		t.Fatalf("expected redaction marker in logs, got %q", joined)
	}
	if strings.Contains(err.Error(), value) {
		t.Fatalf("secret leaked into error: %v", err)
	}
}

func TestDeniedCapability(t *testing.T) {
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#deny",
		ExecRev: 1,
		Code:    callImportModule("fs_read", 6),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
		Broker:  testBroker(t, &capability.Profile{}, entry, nil),
	})
	if err == nil {
		t.Fatal("expected a denied status")
	}
	if out.Status != capability.StatusDenied {
		t.Fatalf("status = %d, want %d (parent re-checks the grant)", out.Status, capability.StatusDenied)
	}
	if strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("deny must not fail instantiation: %v", err)
	}
}

func TestUndeclaredImportFailsInstantiation(t *testing.T) {
	profile := &capability.Profile{Grant: []string{"fs_read"}}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	_, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#badimport",
		ExecRev: 1,
		Code:    badImportModule(),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
		Broker:  testBroker(t, profile, entry, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("expected undeclared import to fail instantiation, got %v", err)
	}
}

func TestHybridModulePerCallDeny(t *testing.T) {
	profile := &capability.Profile{Grant: []string{"fs_read", "fs_write_scoped"}}
	entry := capability.Entry{ID: "hybrid", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#hybrid",
		ExecRev: 1,
		Code:    hybridFSModule(),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead, packmanifest.CapFSWriteScoped},
		Broker:  testBroker(t, profile, entry, nil),
	})
	if err == nil {
		t.Fatal("expected the undeclared per-entry capability to be denied")
	}
	if out.Status != capability.StatusDenied {
		t.Fatalf("status = %d, want %d", out.Status, capability.StatusDenied)
	}
	if strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("hybrid union imports must instantiate: %v", err)
	}
}

func TestTrap(t *testing.T) {
	_, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#trap",
		ExecRev: 1,
		Code:    trapModule(),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "trap") {
		t.Fatalf("expected trap failure, got %v", err)
	}
}

func TestGuestTimeoutFailClosed(t *testing.T) {
	_, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#spin",
		ExecRev: 1,
		Code:    spinModule(),
		Params:  []byte(`{}`),
		Timeout: 300 * time.Millisecond,
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "canceled (context deadline exceeded)") {
		t.Fatalf("expected child-enforced timeout, got %v", err)
	}
}

func TestParentCancelCooperative(t *testing.T) {
	host := fakeHost(t, "cancelaware")
	before := counterValue("relando_agent_handler_host_kills_total")
	_, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#cancel",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Timeout: 200 * time.Millisecond,
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "timeout after") {
		t.Fatalf("expected parent timeout, got %v", err)
	}
	if delta := counterValue("relando_agent_handler_host_kills_total") - before; delta != 0 {
		t.Fatalf("cooperative cancel must not kill the child (kill delta %d)", delta)
	}
}

func TestParentKillOnUnresponsiveChild(t *testing.T) {
	host := fakeHost(t, "ignoreall")
	before := counterValue("relando_agent_handler_host_kills_total")
	_, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#kill",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Timeout: 200 * time.Millisecond,
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "timeout after") {
		t.Fatalf("expected parent timeout, got %v", err)
	}
	if delta := counterValue("relando_agent_handler_host_kills_total") - before; delta != 1 {
		t.Fatalf("unresponsive child must be killed exactly once (kill delta %d)", delta)
	}
}

func TestCrashBeforeHandshake(t *testing.T) {
	before := counterValue("relando_agent_handler_host_handshake_failures_total")
	_, err := fakeHost(t, "crash").Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#crash",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "handshake") {
		t.Fatalf("expected handshake failure, got %v", err)
	}
	if delta := counterValue("relando_agent_handler_host_handshake_failures_total") - before; delta < 1 {
		t.Fatalf("expected handshake failure metric, delta %d", delta)
	}
}

func TestBadFrameFailsClosed(t *testing.T) {
	_, err := fakeHost(t, "badframe").Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#badframe",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "frame size") {
		t.Fatalf("expected frame-size protocol failure, got %v", err)
	}
}

func TestHandshakeMismatchFailsClosed(t *testing.T) {
	_, err := fakeHost(t, "handshake-mismatch").Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#mismatch",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "handshake mismatch") {
		t.Fatalf("expected handshake mismatch failure, got %v", err)
	}
}

func TestLargeModuleChunking(t *testing.T) {
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#big",
		ExecRev: 1,
		Code:    paddedModule(2<<20 + 1), // > one 1 MiB frame
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		t.Fatalf("large module invocation: %v", err)
	}
	if out.Status != 0 {
		t.Fatalf("status = %d, want 0", out.Status)
	}
}

func TestResultCaptureAndCap(t *testing.T) {
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#result",
		ExecRev: 1,
		Code:    resultModule(`{"ok":1}`),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		t.Fatalf("result invocation: %v", err)
	}
	if string(out.Result) != `{"ok":1}` {
		t.Fatalf("result = %q", out.Result)
	}

	big := strings.Repeat("A", capability.MaxResultBytes+1024)
	out2, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#resultcap",
		ExecRev: 1,
		Code:    resultModule(`{"blob":"` + big + `"}`),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "failed status=-6") {
		t.Fatalf("expected result cap status -6, got status=%d err=%v", out2.Status, err)
	}
}

func TestNamedEntrypoint(t *testing.T) {
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:     "ext.test.pack@1#named",
		ExecRev:    1,
		Entrypoint: "handle_custom",
		Code:       namedModule("handle_custom"),
		Params:     []byte(`{}`),
		Broker:     testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		t.Fatalf("named entrypoint: %v", err)
	}
	if out.Status != 0 {
		t.Fatalf("status = %d", out.Status)
	}
	_, err = testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#named_default",
		ExecRev: 1,
		Code:    namedModule("handle_custom"),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err == nil || !strings.Contains(err.Error(), "missing required export") {
		t.Fatalf("expected default apply failure, got %v", err)
	}
}

func TestFSReadWriteRoundtrip(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := &capability.Profile{
		Grant: []string{"fs_read", "fs_write_scoped"},
		FS:    capability.FSConfig{Roots: map[string]string{"app": root}},
	}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead, packmanifest.CapFSWriteScoped}}

	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#fsread",
		ExecRev: 1,
		Code:    fsReadModule("app", "file.txt", 256),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
		Broker:  testBroker(t, profile, entry, nil),
	})
	// The fixture returns the fs_read byte count as the apply status, so a
	// nonzero status is expected (the runtime treats it as a failed step).
	if out.Status != int32(len("hello")) {
		t.Fatalf("fs_read status = %d, want %d (err=%v)", out.Status, len("hello"), err)
	}

	out, err = testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#fswrite",
		ExecRev: 1,
		Code:    fsWriteModule("app", "out.txt", "written"),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSWriteScoped},
		Broker:  testBroker(t, profile, entry, nil),
	})
	if err != nil || out.Status != 0 {
		t.Fatalf("fs_write status = %d, err = %v", out.Status, err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "out.txt")); err != nil || string(data) != "written" {
		t.Fatalf("written file = %q, %v", data, err)
	}

	denied, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#fsdeny",
		ExecRev: 1,
		Code:    fsReadModule("app", "file.txt", 256),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
		Broker:  testBroker(t, &capability.Profile{}, entry, nil),
	})
	if err == nil || denied.Status != capability.StatusDenied {
		t.Fatalf("denied fs_read status = %d err = %v", denied.Status, err)
	}
}

func TestStoreExecRoundtrip(t *testing.T) {
	handler := &fakeStoreHandler{}
	profile := &capability.Profile{
		Grant:  []string{"store_exec"},
		Stores: map[string]capability.StorePolicy{"appdb": {Driver: "sqlite", DSNSecret: "dbDsn"}},
	}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapStoreExec}}
	broker := testBroker(t, profile, entry, map[string]string{"dbDsn": "file:test.db"}, func(o *capability.BrokerOptions) {
		o.StoreHandler = handler
	})
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#store",
		ExecRev: 1,
		Code:    storeExecModule("appdb", `{"statements":[]}`),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapStoreExec},
		Broker:  broker,
	})
	if handler.calls != 1 {
		t.Fatalf("store handler calls = %d, want 1", handler.calls)
	}
	if out.Status <= 0 {
		t.Fatalf("expected the two-call response size, status = %d (err=%v)", out.Status, err)
	}
}

func TestHTTPRoundtrip(t *testing.T) {
	handler := &fakeHTTPHandler{}
	profile := &capability.Profile{Grant: []string{"net_http"}}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapNetHTTP}}
	broker := testBroker(t, profile, entry, nil, func(o *capability.BrokerOptions) {
		o.HTTPHandler = handler
	})
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#http",
		ExecRev: 1,
		Code:    httpRequestModule(`{"method":"GET","url":"http://127.0.0.1:19090/x"}`),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapNetHTTP},
		Broker:  broker,
	})
	if handler.calls != 1 {
		t.Fatalf("http handler calls = %d, want 1", handler.calls)
	}
	if handler.req.Method != "GET" || !strings.Contains(handler.req.URL, "127.0.0.1:19090") {
		t.Fatalf("http request = %+v", handler.req)
	}
	if out.Status <= 0 {
		t.Fatalf("expected the two-call response size, status = %d (err=%v)", out.Status, err)
	}
}

func TestToolRunRoundtrip(t *testing.T) {
	runner := &fakeToolRunner{}
	profile := &capability.Profile{
		Grant: []string{"tool_run"},
		Tools: map[string]capability.ToolPolicy{
			"psql": {
				Path:           filepath.Join(t.TempDir(), "tool.exe"),
				FixedArgs:      []string{"-X"},
				AllowFlags:     []string{"-c"},
				Timeout:        "5s",
				MaxOutputBytes: 64,
			},
		},
	}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapToolRun}}
	broker := testBroker(t, profile, entry, nil, func(o *capability.BrokerOptions) {
		o.ToolRunner = runner
	})
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#tool",
		ExecRev: 1,
		Code:    toolRunModule("psql", `["-c","select 1"]`),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapToolRun},
		Broker:  broker,
	})
	if runner.calls != 1 {
		t.Fatalf("tool runner calls = %d, want 1", runner.calls)
	}
	if out.Status != 2 { // len("ok")
		t.Fatalf("tool_run size probe = %d, want 2 (err=%v)", out.Status, err)
	}
}

func TestTCPConnectRead(t *testing.T) {
	handler := &fakeTCPHandler{}
	profile := &capability.Profile{
		Grant: []string{"net_tcp"},
		Net: capability.NetConfig{TCP: capability.TCPPolicy{
			Allow:    []capability.TCPAllow{{Host: "device.local", Port: 9000}},
			MaxConns: 2,
			MaxBytes: 1024,
			Timeout:  "5s",
		}},
	}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapNetTCP}}
	broker := testBroker(t, profile, entry, nil, func(o *capability.BrokerOptions) {
		o.TCPHandler = handler
	})
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#tcp",
		ExecRev: 1,
		Code:    tcpConnectReadModule("device.local", 9000, 0),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapNetTCP},
		Broker:  broker,
	})
	if handler.calls != 1 {
		t.Fatalf("tcp handler calls = %d, want 1", handler.calls)
	}
	if out.Status != 5 { // len("hello")
		t.Fatalf("tcp read status = %d, want 5 (err=%v)", out.Status, err)
	}
}

func TestPreflightModule(t *testing.T) {
	host := testHost(t)
	ctx := context.Background()
	if err := host.PreflightModule(ctx, okModule(""), "", "apply", nil, false); err != nil {
		t.Fatalf("preflight ok module: %v", err)
	}
	if err := host.PreflightModule(ctx, namedModule("handle_custom"), "", "apply", nil, false); err == nil || !strings.Contains(err.Error(), "missing required export") {
		t.Fatalf("expected missing export failure, got %v", err)
	}
	if err := host.PreflightModule(ctx, badImportModule(), "", "apply", []packmanifest.Capability{packmanifest.CapFSRead}, false); err == nil || !strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("expected instantiate failure, got %v", err)
	}
	if err := host.PreflightModule(ctx, okModule(""), strings.Repeat("0", 64), "apply", nil, false); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("expected hash mismatch failure, got %v", err)
	}
}

func TestChildEnvMinimal(t *testing.T) {
	t.Setenv("AGENT_SECRET_X", "leak")
	env := childEnv(nil, &platformLimits{})
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "AGENT_") || strings.Contains(joined, "ENGINE_") || strings.Contains(joined, "leak") {
		t.Fatalf("child env must be minimal, got %v", env)
	}
	found := false
	for _, kv := range env {
		if kv == EnvChild+"=1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("child env missing %s=1: %v", EnvChild, env)
	}
}

// --- dual-path parity matrix ---

type dualCase struct {
	name    string
	code    []byte
	imports []packmanifest.Capability
	profile *capability.Profile
	entry   capability.Entry
	secrets map[string]string
}

func runDual(t *testing.T, tc dualCase, inProcess bool) (wasmrun.Outcome, error) {
	t.Helper()
	broker := testBroker(t, tc.profile, tc.entry, tc.secrets)
	inv := wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#" + tc.name,
		ExecRev: 1,
		Code:    tc.code,
		Params:  []byte(`{}`),
		Imports: tc.imports,
		Broker:  broker,
	}
	if inProcess {
		return wasmrun.Invoke(context.Background(), inv)
	}
	host := testHost(t)
	host.MemoryLimitMB = DefaultMemoryLimitMB
	return host.Run(context.Background(), inv)
}

// TestDualPathParity runs the same fixture matrix through the in-process
// runner and the subprocess handler host and compares the guest-visible
// outcomes (isolation review §6 step 6).
func TestDualPathParity(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	fsProfile := &capability.Profile{
		Grant:   []string{"fs_read", "fs_write_scoped", "resolve_secret"},
		FS:      capability.FSConfig{Roots: map[string]string{"app": root}},
		Secrets: []string{"dbCred"},
	}
	const secretValue = "TOP_SECRET_VALUE_999"

	cases := []dualCase{
		{
			name: "ok", code: okModule("ok"),
			profile: &capability.Profile{}, entry: capability.Entry{},
		},
		{
			name: "fail", code: failModule("boom", 3),
			profile: &capability.Profile{}, entry: capability.Entry{},
		},
		{
			name: "secret_size_probe", code: secretCallModule("dbCred", 0, 0, false),
			profile: fsProfile, entry: secretEntry(), secrets: map[string]string{"dbCred": secretValue},
		},
		{
			name: "secret_redaction", code: secretCallModule("dbCred", 2048, 256, true),
			profile: fsProfile, entry: secretEntry(), secrets: map[string]string{"dbCred": secretValue},
		},
		{
			name: "denied", code: callImportModule("fs_read", 6),
			profile: &capability.Profile{},
			entry:   capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}},
			imports: []packmanifest.Capability{packmanifest.CapFSRead},
		},
		{
			name: "fs_read", code: fsReadModule("app", "file.txt", 256),
			profile: fsProfile,
			entry:   capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}},
			imports: []packmanifest.Capability{packmanifest.CapFSRead},
		},
		{
			name: "result", code: resultModule(`{"ok":1}`),
			profile: &capability.Profile{}, entry: capability.Entry{},
		},
		{
			name: "hybrid_deny", code: hybridFSModule(),
			profile: &capability.Profile{Grant: []string{"fs_read", "fs_write_scoped"}},
			entry:   capability.Entry{ID: "hybrid", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}},
			imports: []packmanifest.Capability{packmanifest.CapFSRead, packmanifest.CapFSWriteScoped},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inOut, inErr := runDual(t, tc, true)
			subOut, subErr := runDual(t, tc, false)
			if inOut.Status != subOut.Status {
				t.Fatalf("status mismatch: in-process %d, subprocess %d (errs: %v / %v)", inOut.Status, subOut.Status, inErr, subErr)
			}
			if inOut.Fail != subOut.Fail {
				t.Fatalf("fail mismatch: %q vs %q", inOut.Fail, subOut.Fail)
			}
			if string(inOut.Result) != string(subOut.Result) {
				t.Fatalf("result mismatch: %q vs %q", inOut.Result, subOut.Result)
			}
			if strings.Join(inOut.Logs, "\n") != strings.Join(subOut.Logs, "\n") {
				t.Fatalf("logs mismatch: %v vs %v", inOut.Logs, subOut.Logs)
			}
			if (inErr == nil) != (subErr == nil) {
				t.Fatalf("error presence mismatch: in-process %v, subprocess %v", inErr, subErr)
			}
		})
	}

	t.Run("trap", func(t *testing.T) {
		tc := dualCase{name: "trap", code: trapModule(), profile: &capability.Profile{}, entry: capability.Entry{}}
		_, inErr := runDual(t, tc, true)
		_, subErr := runDual(t, tc, false)
		if inErr == nil || subErr == nil {
			t.Fatalf("trap must fail both paths: %v / %v", inErr, subErr)
		}
		if !strings.Contains(inErr.Error(), "trap") || !strings.Contains(subErr.Error(), "trap") {
			t.Fatalf("trap errors = %v / %v", inErr, subErr)
		}
	})
}

// TestPreflightSameContract proves preflight and invocation agree on the
// module contract: a module that fails child preflight fails execution too,
// and vice versa.
func TestPreflightSameContract(t *testing.T) {
	host := testHost(t)
	ctx := context.Background()
	for _, code := range [][]byte{okModule(""), trapModule(), namedModule("handle_custom")} {
		preErr := host.PreflightModule(ctx, code, "", "apply", nil, false)
		_, runErr := host.Run(ctx, wasmrun.Invocation{
			ExecID:  fmt.Sprintf("ext.test.pack@1#contract.%d", len(code)),
			ExecRev: 1,
			Code:    code,
			Params:  []byte(`{}`),
			Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
		})
		if (preErr == nil) != (runErr == nil) {
			// A trap module passes preflight (valid contract) but fails at
			// run time by design; anything else must agree.
			if strings.Contains(fmt.Sprint(runErr), "trap") {
				continue
			}
			t.Fatalf("preflight/run contract disagreement: preflight %v, run %v", preErr, runErr)
		}
	}
}
