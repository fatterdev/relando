package handlerhost

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// readCanaryReport reads a probe report written by the test child.
func readCanaryReport(t *testing.T, path string) canaryReport {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read canary report: %v", err)
	}
	var report canaryReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode canary report: %v", err)
	}
	return report
}

// readOrphanReport reads the orphan child's pid report.
func readOrphanReport(t *testing.T, path string) orphanReport {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read orphan report: %v", err)
	}
	var report orphanReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode orphan report: %v", err)
	}
	return report
}

// sameCanaryPath compares paths case-insensitively on Windows and after
// cleaning on every platform.
func sameCanaryPath(a, b string) bool {
	aa, errA := filepath.Abs(a)
	bb, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return a == b
	}
	aa, bb = filepath.Clean(aa), filepath.Clean(bb)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(aa, bb)
	}
	return aa == bb
}

// assertNoSentinel proves a canary value never reached a host surface.
func assertNoSentinel(t *testing.T, out wasmrun.Outcome, err error, sentinel string) {
	t.Helper()
	if joined := strings.Join(out.Logs, "\n"); strings.Contains(joined, sentinel) {
		t.Fatalf("sentinel leaked into logs: %q", joined)
	}
	if strings.Contains(string(out.Result), sentinel) {
		t.Fatalf("sentinel leaked into result: %q", out.Result)
	}
	if strings.Contains(out.Fail, sentinel) {
		t.Fatalf("sentinel leaked into fail: %q", out.Fail)
	}
	if err != nil && strings.Contains(err.Error(), sentinel) {
		t.Fatalf("sentinel leaked into error: %v", err)
	}
}

// waitForProcessDeath polls the platform liveness probe until pid is gone.
func waitForProcessDeath(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		alive, supported, err := canaryProcessAlive(pid)
		if err != nil {
			t.Fatalf("process liveness %d: %v", pid, err)
		}
		if !supported {
			return
		}
		if !alive {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("process %d still alive after %s", pid, timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// driveProbeParent performs the parent side of one probe-child exchange. The
// caller configures the exec.Cmd (env and any inherited handle), so the same
// helper serves the negative and positive handle canaries.
func driveProbeParent(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	driveProbeExchange(t, stdout, stdin)
}

// driveProbeExchange performs the parent side of one probe-child exchange
// over pre-started stdio, so tests can drive a platform launcher directly.
func driveProbeExchange(t *testing.T, stdout io.Reader, stdin io.Writer) {
	t.Helper()
	fr := newFrameReader(stdout)
	fw := newFrameWriter(stdin)
	typ, body, err := fr.readWithTimeout(handshakeTimeout)
	if err != nil {
		t.Fatalf("probe hello: %v", err)
	}
	if typ != FrameHello {
		t.Fatalf("probe hello frame = 0x%02x", byte(typ))
	}
	var hello HelloMsg
	if err := decodeStrict(body, &hello); err != nil {
		t.Fatalf("probe hello decode: %v", err)
	}
	if err := fw.writeJSON(FrameHelloOK, HelloMsg{
		Type:     "hello_ok",
		Protocol: ProtocolVersion,
		AgentAPI: AgentAPI,
		GuestABI: GuestABI,
		Build:    BuildID(),
	}); err != nil {
		t.Fatalf("probe hello_ok: %v", err)
	}

	module := okModule("")
	params := []byte(`{}`)
	if err := fw.writeJSON(FrameInvoke, InvokeMsg{
		Type:         "invoke",
		ID:           "inv-canary",
		ExecID:       "ext.test.pack@1#canary",
		ExecRev:      1,
		ModuleBytes:  len(module),
		ModuleHash:   sha256Hex(module),
		ModuleStream: StreamModule,
		ParamsBytes:  len(params),
		ParamsStream: StreamParams,
	}); err != nil {
		t.Fatalf("probe invoke: %v", err)
	}
	if err := fw.writeChunks(StreamModule, module); err != nil {
		t.Fatalf("probe module: %v", err)
	}
	if err := fw.writeChunks(StreamParams, params); err != nil {
		t.Fatalf("probe params: %v", err)
	}
	for {
		typ, body, err := fr.read()
		if err != nil {
			t.Fatalf("probe result: %v", err)
		}
		if typ != FrameResult {
			continue
		}
		var res ResultMsg
		if err := decodeStrict(body, &res); err != nil {
			t.Fatalf("probe result decode: %v", err)
		}
		if res.ID != "inv-canary" {
			t.Fatalf("probe result id = %q", res.ID)
		}
		return
	}
}

// TestCanaryNoInheritedHandleOrAgentEnv proves the child receives only stdio:
// the parent's open Agent key-file handle is invalid in the child, no AGENT_* /
// ENGINE_* variable is inherited, and the child starts in the temp directory.
func TestCanaryNoInheritedHandleOrAgentEnv(t *testing.T) {
	requireFullSandbox(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(keyPath, []byte("CANARY_KEY_MATERIAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := os.Open(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()

	t.Setenv("AGENT_KEY_FILE", keyPath)
	t.Setenv("AGENT_STATE_DB", filepath.Join(dir, "state.db"))
	t.Setenv("AGENT_SECRETS", `{"dbCred":"TOP_SECRET_VALUE_999"}`)

	root := sandboxRoot(t)
	reportChild, reportPath := sandboxReport(t, root, "canary")
	host := &Host{
		Path: os.Args[0],
		Env: []string{
			envTestChild + "=probe",
			envCanaryReport + "=" + reportChild,
			envCanaryHandle + "=" + strconv.FormatUint(uint64(key.Fd()), 10),
			envCanaryHandlePath + "=" + keyPath,
		},
		MemoryLimitMB: DefaultMemoryLimitMB,
		SandboxRoot:   root,
		Logf:          func(string, ...any) {},
	}
	out, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#canary",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		t.Fatalf("canary probe run: %v", err)
	}
	if out.Status != 0 {
		t.Fatalf("canary probe status = %d", out.Status)
	}

	report := readCanaryReport(t, reportPath)
	if report.ChildMarker != "1" {
		t.Fatalf("child marker = %q, want 1", report.ChildMarker)
	}
	if len(report.AgentEnv) != 0 {
		t.Fatalf("child inherited Agent environment: %v", report.AgentEnv)
	}
	if len(report.SecretEnv) != 0 {
		t.Fatalf("child inherited secret environment: %v", report.SecretEnv)
	}
	if report.HandleSupported {
		if report.HandleError != "" {
			t.Fatalf("handle probe failed: %s", report.HandleError)
		}
		if report.HandleValid {
			t.Fatalf("parent handle %s was inherited by the child", report.HandleValue)
		}
	}
	if !sameCanaryPath(report.CWD, sandboxTestCWD(t)) {
		t.Fatalf("child cwd = %q, want the sandbox working directory %q", report.CWD, sandboxTestCWD(t))
	}
}

// TestCanaryNoDirectAgentStateAccess proves a guest can reach files only
// through the broker and only below a configured root: the Agent key/SQLite
// paths are not roots, an undeclared fs import is absent at instantiation, and
// a WASI import is never provided.
func TestCanaryNoDirectAgentStateAccess(t *testing.T) {
	const sentinel = "CANARY_AGENT_STATE_SENTINEL_7f3a"
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "agent.key"), []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "state.db"), []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}

	profile := &capability.Profile{
		Grant: []string{"fs_read"},
		FS:    capability.FSConfig{Roots: map[string]string{"app": t.TempDir()}},
	}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	broker := testBroker(t, profile, entry, nil)
	ctx := context.Background()

	// The Agent state root is not configured: the broker denies the call.
	out, err := testHost(t).Run(ctx, wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#state",
		ExecRev: 1,
		Code:    fsReadModule("state", "agent.key", 256),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
		Broker:  broker,
	})
	if err == nil || out.Status != capability.StatusDenied {
		t.Fatalf("state read status = %d, err = %v; want denied", out.Status, err)
	}
	assertNoSentinel(t, out, err, sentinel)

	// An undeclared fs import is absent from the env module.
	if _, err := testHost(t).Run(ctx, wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#undeclared",
		ExecRev: 1,
		Code:    fsReadModule("state", "agent.key", 256),
		Params:  []byte(`{}`),
		Broker:  broker,
	}); err == nil || !strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("undeclared fs import must fail instantiation, got %v", err)
	}

	// WASI is never registered.
	if _, err := testHost(t).Run(ctx, wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#wasi",
		ExecRev: 1,
		Code:    wasiImportModule(),
		Params:  []byte(`{}`),
		Broker:  broker,
	}); err == nil || !strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("WASI import must fail instantiation, got %v", err)
	}
}

// TestCanarySecretOnlyViaBroker proves the three-way allowlist on the
// subprocess path and that logs, fail, and result are redacted.
func TestCanarySecretOnlyViaBroker(t *testing.T) {
	const value = "TOP_SECRET_VALUE_999"
	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	entry := secretEntry()
	ctx := context.Background()

	run := func(t *testing.T, broker *capability.Broker, code []byte) (wasmrun.Outcome, error) {
		t.Helper()
		return testHost(t).Run(ctx, wasmrun.Invocation{
			ExecID:  "ext.test.pack@1#secret-canary",
			ExecRev: 1,
			Code:    code,
			Params:  []byte(`{}`),
			Imports: []packmanifest.Capability{packmanifest.CapResolveSecret},
			Broker:  broker,
		})
	}

	t.Run("size probe", func(t *testing.T) {
		broker := testBroker(t, profile, entry, map[string]string{"dbCred": value})
		out, err := run(t, broker, secretCallModule("dbCred", 0, 0, false))
		if out.Status != int32(len(value)) {
			t.Fatalf("size probe status = %d, want %d (err=%v)", out.Status, len(value), err)
		}
	})

	t.Run("log redacted", func(t *testing.T) {
		broker := testBroker(t, profile, entry, map[string]string{"dbCred": value})
		out, err := run(t, broker, secretSinkModule("dbCred", value, "log"))
		if out.Status != int32(len(value)) {
			t.Fatalf("log status = %d, want %d (err=%v)", out.Status, len(value), err)
		}
		joined := strings.Join(out.Logs, "\n")
		if strings.Contains(joined, value) || !strings.Contains(joined, capability.Redacted) {
			t.Fatalf("log redaction failed: %q", joined)
		}
		assertNoSentinel(t, out, err, value)
	})

	t.Run("fail redacted", func(t *testing.T) {
		broker := testBroker(t, profile, entry, map[string]string{"dbCred": value})
		out, err := run(t, broker, secretSinkModule("dbCred", value, "fail"))
		if err == nil || strings.Contains(err.Error(), value) || !strings.Contains(err.Error(), capability.Redacted) {
			t.Fatalf("fail redaction failed: %v", err)
		}
		if !strings.Contains(out.Fail, capability.Redacted) {
			t.Fatalf("captured fail = %q", out.Fail)
		}
		assertNoSentinel(t, out, err, value)
	})

	t.Run("result redacted", func(t *testing.T) {
		broker := testBroker(t, profile, entry, map[string]string{"dbCred": value})
		out, err := run(t, broker, secretSinkModule("dbCred", value, "result"))
		if !strings.Contains(string(out.Result), capability.Redacted) {
			t.Fatalf("captured result = %q", out.Result)
		}
		assertNoSentinel(t, out, err, value)
	})

	denied := []struct {
		name    string
		profile *capability.Profile
		entry   capability.Entry
	}{
		{
			name:    "handler does not declare the secret",
			profile: profile,
			entry:   func() capability.Entry { e := secretEntry(); e.Secrets = nil; return e }(),
		},
		{
			name:    "params do not reference the secret",
			profile: profile,
			entry:   func() capability.Entry { e := secretEntry(); e.Params = map[string]any{"x": "y"}; return e }(),
		},
		{
			name:    "host profile does not grant the secret",
			profile: &capability.Profile{Grant: []string{"resolve_secret"}},
			entry:   secretEntry(),
		},
		{
			name:    "host profile does not grant resolve_secret",
			profile: &capability.Profile{Secrets: []string{"dbCred"}},
			entry:   secretEntry(),
		},
	}
	for _, tc := range denied {
		t.Run("denied: "+tc.name, func(t *testing.T) {
			broker := testBroker(t, tc.profile, tc.entry, map[string]string{"dbCred": value})
			out, err := run(t, broker, secretSinkModule("dbCred", value, "log"))
			if err == nil || out.Status != capability.StatusDenied {
				t.Fatalf("status = %d, err = %v; want denied", out.Status, err)
			}
			assertNoSentinel(t, out, err, value)
		})
	}
}

// TestCanarySecretNotInChildEnv proves the host secret stays in the parent:
// the child environment carries no secret variable, while the broker resolves
// the same value through the parent's environment.
func TestCanarySecretNotInChildEnv(t *testing.T) {
	requireFullSandbox(t)
	const value = "TOP_SECRET_VALUE_999"
	t.Setenv("AGENT_SECRET_DBCRED", value)
	t.Setenv("AGENT_SECRETS", `{"dbCred":"`+value+`"}`)

	root := sandboxRoot(t)
	reportChild, reportPath := sandboxReport(t, root, "canary")
	host := &Host{
		Path:          os.Args[0],
		Env:           []string{envTestChild + "=probe", envCanaryReport + "=" + reportChild},
		MemoryLimitMB: DefaultMemoryLimitMB,
		SandboxRoot:   root,
		Logf:          func(string, ...any) {},
	}
	if _, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#env-canary",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	}); err != nil {
		t.Fatalf("probe run: %v", err)
	}
	report := readCanaryReport(t, reportPath)
	if len(report.SecretEnv) != 0 {
		t.Fatalf("child inherited secret environment: %v", report.SecretEnv)
	}

	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#env-secret",
		ExecRev: 1,
		Code:    secretSinkModule("dbCred", value, "log"),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapResolveSecret},
		Broker:  testBroker(t, profile, secretEntry(), nil),
	})
	if out.Status != int32(len(value)) {
		t.Fatalf("broker did not resolve the parent secret: status = %d (err=%v)", out.Status, err)
	}
	joined := strings.Join(out.Logs, "\n")
	if strings.Contains(joined, value) || !strings.Contains(joined, capability.Redacted) {
		t.Fatalf("parent secret log redaction failed: %q", joined)
	}
}

// TestCanarySecretStderrRedacted proves a crash stderr tail is redacted before
// it reaches the Agent error surface.
func TestCanarySecretStderrRedacted(t *testing.T) {
	const value = "TOP_SECRET_VALUE_999"
	host := &Host{
		Path: os.Args[0],
		Env: []string{
			envTestChild + "=stderr-secret",
			envCanarySecret + "=" + value,
		},
		MemoryLimitMB: DefaultMemoryLimitMB,
		// Redaction is the subject of this test, not the full sandbox. Auto lets
		// a signed low/medium test invocation use the documented fallback when
		// no delegated cgroup is available; production defaults stay require.
		SandboxPolicy: SandboxPolicyAuto,
		Logf:          func(string, ...any) {},
	}
	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	_, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#stderr-secret",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, profile, secretEntry(), map[string]string{"dbCred": value}),
	})
	if err == nil {
		t.Fatal("expected the crash to fail closed")
	}
	if strings.Contains(err.Error(), value) {
		t.Fatalf("secret leaked into the crash error: %v", err)
	}
	if !strings.Contains(err.Error(), capability.Redacted) {
		t.Fatalf("crash stderr tail was not redacted: %v", err)
	}
}

// TestCanarySecretErrorFrameRedacted proves a child error frame is redacted
// before it reaches the Agent error surface.
func TestCanarySecretErrorFrameRedacted(t *testing.T) {
	const value = "TOP_SECRET_VALUE_999"
	host := &Host{
		Path: os.Args[0],
		Env: []string{
			envTestChild + "=error-secret",
			envCanarySecret + "=" + value,
		},
		MemoryLimitMB: DefaultMemoryLimitMB,
		// Redaction is the subject of this test, not the full sandbox. Auto lets
		// a signed low/medium test invocation use the documented fallback when
		// no delegated cgroup is available; production defaults stay require.
		SandboxPolicy: SandboxPolicyAuto,
		Logf:          func(string, ...any) {},
	}
	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	_, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#error-secret",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, profile, secretEntry(), map[string]string{"dbCred": value}),
	})
	if err == nil {
		t.Fatal("expected the child error to fail closed")
	}
	if strings.Contains(err.Error(), value) {
		t.Fatalf("secret leaked into the child error: %v", err)
	}
	if !strings.Contains(err.Error(), capability.Redacted) {
		t.Fatalf("child error frame was not redacted: %v", err)
	}
}

// TestOrphanKillOnTimeout proves the parent kills the child tree when a child
// ignores cancellation and tries to survive, including a grandchild.
func TestOrphanKillOnTimeout(t *testing.T) {
	requireFullSandbox(t)
	root := sandboxRoot(t)
	reportChild, reportPath := sandboxReport(t, root, "orphan")
	grandchildChild, _ := sandboxReport(t, root, "grandchild.pid")
	host := &Host{
		Path: os.Args[0],
		Env: []string{
			envTestChild + "=orphan",
			envOrphanReport + "=" + reportChild,
			envOrphanPID + "=" + grandchildChild,
		},
		MemoryLimitMB: DefaultMemoryLimitMB,
		SandboxRoot:   root,
		Logf:          func(string, ...any) {},
	}
	before := counterValue("relando_agent_handler_host_kills_total")
	start := time.Now()
	_, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#orphan",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Timeout: 200 * time.Millisecond,
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "timeout after") {
		t.Fatalf("expected a timeout failure, got %v", err)
	}
	if elapsed > 20*time.Second {
		t.Fatalf("orphan kill took %s", elapsed)
	}
	if delta := counterValue("relando_agent_handler_host_kills_total") - before; delta < 1 {
		t.Fatalf("expected at least one kill, delta %d", delta)
	}

	report := readOrphanReport(t, reportPath)
	if report.ChildPID == 0 {
		t.Fatal("orphan child did not report its pid")
	}
	t.Logf("orphan child pid=%d grandchild pid=%d spawnError=%q", report.ChildPID, report.GrandchildPID, report.SpawnError)
	waitForProcessDeath(t, report.ChildPID, 5*time.Second)
	if report.GrandchildPID != 0 {
		waitForProcessDeath(t, report.GrandchildPID, 5*time.Second)
	} else if report.SpawnError == "" {
		t.Fatal("orphan child reported neither a grandchild nor a spawn error")
	}
}

// TestResultThenExitRace stresses the reader/exit ordering: a child that
// writes its result and exits immediately must still succeed.
func TestResultThenExitRace(t *testing.T) {
	host := fakeHost(t, "result-exit")
	for i := 0; i < 40; i++ {
		out, err := host.Run(context.Background(), wasmrun.Invocation{
			ExecID:  "ext.test.pack@1#result-exit",
			ExecRev: 1,
			Code:    okModule(""),
			Params:  []byte(`{}`),
			Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
		})
		if err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if out.Status != 0 {
			t.Fatalf("iteration %d: status = %d", i, out.Status)
		}
	}
}

// blockingToolRunner blocks a capability call until the session cancels it.
type blockingToolRunner struct {
	started chan struct{}
	once    sync.Once
}

func (b *blockingToolRunner) Run(ctx context.Context, _ capability.ToolSpec) (capability.ToolOutput, error) {
	b.once.Do(func() { close(b.started) })
	<-ctx.Done()
	return capability.ToolOutput{}, ctx.Err()
}

// TestCancelDuringCapCall proves a blocking host handler cannot hold the
// session past the guest timeout: the parent cancels the RPC, sends cancel to
// the child, and fails closed.
func TestCancelDuringCapCall(t *testing.T) {
	runner := &blockingToolRunner{started: make(chan struct{})}
	profile := &capability.Profile{
		Grant: []string{"tool_run"},
		Tools: map[string]capability.ToolPolicy{
			"psql": {Path: filepath.Join(t.TempDir(), "tool.exe"), Timeout: "1s", MaxOutputBytes: 64},
		},
	}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapToolRun}}
	broker := testBroker(t, profile, entry, nil, func(o *capability.BrokerOptions) {
		o.ToolRunner = runner
	})
	start := time.Now()
	_, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#blocking-tool",
		ExecRev: 1,
		Code:    toolRunModule("psql", "[]"),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapToolRun},
		Timeout: 200 * time.Millisecond,
		Broker:  broker,
	})
	if err == nil || !strings.Contains(err.Error(), "during capability call") {
		t.Fatalf("expected a capability-call timeout, got %v", err)
	}
	select {
	case <-runner.started:
	default:
		t.Fatal("tool runner was not called")
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("blocking cap call took %s", elapsed)
	}
}
