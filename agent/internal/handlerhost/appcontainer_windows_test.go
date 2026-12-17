//go:build windows

package handlerhost

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"golang.org/x/sys/windows"
)

// wsaETIMEDOUT is WSAETIMEDOUT (10060); Go's syscall package only defines a
// subset of the Winsock error constants.
const wsaETIMEDOUT = 10060

// readAppContainerReport decodes the probe report written by the child.
func readAppContainerReport(t *testing.T, path string) appContainerProbeReport {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read appcontainer report: %v", err)
	}
	var report appContainerProbeReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("decode appcontainer report: %v", err)
	}
	return report
}

// runAppContainerProbe runs the appcontainer-probe child under the required
// AppContainer policy and returns its report plus the invocation outcome.
func runAppContainerProbe(t *testing.T, env []string, profile *capability.Profile, entry capability.Entry) (appContainerProbeReport, wasmrun.Outcome, error) {
	t.Helper()
	reportPath := sandboxReportPath(t, "ac-probe")
	host := &Host{
		Path: os.Args[0],
		Env: append([]string{
			envTestChild + "=appcontainer-probe",
			envACReport + "=" + reportPath,
		}, env...),
		MemoryLimitMB: DefaultMemoryLimitMB,
		SandboxPolicy: SandboxPolicyRequire,
		Logf:          func(string, ...any) {},
	}
	out, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#ac-probe",
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, profile, entry, nil),
	})
	if err != nil {
		return appContainerProbeReport{}, out, err
	}
	return readAppContainerReport(t, reportPath), out, nil
}

// runProbeDirect runs the appcontainer-probe child outside the AppContainer
// (normal or restricted token) as a positive control for the sandbox probes.
func runProbeDirect(t *testing.T, env []string, token *windows.Token) appContainerProbeReport {
	t.Helper()
	reportPath := filepath.Join(t.TempDir(), "direct.json")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append([]string{
		EnvChild + "=1",
		envTestChild + "=appcontainer-probe",
		envACReport + "=" + reportPath,
	}, env...)
	for _, name := range []string{"SYSTEMROOT", "LOCALAPPDATA"} {
		if v := os.Getenv(name); v != "" {
			cmd.Env = append(cmd.Env, name+"="+v)
		}
	}
	if token != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(*token)}
	}
	cmd.Dir = os.TempDir()
	driveProbeParent(t, cmd)
	return readAppContainerReport(t, reportPath)
}

// TestAppContainerToken proves the child runs under an AppContainer token and
// that the restricted-token fallback does not (positive/negative control).
func TestAppContainerToken(t *testing.T) {
	report, _, err := runAppContainerProbe(t, nil, &capability.Profile{}, capability.Entry{})
	if err != nil {
		t.Fatalf("appcontainer probe: %v", err)
	}
	if !report.TokenSupported || report.TokenError != "" {
		t.Fatalf("token probe failed: %+v", report)
	}
	if !report.TokenIsAppContainer {
		t.Fatalf("AppContainer child reported TokenIsAppContainer=0: %+v", report)
	}
	if got := metrics.Current().Labels[labelHandlerSandbox]; got != SandboxAppContainer {
		t.Fatalf("handler_sandbox label = %q, want %q", got, SandboxAppContainer)
	}

	// Fallback control: a restricted LUA token must report 0.
	token, err := newRestrictedToken()
	if err != nil {
		t.Fatalf("restricted token: %v", err)
	}
	defer token.Close()
	fallback := runProbeDirect(t, nil, &token)
	if fallback.TokenError != "" {
		t.Fatalf("fallback token probe failed: %s", fallback.TokenError)
	}
	if fallback.TokenIsAppContainer {
		t.Fatalf("restricted-token fallback reported TokenIsAppContainer=1")
	}
}

// TestAppContainerNoNetwork proves an AppContainer child without capabilities
// cannot open a direct TCP connection to a local listener: the connect fails
// (WSAEACCES, or a silent drop/timeout depending on the build) and the
// listener is never reached. A normal-token child connects as a positive
// control.
func TestAppContainerNoNetwork(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().String()

	direct := runProbeDirect(t, []string{envACNetAddr + "=" + addr}, nil)
	if !direct.NetConnected {
		t.Fatalf("positive control: unsandboxed child did not connect to %s: %+v", addr, direct)
	}

	report, _, err := runAppContainerProbe(t, []string{envACNetAddr + "=" + addr}, &capability.Profile{}, capability.Entry{})
	if err != nil {
		t.Fatalf("appcontainer probe: %v", err)
	}
	if report.NetConnected {
		t.Fatalf("AppContainer child connected to %s; no network capability is granted", addr)
	}
	switch report.NetErrno {
	case uint32(syscall.WSAEACCES), wsaETIMEDOUT:
		// WSAEACCES is the documented AppContainer denial; some builds drop
		// the packet silently and the connect times out. Both prove the
		// listener was never reached.
	default:
		t.Fatalf("direct connect error = %q (errno %d), want WSAEACCES (%d) or a silent drop (WSAETIMEDOUT %d)",
			report.NetError, report.NetErrno, syscall.WSAEACCES, wsaETIMEDOUT)
	}
}

// TestAppContainerNoAgentState proves the canary key/SQLite files stay
// unreadable even though the parent user can read them.
func TestAppContainerNoAgentState(t *testing.T) {
	const sentinel = "CANARY_AGENT_STATE_SENTINEL_7f3a"
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent.key")
	dbPath := filepath.Join(dir, "state.db")
	for _, path := range []string{keyPath, dbPath} {
		if err := os.WriteFile(path, []byte(sentinel), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The parent user can read both; only the AppContainer must be denied.
	for _, path := range []string{keyPath, dbPath} {
		if data, err := os.ReadFile(path); err != nil || string(data) != sentinel {
			t.Fatalf("parent cannot read canary %s: %v", path, err)
		}
	}

	pathsJSON, err := json.Marshal([]string{keyPath, dbPath})
	if err != nil {
		t.Fatal(err)
	}
	direct := runProbeDirect(t, []string{envACStatePaths + "=" + string(pathsJSON)}, nil)
	if len(direct.StateReadable) != 2 || !direct.StateReadable[0] || !direct.StateReadable[1] {
		t.Fatalf("positive control: unsandboxed child could not read the canaries: %+v", direct)
	}

	report, out, err := runAppContainerProbe(t, []string{envACStatePaths + "=" + string(pathsJSON)}, &capability.Profile{}, capability.Entry{})
	if err != nil {
		t.Fatalf("appcontainer probe: %v", err)
	}
	if len(report.StateReadable) != 2 {
		t.Fatalf("state probe read %d paths, want 2: %+v", len(report.StateReadable), report)
	}
	for i, readable := range report.StateReadable {
		if readable {
			t.Fatalf("AppContainer child read %s; expected access denied", report.StatePaths[i])
		}
		if report.StateErrors[i] == "" {
			t.Fatalf("state probe for %s reported no error", report.StatePaths[i])
		}
	}
	assertNoSentinel(t, out, err, sentinel)
}

// TestAppContainerStdio proves handshake/invoke/cap/result over the low-label
// stdio pipes: the guest fs_read capability round-trips through the parent
// broker and the byte count comes back.
func TestAppContainerStdio(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("sandboxed"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := &capability.Profile{
		Grant: []string{"fs_read"},
		FS:    capability.FSConfig{Roots: map[string]string{"app": root}},
	}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	host := testHost(t)
	host.SandboxPolicy = SandboxPolicyRequire
	out, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#ac-stdio",
		ExecRev: 1,
		Code:    fsReadModule("app", "file.txt", 256),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
		Broker:  testBroker(t, profile, entry, nil),
	})
	// The fixture returns the fs_read byte count as the apply status.
	if out.Status != int32(len("sandboxed")) {
		t.Fatalf("fs_read status = %d, want %d (err=%v)", out.Status, len("sandboxed"), err)
	}
	if got := metrics.Current().Labels[labelHandlerSandbox]; got != SandboxAppContainer {
		t.Fatalf("handler_sandbox label = %q, want %q", got, SandboxAppContainer)
	}
}

// TestAppContainerOrphan proves the job object still owns the AppContainer
// child: KILL_ON_JOB_CLOSE terminates it on parent exit, and a timeout kills
// the tree while the single-active-process limit prevents a grandchild.
func TestAppContainerOrphan(t *testing.T) {
	t.Run("job close kills the child", func(t *testing.T) {
		host := &Host{
			Path:          os.Args[0],
			Env:           []string{envTestChild + "=ignoreall"},
			MemoryLimitMB: DefaultMemoryLimitMB,
			SandboxPolicy: SandboxPolicyRequire,
			Logf:          func(string, ...any) {},
		}
		s, err := host.start(5*time.Second, true)
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		if s.sandbox != SandboxAppContainer {
			t.Fatalf("sandbox = %q, want %q", s.sandbox, SandboxAppContainer)
		}
		s.limits.release() // parent-exit equivalent: close the job handle
		select {
		case <-s.exitDone:
		case <-time.After(5 * time.Second):
			t.Fatal("AppContainer child survived job handle close")
		}
		s.close()
	})

	t.Run("timeout kills the tree", func(t *testing.T) {
		reportPath := sandboxReportPath(t, "ac-orphan")
		host := &Host{
			Path: os.Args[0],
			Env: []string{
				envTestChild + "=orphan",
				envOrphanReport + "=" + reportPath,
				envOrphanPID + "=" + sandboxReportPath(t, "ac-grandchild.pid"),
			},
			MemoryLimitMB: DefaultMemoryLimitMB,
			SandboxPolicy: SandboxPolicyRequire,
			Logf:          func(string, ...any) {},
		}
		_, err := host.Run(context.Background(), wasmrun.Invocation{
			ExecID:  "ext.test.pack@1#ac-orphan",
			ExecRev: 1,
			Code:    okModule(""),
			Params:  []byte(`{}`),
			Timeout: 200 * time.Millisecond,
			Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
		})
		if err == nil || !strings.Contains(err.Error(), "timeout after") {
			t.Fatalf("expected a timeout failure, got %v", err)
		}
		report := readOrphanReport(t, reportPath)
		if report.ChildPID == 0 {
			t.Fatal("AppContainer orphan child did not report its pid")
		}
		t.Logf("appcontainer orphan child pid=%d grandchild pid=%d spawnError=%q", report.ChildPID, report.GrandchildPID, report.SpawnError)
		waitForProcessDeath(t, report.ChildPID, 5*time.Second)
		if report.GrandchildPID != 0 {
			waitForProcessDeath(t, report.GrandchildPID, 5*time.Second)
		} else if report.SpawnError == "" {
			t.Fatal("AppContainer orphan child reported neither a grandchild nor a spawn error")
		}
	})
}

// TestAppContainerPeakMemory proves the post-exit peak working set is still
// reported for an AppContainer child.
func TestAppContainerPeakMemory(t *testing.T) {
	host := testHost(t)
	host.SandboxPolicy = SandboxPolicyRequire
	out, err := host.Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#ac-peak",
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
	if got := metrics.Current().Labels[labelHandlerSandbox]; got != SandboxAppContainer {
		t.Fatalf("handler_sandbox label = %q, want %q", got, SandboxAppContainer)
	}
}

// TestAppContainerBinaryHash proves the copy is cached per source hash and
// that a corrupted copy is detected and repaired on the next launch (D5).
func TestAppContainerBinaryHash(t *testing.T) {
	prof, err := loadAppContainerProfile()
	if err != nil {
		t.Fatalf("appcontainer profile: %v", err)
	}
	src := os.Args[0]
	want, err := hashFile(src)
	if err != nil {
		t.Fatalf("hash source: %v", err)
	}
	copyPath, err := prof.prepareBinary(src)
	if err != nil {
		t.Fatalf("prepare binary: %v", err)
	}
	if filepath.Dir(copyPath) != prof.binDir {
		t.Fatalf("copy %s is not in the AppContainer bin dir %s", copyPath, prof.binDir)
	}
	if got, err := hashFile(copyPath); err != nil || got != want {
		t.Fatalf("copy hash = %s, want %s (%v)", got, want, err)
	}

	if err := os.WriteFile(copyPath, []byte("corrupted"), 0o600); err != nil {
		t.Fatalf("corrupt copy: %v", err)
	}
	repaired, err := prof.prepareBinary(src)
	if err != nil {
		t.Fatalf("repair copy: %v", err)
	}
	if repaired != copyPath {
		t.Fatalf("repaired path = %s, want %s", repaired, copyPath)
	}
	if got, err := hashFile(repaired); err != nil || got != want {
		t.Fatalf("repaired hash = %s, want %s (%v)", got, want, err)
	}
}

// TestAppContainerRequiredFailsClosed proves a required AppContainer setup
// failure is a fail-closed setup error, never a silent fallback; policy auto
// may fall back for a signed low/medium-risk invocation and counts it.
func TestAppContainerRequiredFailsClosed(t *testing.T) {
	bad := &appContainerProfile{
		name:   "relando-handler-host-test-missing",
		folder: filepath.Join(t.TempDir(), "missing"),
		binDir: filepath.Join(t.TempDir(), "missing", "bin"),
	}
	job, err := newJobObject(64 << 20)
	if err != nil {
		t.Fatalf("job object: %v", err)
	}
	required := &platformLimits{
		job:         job,
		memoryBytes: 64 << 20,
		ac:          bad,
		policy:      SandboxPolicyRequire,
		require:     true,
	}
	defer required.release()

	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{envTestChild + "=crash"}
	cmd.Dir = os.TempDir()
	before := counterValue(metricSandboxFallbacks)
	if _, _, err := required.startChild(cmd, cmd.Env); err == nil {
		t.Fatal("required AppContainer setup failure must fail closed")
	} else if !isSandboxSetupError(err) {
		t.Fatalf("error is not a sandbox setup error: %v", err)
	}
	if delta := counterValue(metricSandboxFallbacks) - before; delta != 0 {
		t.Fatalf("required failure must not count as a fallback (delta %d)", delta)
	}

	job2, err := newJobObject(64 << 20)
	if err != nil {
		t.Fatalf("job object: %v", err)
	}
	auto := &platformLimits{
		job:         job2,
		memoryBytes: 64 << 20,
		ac:          bad,
		policy:      SandboxPolicyAuto,
		require:     false,
		logf:        func(string, ...any) {},
	}
	defer auto.release()

	cmd2 := exec.Command(os.Args[0])
	cmd2.Env = []string{envTestChild + "=crash"}
	cmd2.Dir = os.TempDir()
	before = counterValue(metricSandboxFallbacks)
	beforeLabeled := labeledCounterValue(metricSandboxFallbacks, SandboxJobObject)
	_, stdio, err := auto.startChild(cmd2, cmd2.Env)
	if err != nil {
		t.Fatalf("auto fallback: %v", err)
	}
	stdio.close()
	_ = cmd2.Wait()
	if delta := counterValue(metricSandboxFallbacks) - before; delta != 1 {
		t.Fatalf("auto fallback counter delta = %d, want 1", delta)
	}
	if delta := labeledCounterValue(metricSandboxFallbacks, SandboxJobObject) - beforeLabeled; delta != 1 {
		t.Fatalf("job_object labeled fallback delta = %d, want 1", delta)
	}
	if mode := auto.SandboxMode(); mode != SandboxJobObject {
		t.Fatalf("fallback sandbox mode = %q, want %q", mode, SandboxJobObject)
	}
	if auto.fallbackFrom != SandboxAppContainer || auto.fallbackTo != SandboxJobObject {
		t.Fatalf("fallback = %q -> %q, want %q -> %q", auto.fallbackFrom, auto.fallbackTo, SandboxAppContainer, SandboxJobObject)
	}
	var auditLine string
	s := &session{
		limits:          auto,
		sandbox:         auto.SandboxMode(),
		sandboxFallback: auto.fallbackFrom,
		logf:            func(format string, args ...any) { auditLine = fmt.Sprintf(format, args...) },
	}
	s.invID = "inv-auto-fallback"
	s.inv = wasmrun.Invocation{ExecID: "ext.test.pack@1#auto", ExecRev: 1}
	s.audit(wasmrun.Outcome{})
	if !strings.Contains(auditLine, "sandbox=job_object") {
		t.Fatalf("audit %q does not report the launched sandbox", auditLine)
	}
	if !strings.Contains(auditLine, "sandboxFallback=appcontainer") {
		t.Fatalf("audit %q does not report the fallback origin", auditLine)
	}
}

// TestAppContainerPipeHandles pins the low-label stdio plumbing: both ends are
// usable, the child end is inheritable (so the handle list can pass it), and
// the parent end is not.
func TestAppContainerPipeHandles(t *testing.T) {
	// stdin: parent writes, child reads.
	parentW, childR, err := newLabeledPipe(true)
	if err != nil {
		t.Fatalf("newLabeledPipe(stdin): %v", err)
	}
	defer windows.CloseHandle(parentW)
	defer windows.CloseHandle(childR)
	var done uint32
	if err := windows.WriteFile(parentW, []byte("ping"), &done, nil); err != nil {
		t.Fatalf("write parent stdin end: %v", err)
	}
	buf := make([]byte, 8)
	done = 0
	if err := windows.ReadFile(childR, buf, &done, nil); err != nil || string(buf[:done]) != "ping" {
		t.Fatalf("read child stdin end = %q, %v", buf[:done], err)
	}

	// stdout: child writes, parent reads.
	parentR, childW, err := newLabeledPipe(false)
	if err != nil {
		t.Fatalf("newLabeledPipe(stdout): %v", err)
	}
	defer windows.CloseHandle(parentR)
	defer windows.CloseHandle(childW)
	done = 0
	if err := windows.WriteFile(childW, []byte("pong"), &done, nil); err != nil {
		t.Fatalf("write child stdout end: %v", err)
	}
	done = 0
	if err := windows.ReadFile(parentR, buf, &done, nil); err != nil || string(buf[:done]) != "pong" {
		t.Fatalf("read parent stdout end = %q, %v", buf[:done], err)
	}

	childFlags, err := handleInheritFlags(childR)
	if err != nil {
		t.Fatalf("child handle information: %v", err)
	}
	if childFlags&windows.HANDLE_FLAG_INHERIT == 0 {
		t.Fatal("child-side pipe handle must be inheritable")
	}
	parentFlags, err := handleInheritFlags(parentW)
	if err != nil {
		t.Fatalf("parent handle information: %v", err)
	}
	if parentFlags&windows.HANDLE_FLAG_INHERIT != 0 {
		t.Fatal("parent-side pipe handle must not be inheritable")
	}
}

// handleInheritFlags reads HANDLE_FLAG_* for a handle. x/sys/windows exposes
// SetHandleInformation but not the getter.
func handleInheritFlags(h windows.Handle) (uint32, error) {
	var flags uint32
	r1, _, e1 := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetHandleInformation").Call(
		uintptr(h), uintptr(unsafe.Pointer(&flags)))
	if r1 == 0 {
		return 0, e1
	}
	return flags, nil
}

// TestAppContainerSetupFailureCounter proves Host.start counts a required
// AppContainer setup failure in
// relando_agent_handler_sandbox_setup_failures_total and fails closed.
func TestAppContainerSetupFailureCounter(t *testing.T) {
	// A directory path hashes/copies as an error, so the AppContainer binary
	// preparation fails after the profile is available.
	before := counterValue(metricSandboxSetupFailures)
	beforeLabeled := labeledCounterValue(metricSandboxSetupFailures, SandboxAppContainer)
	host := &Host{
		Path:          t.TempDir(),
		MemoryLimitMB: DefaultMemoryLimitMB,
		SandboxPolicy: SandboxPolicyRequire,
		Logf:          func(string, ...any) {},
	}
	if _, err := host.start(time.Second, true); err == nil {
		t.Fatal("required AppContainer setup failure must fail closed")
	}
	if delta := counterValue(metricSandboxSetupFailures) - before; delta != 1 {
		t.Fatalf("sandbox setup failure counter delta = %d, want 1", delta)
	}
	if delta := labeledCounterValue(metricSandboxSetupFailures, SandboxAppContainer) - beforeLabeled; delta != 1 {
		t.Fatalf("appcontainer labeled setup failure delta = %d, want 1", delta)
	}
}

// TestAppContainerLaunchFailurePreservesCmd proves a failed AppContainer
// launch never mutates cmd. Under AGENT_HANDLER_SANDBOX=auto the
// restricted-token fallback must launch the original installed binary, not the
// AppContainer-writable copy. A NUL in the environment makes environmentBlock
// fail after prepareBinary (the old code mutated cmd before that point).
func TestAppContainerLaunchFailurePreservesCmd(t *testing.T) {
	prof, err := loadAppContainerProfile()
	if err != nil {
		t.Fatalf("appcontainer profile: %v", err)
	}
	original := os.Args[0]
	badEnv := []string{
		EnvChild + "=1",
		envTestChild + "=appcontainer-probe",
		"BAD=va\x00lue", // environmentBlock rejects NUL
	}
	newCmd := func() *exec.Cmd {
		cmd := exec.Command(original)
		cmd.Env = []string{
			EnvChild + "=1",
			envTestChild + "=appcontainer-probe",
		}
		for _, name := range []string{"SYSTEMROOT", "LOCALAPPDATA"} {
			if v := os.Getenv(name); v != "" {
				cmd.Env = append(cmd.Env, name+"="+v)
			}
		}
		cmd.Dir = os.TempDir()
		return cmd
	}

	t.Run("required fails closed and keeps cmd", func(t *testing.T) {
		job, err := newJobObject(64 << 20)
		if err != nil {
			t.Fatalf("job object: %v", err)
		}
		limits := &platformLimits{
			job:         job,
			memoryBytes: 64 << 20,
			ac:          prof,
			policy:      SandboxPolicyRequire,
			require:     true,
		}
		defer limits.release()
		cmd := newCmd()
		if _, _, err := limits.startChild(cmd, badEnv); err == nil {
			t.Fatal("expected the AppContainer launch to fail")
		} else if !isSandboxSetupError(err) {
			t.Fatalf("error is not a sandbox setup error: %v", err)
		}
		if cmd.Path != original {
			t.Fatalf("cmd.Path = %q, want the original %q", cmd.Path, original)
		}
		if len(cmd.Args) == 0 || cmd.Args[0] != original {
			t.Fatalf("cmd.Args[0] = %v, want %q", cmd.Args, original)
		}
	})

	t.Run("auto fallback launches the original binary", func(t *testing.T) {
		job, err := newJobObject(64 << 20)
		if err != nil {
			t.Fatalf("job object: %v", err)
		}
		limits := &platformLimits{
			job:         job,
			memoryBytes: 64 << 20,
			ac:          prof,
			policy:      SandboxPolicyAuto,
			require:     false,
			logf:        func(string, ...any) {},
		}
		defer limits.release()
		cmd := newCmd()
		reportPath := filepath.Join(t.TempDir(), "fallback.json")
		cmd.Env = append(cmd.Env, envACReport+"="+reportPath)
		before := counterValue(metricSandboxFallbacks)
		_, stdio, err := limits.startChild(cmd, badEnv)
		if err != nil {
			t.Fatalf("auto fallback: %v", err)
		}
		if delta := counterValue(metricSandboxFallbacks) - before; delta != 1 {
			t.Fatalf("fallback counter delta = %d, want 1", delta)
		}
		driveProbeExchange(t, stdio.stdout, stdio.stdin)
		_ = stdio.stdin.Close()
		_ = cmd.Wait()
		stdio.close()
		if cmd.Path != original {
			t.Fatalf("cmd.Path = %q, want the original %q", cmd.Path, original)
		}
		if len(cmd.Args) == 0 || cmd.Args[0] != original {
			t.Fatalf("cmd.Args[0] = %v, want %q", cmd.Args, original)
		}
		report := readAppContainerReport(t, reportPath)
		if report.Argv0 != original {
			t.Fatalf("fallback child argv[0] = %q, want the original binary %q", report.Argv0, original)
		}
		if report.TokenIsAppContainer {
			t.Fatal("fallback child unexpectedly reports an AppContainer token")
		}
	})
}

// TestAppContainerProfileCleanup proves the uninstall/cleanup helper removes
// the profile and the next invocation recreates it lazily.
func TestAppContainerProfileCleanup(t *testing.T) {
	prof, err := loadAppContainerProfile()
	if err != nil {
		t.Fatalf("appcontainer profile: %v", err)
	}
	if _, err := os.Stat(prof.folder); err != nil {
		t.Fatalf("appcontainer folder %s: %v", prof.folder, err)
	}
	if err := RemoveAppContainerProfile(); err != nil {
		t.Fatalf("RemoveAppContainerProfile: %v", err)
	}
	recreated, err := loadAppContainerProfile()
	if err != nil {
		t.Fatalf("recreate appcontainer profile: %v", err)
	}
	if recreated.name != prof.name {
		t.Fatalf("recreated profile name = %q, want %q", recreated.name, prof.name)
	}
	if _, err := os.Stat(recreated.folder); err != nil {
		t.Fatalf("recreated appcontainer folder %s: %v", recreated.folder, err)
	}
}
