//go:build linux

package handlerhost

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
)

// envSandboxProbe selects the probe a test-only child runs after the full
// Linux sandbox is active. Test seam only; production never sets it.
const envSandboxProbe = "RELANDO_SANDBOX_PROBE"

// sandboxProbeReport is delivered over a protocol log frame by the
// sandbox-probe test child (a chrooted child cannot write a host report path).
type sandboxProbeReport struct {
	Mode             string            `json:"mode"`
	PID              int               `json:"pid"`
	UID              int               `json:"uid"`
	GID              int               `json:"gid"`
	CWD              string            `json:"cwd"`
	Error            string            `json:"error,omitempty"`
	RootBinaryExists bool              `json:"rootBinaryExists"`
	TmpExists        bool              `json:"tmpExists"`
	TmpWritable      bool              `json:"tmpWritable"`
	HostEtcVisible   bool              `json:"hostEtcVisible"`
	HostProcVisible  bool              `json:"hostProcVisible"`
	HostRootVisible  bool              `json:"hostRootVisible"`
	Syscalls         map[string]string `json:"syscalls,omitempty"`
	Allowed          map[string]string `json:"allowed,omitempty"`
	Threads          int               `json:"threads"`
}

// sandboxProbeCall is one denied-syscall probe.
type sandboxProbeCall struct {
	Name string
	Call func() error
}

// runSandboxProbeChild drives the test-only sandbox probe child. The bool
// reports whether the mode was recognized.
func runSandboxProbeChild(mode string) (int, bool) {
	if mode != "sandbox-probe" {
		return 0, false
	}
	probe := os.Getenv(envSandboxProbe)
	report := sandboxProbeReport{
		Mode: probe,
		PID:  os.Getpid(),
		UID:  os.Getuid(),
		GID:  os.Getgid(),
	}
	report.CWD, _ = os.Getwd()

	var pipeR, pipeW *os.File
	if probe == "seccomp" {
		pipeR, pipeW, _ = os.Pipe()
		if pipeR != nil {
			defer pipeR.Close()
		}
		if pipeW != nil {
			defer pipeW.Close()
		}
	}
	if probe == "chroot" {
		// Run the filesystem checks before seccomp: /tmp writability must
		// prove the chroot, not be denied by the openat filter.
		report.RootBinaryExists = pathExists(rootChildPath)
		report.TmpExists = pathExists(rootTmpPath)
		report.TmpWritable = writeProbe(filepath.Join(rootTmpPath, "sandbox-probe.tmp"))
		report.HostEtcVisible = pathExists("/etc/passwd")
		report.HostProcVisible = pathExists("/proc/self")
		report.HostRootVisible = pathExists("/root")
	}
	if err := applyChildLimits(); err != nil {
		report.Error = err.Error()
	}

	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox probe handshake:", err)
		return 1, true
	}
	msg, err := canaryReadInvoke(fr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox probe invoke:", err)
		return 1, true
	}
	if probe == "seccomp" {
		report.Syscalls, report.Allowed, report.Threads = runSeccompProbe(pipeR, pipeW)
	}
	data, err := json.Marshal(report)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox probe report:", err)
		return 1, true
	}
	if err := fw.writeJSON(FrameLog, LogMsg{Type: "log", Line: string(data)}); err != nil {
		return 1, true
	}
	if err := fw.writeJSON(FrameResult, ResultMsg{Type: "result", ID: msg.ID, Status: 0}); err != nil {
		return 1, true
	}
	return 0, true
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func writeProbe(path string) bool {
	if err := os.WriteFile(path, []byte("probe"), 0o600); err != nil {
		return false
	}
	_ = os.Remove(path)
	return true
}

// runSeccompProbe exercises the denylist and the allowed runtime calls. Each
// denied call must return EPERM; an allowed call must succeed.
func runSeccompProbe(pipeR, pipeW *os.File) (map[string]string, map[string]string, int) {
	denied := make(map[string]string)
	allowed := make(map[string]string)

	for _, call := range sandboxProbeSyscalls() {
		denied[call.Name] = syscallResult(call.Call)
	}
	allowed["getpid"] = syscallResult(func() error {
		_ = unix.Getpid()
		return nil
	})
	allowed["mmap"] = syscallResult(func() error {
		buf, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
		if err != nil {
			return err
		}
		buf[0] = 1
		return unix.Munmap(buf)
	})
	allowed["large_alloc"] = syscallResult(func() error {
		// Touch a larger heap region after seccomp: the Go runtime may probe
		// the transparent-hugepage sysfs path lazily, and a denied openat must
		// degrade gracefully rather than abort the child.
		buf := make([]byte, 32<<20)
		for i := 0; i < len(buf); i += 4096 {
			buf[i] = 1
		}
		return nil
	})
	if pipeW != nil {
		allowed["pipe_write"] = syscallResult(func() error {
			_, err := pipeW.Write([]byte("x"))
			return err
		})
	}
	if pipeR != nil {
		allowed["pipe_read"] = syscallResult(func() error {
			buf := make([]byte, 1)
			_, err := pipeR.Read(buf)
			return err
		})
	}

	// clone is allowed for Go runtime threads; a denied clone would abort the
	// process with a fatal runtime error instead of a probe result.
	runtime.GOMAXPROCS(4)
	done := make(chan struct{}, 8)
	for i := 0; i < 8; i++ {
		go func() {
			runtime.LockOSThread()
			time.Sleep(time.Millisecond)
			runtime.UnlockOSThread()
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	allowed["threads"] = "ok"
	return denied, allowed, runtime.GOMAXPROCS(0)
}

func syscallResult(fn func() error) string {
	if err := fn(); err != nil {
		return err.Error()
	}
	return "ok"
}

// cStringPtr returns a C string pointer for raw syscall probes.
func cStringPtr(s string) uintptr {
	b, err := unix.BytePtrFromString(s)
	if err != nil {
		return 0
	}
	return uintptr(unsafe.Pointer(b))
}

func syscallErrno(errno unix.Errno) error {
	if errno != 0 {
		return errno
	}
	return nil
}

// atFDCWD returns AT_FDCWD as a syscall argument without a constant overflow.
func atFDCWD() uintptr {
	fd := int64(unix.AT_FDCWD)
	return uintptr(fd)
}

// sandboxProbeResult is the parent-side view of one probe exchange.
type sandboxProbeResult struct {
	PID              int
	AliveAtHandshake bool
	Namespaces       map[string]string
	ParentNamespaces map[string]string
	Cgroup           string
	CgroupPath       string
	Report           sandboxProbeReport
}

// runSandboxProbe starts the test child under the required full sandbox,
// captures the child namespaces/cgroup while it is alive at the handshake, then
// completes one invoke and returns the child's protocol report.
func runSandboxProbe(t *testing.T, probe string) sandboxProbeResult {
	t.Helper()
	root := t.TempDir()
	limits, err := prepareLimits(128<<20, time.Second, true, SandboxPolicyRequire, root, t.Logf)
	if err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
	defer limits.release()

	cmd := exec.Command(os.Args[0])
	cmd.Dir = os.TempDir()
	if err := limits.configureCmd(cmd); err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
	cmd.Env = childEnv([]string{
		envTestChild + "=sandbox-probe",
		envSandboxProbe + "=" + probe,
	}, limits)
	started, stdio, err := limits.startChild(cmd, cmd.Env)
	if err != nil {
		t.Fatalf("start sandboxed probe: %v", err)
	}
	defer func() {
		limits.kill(started)
		_ = started.Wait()
		stdio.close()
		limits.release()
	}()
	if err := limits.attach(started); err != nil {
		t.Fatalf("attach probe: %v", err)
	}

	fr := newFrameReader(stdio.stdout)
	fw := newFrameWriter(stdio.stdin)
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
	pid := hello.PID
	if pid == 0 && started.Process != nil {
		pid = started.Process.Pid
	}
	res := sandboxProbeResult{
		PID:              pid,
		Namespaces:       readNamespaceLinks(pid),
		ParentNamespaces: readNamespaceLinks(os.Getpid()),
		Cgroup:           readCgroup(pid),
	}
	if alive, supported, err := canaryProcessAlive(pid); err == nil && supported {
		res.AliveAtHandshake = alive
	}
	if limits.cgroup != nil {
		res.CgroupPath = limits.cgroup.path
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
		ID:           "inv-sandbox-probe",
		ExecID:       "ext.test.pack@1#sandbox-probe",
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
			t.Fatalf("probe frame: %v", err)
		}
		switch typ {
		case FrameLog:
			var msg LogMsg
			if err := decodeStrict(body, &msg); err != nil {
				t.Fatalf("probe log decode: %v", err)
			}
			if err := json.Unmarshal([]byte(msg.Line), &res.Report); err != nil {
				t.Fatalf("probe report decode: %v", err)
			}
		case FrameResult:
			var msg ResultMsg
			if err := decodeStrict(body, &msg); err != nil {
				t.Fatalf("probe result decode: %v", err)
			}
			if msg.ID != "inv-sandbox-probe" {
				t.Fatalf("probe result id = %q", msg.ID)
			}
			return res
		case FrameError:
			var msg ErrorMsg
			if err := decodeStrict(body, &msg); err != nil {
				t.Fatalf("probe error decode: %v", err)
			}
			t.Fatalf("probe error: %s", msg.Message)
		}
	}
}

func readNamespaceLinks(pid int) map[string]string {
	out := make(map[string]string, 3)
	for _, ns := range []string{"user", "mnt", "net"} {
		if v, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/%s", pid, ns)); err == nil {
			out[ns] = v
		}
	}
	return out
}

func readCgroup(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	return string(data)
}

// --- tests ---

// TestNamespaceIdentity verifies the child runs in its own user (when the
// strategy uses one), mount, and network namespaces, and that it is alive at
// the handshake.
func TestNamespaceIdentity(t *testing.T) {
	res := runSandboxProbe(t, "identity")
	if !res.AliveAtHandshake {
		t.Fatalf("child %d was not alive at the handshake", res.PID)
	}
	for _, ns := range []string{"mnt", "net"} {
		if res.Namespaces[ns] == "" {
			t.Fatalf("%s namespace link for child %d is unavailable: %+v", ns, res.PID, res.Namespaces)
		}
		if res.Namespaces[ns] == res.ParentNamespaces[ns] {
			t.Fatalf("%s namespace %q is shared with the parent", ns, res.Namespaces[ns])
		}
	}
	userNS := res.Namespaces["user"]
	if userNS == "" {
		t.Fatalf("user namespace link for child %d is unavailable", res.PID)
	}
	if userNS == res.ParentNamespaces["user"] {
		if os.Geteuid() != 0 {
			t.Fatalf("non-root child shares the parent user namespace (D6 requires a user namespace)")
		}
		t.Logf("root host uses direct mount/net namespaces: user namespace unavailable")
	}
}

// TestChrootRoot verifies the minimal root: the child binary and /tmp exist,
// /tmp is writable before seccomp, and host paths are not visible.
func TestChrootRoot(t *testing.T) {
	res := runSandboxProbe(t, "chroot")
	if res.Report.Error != "" {
		t.Fatalf("probe child reported a setup error: %s", res.Report.Error)
	}
	if !res.Report.RootBinaryExists {
		t.Fatalf("%s missing inside the chroot", rootChildPath)
	}
	if !res.Report.TmpExists {
		t.Fatalf("%s missing inside the chroot", rootTmpPath)
	}
	if !res.Report.TmpWritable {
		t.Fatalf("%s is not writable inside the chroot", rootTmpPath)
	}
	if res.Report.HostEtcVisible || res.Report.HostProcVisible || res.Report.HostRootVisible {
		t.Fatalf("host paths visible inside the chroot: etc=%t proc=%t root=%t",
			res.Report.HostEtcVisible, res.Report.HostProcVisible, res.Report.HostRootVisible)
	}
	if res.Report.CWD != rootTmpPath {
		t.Fatalf("child cwd = %q, want %q", res.Report.CWD, rootTmpPath)
	}
	if res.Report.UID != 0 || res.Report.GID != 0 {
		t.Fatalf("child uid/gid = %d/%d, want 0/0 inside the user namespace", res.Report.UID, res.Report.GID)
	}
}

// TestSeccompDenied verifies the denylist returns EPERM and the allowed
// runtime calls (getpid, mmap, read/write, clone threads) still work.
func TestSeccompDenied(t *testing.T) {
	if len(sandboxProbeSyscalls()) == 0 {
		t.Skip("no seccomp syscall table for this architecture")
	}
	res := runSandboxProbe(t, "seccomp")
	if res.Report.Error != "" {
		t.Fatalf("probe child reported a setup error: %s", res.Report.Error)
	}
	for _, call := range sandboxProbeSyscalls() {
		got := res.Report.Syscalls[call.Name]
		if !strings.Contains(got, "operation not permitted") {
			t.Errorf("%s = %q, want EPERM", call.Name, got)
		}
	}
	for _, name := range []string{"getpid", "mmap", "large_alloc", "pipe_write", "pipe_read", "threads"} {
		if got := res.Report.Allowed[name]; got != "ok" {
			t.Errorf("allowed %s = %q, want ok", name, got)
		}
	}
	if res.Report.Threads < 2 {
		t.Errorf("GOMAXPROCS after thread probe = %d", res.Report.Threads)
	}
}

// TestCgroupV2NamespaceInteraction verifies the parent can move a child in a
// user namespace into the per-invocation cgroup and that the child's cgroup
// and mount/net namespaces reflect it.
func TestCgroupV2NamespaceInteraction(t *testing.T) {
	res := runSandboxProbe(t, "identity")
	if res.CgroupPath == "" {
		t.Skip("cgroup v2 not active for this invocation")
	}
	base := filepath.Base(res.CgroupPath)
	if !strings.Contains(res.Cgroup, base) {
		t.Fatalf("child cgroup %q does not contain invocation cgroup %q", res.Cgroup, base)
	}
	for _, ns := range []string{"mnt", "net"} {
		if res.Namespaces[ns] == "" || res.Namespaces[ns] == res.ParentNamespaces[ns] {
			t.Fatalf("%s namespace is not isolated with cgroup attach: child=%q parent=%q",
				ns, res.Namespaces[ns], res.ParentNamespaces[ns])
		}
	}
}

// TestSandboxModeFull proves the required policy reports namespaces_seccomp
// and that a non-root Agent uses a user namespace.
func TestSandboxModeFull(t *testing.T) {
	limits, err := prepareLimits(64<<20, time.Second, true, SandboxPolicyRequire, t.TempDir(), t.Logf)
	if err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
	defer limits.release()
	cmd := exec.Command(os.Args[0])
	if err := limits.configureCmd(cmd); err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
	if mode := limits.SandboxMode(); mode != SandboxNamespacesSeccomp {
		t.Fatalf("sandbox mode = %q, want %q", mode, SandboxNamespacesSeccomp)
	}
	if os.Geteuid() != 0 && !limits.usesUserNamespace() {
		t.Fatalf("non-root full sandbox must use a user namespace")
	}
}

// TestSandboxRootLayout pins the minimal root contents and modes.
func TestSandboxRootLayout(t *testing.T) {
	limits, err := prepareLimits(64<<20, time.Second, true, SandboxPolicyRequire, t.TempDir(), t.Logf)
	if err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
	defer limits.release()
	cmd := exec.Command(os.Args[0])
	if err := limits.configureCmd(cmd); err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
	if limits.root == "" {
		t.Fatal("full sandbox root is empty")
	}
	entries, err := os.ReadDir(limits.root)
	if err != nil {
		t.Fatalf("read root: %v", err)
	}
	want := map[string]bool{rootChildName: false, "tmp": false}
	for _, e := range entries {
		if _, ok := want[e.Name()]; !ok {
			t.Fatalf("unexpected entry %q in the minimal root", e.Name())
		}
		want[e.Name()] = true
	}
	if !want[rootChildName] || !want["tmp"] {
		t.Fatalf("minimal root entries = %v, want %s and tmp", want, rootChildName)
	}
	info, err := os.Stat(filepath.Join(limits.root, "tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o777 || info.Mode()&os.ModeSticky == 0 {
		t.Fatalf("root tmp mode = %v, want 01777", info.Mode())
	}
	for _, name := range []string{"proc", "sys", "dev"} {
		if _, err := os.Stat(filepath.Join(limits.root, name)); !os.IsNotExist(err) {
			t.Fatalf("host mount point %q exists in the minimal root", name)
		}
	}
}

// TestSandboxRootCleanup proves release removes a production root (the test
// seam keeps its root for inspection).
func TestSandboxRootCleanup(t *testing.T) {
	limits, err := prepareLimits(64<<20, time.Second, true, SandboxPolicyRequire, "", t.Logf)
	if err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
	cmd := exec.Command(os.Args[0])
	if err := limits.configureCmd(cmd); err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
	root := limits.root
	if root == "" {
		t.Fatal("full sandbox root is empty")
	}
	limits.release()
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("sandbox root %s survived release", root)
	}
}

// TestSandboxAutoFallback proves the auto policy falls back for a signed
// low/medium invocation when cgroup v2 or the root is unavailable, and counts
// each fallback.
func TestSandboxAutoFallback(t *testing.T) {
	t.Run("cgroup unavailable", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(envCgroupBase, file)
		before := counterValue(metricSandboxFallbacks)
		beforeLabeled := labeledCounterValue(metricSandboxFallbacks, SandboxProcessGroup)
		limits, err := prepareLimits(64<<20, time.Second, false, SandboxPolicyAuto, "", t.Logf)
		if err != nil {
			t.Fatalf("auto must not fail when cgroup v2 is unavailable: %v", err)
		}
		defer limits.release()
		if mode := limits.SandboxMode(); mode != SandboxProcessGroup {
			t.Fatalf("sandbox mode = %q, want %q", mode, SandboxProcessGroup)
		}
		if delta := counterValue(metricSandboxFallbacks) - before; delta < 1 {
			t.Fatalf("fallback counter delta = %d, want >= 1", delta)
		}
		if delta := labeledCounterValue(metricSandboxFallbacks, SandboxProcessGroup) - beforeLabeled; delta < 1 {
			t.Fatalf("process_group labeled fallback delta = %d, want >= 1", delta)
		}
		if limits.fallbackFrom != SandboxNamespacesSeccomp || limits.fallbackTo != SandboxProcessGroup {
			t.Fatalf("fallback = %q -> %q, want %q -> %q", limits.fallbackFrom, limits.fallbackTo, SandboxNamespacesSeccomp, SandboxProcessGroup)
		}
		assertFallbackAudit(t, limits)
	})

	t.Run("root unavailable", func(t *testing.T) {
		limits, err := prepareLimits(64<<20, time.Second, false, SandboxPolicyAuto, "", t.Logf)
		if err != nil {
			t.Skipf("cgroup v2 unavailable: %v", err)
		}
		defer limits.release()
		if limits.cgroup == nil {
			// This subtest exercises the cgroup_only fallback when the full
			// root/chroot setup fails; without an active cgroup the fallback
			// is process_group, which the "cgroup unavailable" subtest covers.
			t.Skip("cgroup v2 unavailable; cgroup_only fallback needs an active cgroup")
		}
		file := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(envSandboxRootBase, file)
		before := counterValue(metricSandboxFallbacks)
		beforeLabeled := labeledCounterValue(metricSandboxFallbacks, SandboxCgroupOnly)
		cmd := exec.Command(os.Args[0])
		if err := limits.configureCmd(cmd); err != nil {
			t.Fatalf("auto must not fail when the root cannot be created: %v", err)
		}
		if mode := limits.SandboxMode(); mode != SandboxCgroupOnly {
			t.Fatalf("sandbox mode = %q, want %q", mode, SandboxCgroupOnly)
		}
		if delta := counterValue(metricSandboxFallbacks) - before; delta < 1 {
			t.Fatalf("fallback counter delta = %d, want >= 1", delta)
		}
		if delta := labeledCounterValue(metricSandboxFallbacks, SandboxCgroupOnly) - beforeLabeled; delta < 1 {
			t.Fatalf("cgroup_only labeled fallback delta = %d, want >= 1", delta)
		}
		if limits.fallbackFrom != SandboxNamespacesSeccomp || limits.fallbackTo != SandboxCgroupOnly {
			t.Fatalf("fallback = %q -> %q, want %q -> %q", limits.fallbackFrom, limits.fallbackTo, SandboxNamespacesSeccomp, SandboxCgroupOnly)
		}
		assertFallbackAudit(t, limits)
	})

	t.Run("required fails closed", func(t *testing.T) {
		limits, err := prepareLimits(64<<20, time.Second, true, SandboxPolicyRequire, "", t.Logf)
		if err != nil {
			t.Skipf("cgroup v2 unavailable: %v", err)
		}
		defer limits.release()
		file := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv(envSandboxRootBase, file)
		cmd := exec.Command(os.Args[0])
		err = limits.configureCmd(cmd)
		if err == nil {
			t.Fatal("required full sandbox with an unusable root must fail closed")
		}
		if !isSandboxSetupError(err) {
			t.Fatalf("error %v is not a sandbox setup error", err)
		}
		if mode := sandboxSetupMode(err); mode != SandboxNamespacesSeccomp {
			t.Fatalf("setup failure mode = %q, want %q", mode, SandboxNamespacesSeccomp)
		}
	})
}

// assertFallbackAudit proves a fallback recorded on limits reaches the audit
// line as sandboxFallback=<from-mode> next to the launched sandbox.
func assertFallbackAudit(t *testing.T, limits *platformLimits) {
	t.Helper()
	var line string
	s := &session{
		limits:          limits,
		sandbox:         limits.SandboxMode(),
		sandboxFallback: limits.fallbackFrom,
		logf:            func(format string, args ...any) { line = fmt.Sprintf(format, args...) },
	}
	s.invID = "inv-fallback"
	s.inv = wasmrun.Invocation{ExecID: "ext.test.pack@1#fallback", ExecRev: 1}
	s.audit(wasmrun.Outcome{})
	if !strings.Contains(line, "sandbox="+limits.SandboxMode()) {
		t.Fatalf("audit %q does not report sandbox=%s", line, limits.SandboxMode())
	}
	if !strings.Contains(line, "sandboxFallback="+SandboxNamespacesSeccomp) {
		t.Fatalf("audit %q does not report sandboxFallback=%s", line, SandboxNamespacesSeccomp)
	}
}

// TestRequireOSLimitsUsesFullSandbox runs a real wasm invocation with
// RequireOSLimits=true and pins the active mode and metric label.
func TestRequireOSLimitsUsesFullSandbox(t *testing.T) {
	requireFullSandbox(t)
	out, err := testHost(t).Run(context.Background(), wasmrun.Invocation{
		ExecID:          "ext.test.pack@1#oslimits-full",
		ExecRev:         1,
		Code:            okModule(""),
		Params:          []byte(`{}`),
		RequireOSLimits: true,
		Broker:          testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
	if err != nil {
		t.Fatalf("require OS limits run: %v", err)
	}
	if out.Status != 0 {
		t.Fatalf("status = %d", out.Status)
	}
	if got := metrics.Current().Labels[labelHandlerSandbox]; got != SandboxNamespacesSeccomp {
		t.Fatalf("handler_sandbox label = %q, want %q", got, SandboxNamespacesSeccomp)
	}
}

// TestFallbackCommand pins the auto-policy launch fallback: the original
// path/args/dir are restored, the seccomp marker is stripped, and the process
// group/Pdeathsig containment remains.
func TestFallbackCommand(t *testing.T) {
	limits := &platformLimits{
		origPath: "/usr/local/bin/relando-handler-host",
		origArgs: []string{"/usr/local/bin/relando-handler-host", "--flag"},
		origDir:  "/tmp",
	}
	cmd := limits.fallbackCommand([]string{
		envSandboxFull + "=1",
		"RELANDO_HANDLER_HOST=1",
		"TZ=UTC",
	})
	if cmd.Path != limits.origPath {
		t.Fatalf("fallback Path = %q, want %q", cmd.Path, limits.origPath)
	}
	if len(cmd.Args) != 2 || cmd.Args[0] != limits.origPath || cmd.Args[1] != "--flag" {
		t.Fatalf("fallback Args = %v", cmd.Args)
	}
	if cmd.Dir != limits.origDir {
		t.Fatalf("fallback Dir = %q, want %q", cmd.Dir, limits.origDir)
	}
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, envSandboxFull+"=") {
			t.Fatalf("fallback environment still contains the seccomp marker: %v", cmd.Env)
		}
	}
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid || cmd.SysProcAttr.Pdeathsig != syscall.SIGKILL {
		t.Fatalf("fallback SysProcAttr = %+v, want Setpgid+Pdeathsig SIGKILL", cmd.SysProcAttr)
	}
}

// TestSeccompFilterShape pins the BPF program: arch check first, a deny pair
// per syscall, and a final ALLOW.
func TestSeccompFilterShape(t *testing.T) {
	arch, denied, ok := seccompSpec()
	if !ok {
		t.Skip("no seccomp syscall table for this architecture")
	}
	filter := buildSeccompFilter(arch, append(denied, denied[0])) // duplicate on purpose
	if len(filter) < 4 {
		t.Fatalf("filter length = %d", len(filter))
	}
	if filter[0].K != seccompDataArchOffset {
		t.Fatalf("filter[0].K = %d, want arch offset %d", filter[0].K, seccompDataArchOffset)
	}
	if filter[1].K != arch || filter[1].Jt != 1 || filter[1].Jf != 0 {
		t.Fatalf("arch compare = %+v, want arch %#x with Jt=1 Jf=0", filter[1], arch)
	}
	if filter[2].K != unix.SECCOMP_RET_ERRNO|uint32(unix.EPERM) {
		t.Fatalf("arch mismatch action = %#x, want ERRNO|EPERM", filter[2].K)
	}
	if last := filter[len(filter)-1]; last.K != unix.SECCOMP_RET_ALLOW {
		t.Fatalf("final action = %#x, want ALLOW", last.K)
	}
	wantLen := 4 + 2*len(denied) + 1
	if len(filter) != wantLen {
		t.Fatalf("filter length = %d, want %d (deduplicated)", len(filter), wantLen)
	}
}
