//go:build linux

package handlerhost

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Linux containment for one child process (sandbox design 2026-11-10 §5,
// D2/D3/D4/D6): a dedicated process group, Pdeathsig orphan prevention,
// CPU-time/file-descriptor rlimits, a cgroup v2 memory.max/pids.max/cpu.max
// cap, and — for every invocation that is not an explicitly allowed
// low/medium-risk fallback — a user/mount/network namespace set, a minimal
// chroot, and a seccomp denylist.
//
// The fallback ladder is fixed by D2:
//
//	namespaces_seccomp  user+mount+net namespaces, minimal chroot, seccomp
//	cgroup_only         cgroup v2 caps only (signed low/medium under auto)
//	process_group       process group + RLIMIT_CPU/RLIMIT_NOFILE only
//
// High-risk and unsigned invocations (require=true) and every invocation under
// the default require policy must use the full sandbox and fail closed when
// any setup step fails. Only a signed low/medium-risk invocation with
// AGENT_HANDLER_SANDBOX=auto may fall back, and each fallback is counted in
// relando_agent_handler_sandbox_fallbacks_total and logged as a warning.
//
// cgroup v2 is the real committed-memory and process/task cap. RLIMIT_AS and
// RLIMIT_NPROC are deliberately not applied: RLIMIT_AS counts virtual address
// space (a 256 MiB or 1 GiB cap produced Go/wazero runtime out-of-memory), and
// RLIMIT_NPROC is per-user, not per-child-tree (a low value caused thread
// creation EAGAIN). seccomp denies fork/vfork/clone3 and the cgroup pids.max
// bounds Go runtime thread creation.
const (
	envRLimitCPU  = "RELANDO_HANDLER_HOST_RLIMIT_CPU"
	envCgroupBase = "AGENT_HANDLER_CGROUP_BASE"
	// envSandboxRootBase overrides the base directory for per-invocation
	// sandbox roots. It must be on a filesystem that allows executing the
	// child binary; the default is os.TempDir(). A root must be on the same
	// filesystem as the child binary for the hardlink fast path.
	envSandboxRootBase = "AGENT_HANDLER_SANDBOX_ROOT_BASE"
	// envSandboxFull marks a child that must install the seccomp filter. The
	// parent sets it only when the namespace/chroot sandbox is active.
	envSandboxFull = "RELANDO_HANDLER_SANDBOX"

	defaultCgroupBase = "/sys/fs/cgroup/relando-handler-host"
	cgroupPIDMax      = "128"
	cgroupCPUQuota    = "100000 100000" // one CPU, 100 ms period

	// rootChildName is the child binary name inside the minimal root.
	rootChildName = "relando-handler-host"
	// rootChildPath is the chroot path of the child binary.
	rootChildPath = "/" + rootChildName
	// rootTmpPath is the only writable directory inside the chroot.
	rootTmpPath = "/tmp"
)

type platformLimits struct {
	cpuSeconds uint64
	cgroup     *cgroupV2
	policy     SandboxPolicy
	required   bool
	logf       func(string, ...any)

	// fallbackFrom/fallbackTo record a policy-permitted downgrade for the
	// audit line (for example namespaces_seccomp -> cgroup_only).
	fallbackFrom string
	fallbackTo   string

	// full is true when the namespace/chroot/seccomp sandbox is configured
	// and the child must install seccomp.
	full bool
	// userNS records whether CLONE_NEWUSER is part of the namespace set.
	userNS bool
	// root is the per-invocation chroot root; empty when the full sandbox is
	// not active.
	root string
	// rootBase is the exact root when the test seam is set (keepRoot), or
	// empty for a fresh temp directory per invocation.
	rootBase string
	// keepRoot is the test seam: the caller owns root cleanup.
	keepRoot bool

	// original launch values, captured before the chroot rewrite so an
	// auto-policy launch fallback can rebuild the command.
	origPath string
	origArgs []string
	origDir  string
}

// cgroupV2 is one per-invocation cgroup. The parent creates it before spawn,
// moves the child in after start (the child blocks on the handshake), and
// removes it after the child exits.
type cgroupV2 struct {
	path string
	logf func(string, ...any)
}

func (c *cgroupV2) write(name, value string) error {
	return os.WriteFile(filepath.Join(c.path, name), []byte(value), 0o644)
}

func (c *cgroupV2) kill() {
	if c == nil {
		return
	}
	// cgroup.kill is available on Linux 5.14+; the process-group SIGKILL
	// remains the fallback.
	_ = c.write("cgroup.kill", "1")
}

func (c *cgroupV2) remove() {
	if c == nil {
		return
	}
	c.kill()
	for i := 0; i < 10; i++ {
		if err := os.Remove(c.path); err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if c.logf != nil {
		c.logf("handler host: cgroup %s could not be removed after child exit (best effort)", c.path)
	}
}

func cgroupBase() string {
	if raw := os.Getenv(envCgroupBase); raw != "" {
		return raw
	}
	return defaultCgroupBase
}

// newCgroupV2 creates one per-invocation cgroup with committed-memory,
// process/task, and CPU caps. Any failure is returned so the caller can fail
// closed when the invocation requires OS limits.
func newCgroupV2(memoryBytes int64, logf func(string, ...any)) (*cgroupV2, error) {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return nil, fmt.Errorf("cgroup v2 not mounted at /sys/fs/cgroup: %w", err)
	}
	base := cgroupBase()
	if err := os.MkdirAll(base, 0o755); err != nil {
		return nil, fmt.Errorf("create cgroup base %s: %w", base, err)
	}
	// The base must expose the controllers to its children. A delegated
	// service-manager slice normally does this already; writing the same
	// values is idempotent. Failure means the base is not delegated for
	// high-risk limits.
	if err := os.WriteFile(filepath.Join(base, "cgroup.subtree_control"), []byte("+memory +pids +cpu"), 0o644); err != nil {
		return nil, fmt.Errorf("enable cgroup controllers on %s: %w", base, err)
	}
	dir, err := os.MkdirTemp(base, "inv-")
	if err != nil {
		return nil, fmt.Errorf("create invocation cgroup under %s: %w", base, err)
	}
	cg := &cgroupV2{path: dir, logf: logf}
	cleanup := func(err error) (*cgroupV2, error) {
		_ = os.Remove(dir)
		return nil, err
	}
	mem := "max"
	if memoryBytes > 0 {
		mem = strconv.FormatInt(memoryBytes, 10)
	}
	if err := cg.write("memory.max", mem); err != nil {
		return cleanup(fmt.Errorf("write memory.max=%s: %w", mem, err))
	}
	if err := cg.write("pids.max", cgroupPIDMax); err != nil {
		return cleanup(fmt.Errorf("write pids.max=%s: %w", cgroupPIDMax, err))
	}
	if err := cg.write("cpu.max", cgroupCPUQuota); err != nil {
		return cleanup(fmt.Errorf("write cpu.max=%q: %w", cgroupCPUQuota, err))
	}
	return cg, nil
}

// prepareLimits creates the cgroup v2 containment for one invocation. The
// namespace/chroot/seccomp root is created later in configureCmd, which has
// the child binary path. A required route (require=true, or the default
// require policy) fails closed when the cgroup is unavailable; a signed
// low/medium-risk invocation under auto falls back to process group +
// CPU/NOFILE and is counted.
func prepareLimits(memoryLimitBytes int64, timeout time.Duration, require bool, policy SandboxPolicy, sandboxRoot string, logf func(string, ...any)) (*platformLimits, error) {
	cpu := uint64(timeout.Seconds()) + 60
	if cpu < 60 {
		cpu = 60
	}
	required := require || !policy.normalized().allowsFallback()
	limits := &platformLimits{
		cpuSeconds: cpu,
		policy:     policy.normalized(),
		required:   required,
		rootBase:   sandboxRoot,
		keepRoot:   sandboxRoot != "",
		logf:       logf,
	}
	cg, err := newCgroupV2(memoryLimitBytes, logf)
	if err != nil {
		if required {
			return nil, sandboxSetupf(SandboxCgroupOnly, "handler host: cgroup v2 limits required for this invocation but unavailable: %w (fail-closed)", err)
		}
		if logf != nil {
			logf("handler host: cgroup v2 limits unavailable (%v); signed low/medium-risk invocation uses process group + CPU/NOFILE only", err)
		}
		limits.recordSandboxFallback(SandboxNamespacesSeccomp, SandboxProcessGroup)
		return limits, nil
	}
	limits.cgroup = cg
	return limits, nil
}

// configureCmd prepares the child launch. It always isolates the child in its
// own process group and kills it when the parent's creating thread dies. When
// the cgroup is active it also creates the per-invocation minimal root and
// switches the command to the chroot path; a required route fails closed and a
// signed low/medium-risk invocation under auto falls back to cgroup_only.
func (l *platformLimits) configureCmd(cmd *exec.Cmd) error {
	cmd.SysProcAttr = fallbackSysProcAttr()
	if l.cgroup == nil {
		return nil
	}
	l.origPath = cmd.Path
	l.origArgs = append([]string(nil), cmd.Args...)
	l.origDir = cmd.Dir
	if err := l.prepareFullSandbox(cmd.Path); err != nil {
		l.cleanupRoot()
		if l.required {
			return sandboxSetupf(SandboxNamespacesSeccomp, "handler host: namespaces/seccomp required for this invocation but unavailable: %w (fail-closed)", err)
		}
		if l.logf != nil {
			l.logf("handler host: namespaces/seccomp unavailable (%v); signed low/medium-risk invocation falls back to sandbox=%s", err, SandboxCgroupOnly)
		}
		l.recordSandboxFallback(SandboxNamespacesSeccomp, SandboxCgroupOnly)
		return nil
	}
	l.full = true
	cmd.Path = rootChildPath
	if len(cmd.Args) == 0 {
		cmd.Args = []string{rootChildPath}
	} else {
		cmd.Args[0] = rootChildPath
	}
	cmd.Dir = rootTmpPath
	cmd.SysProcAttr = l.fullSysProcAttr()
	return nil
}

func fallbackSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
}

// fullSysProcAttr is the namespace/chroot launch. The user namespace maps
// container 0 to the Agent uid/gid, so the child is root inside the namespace
// (it needs CAP_SYS_CHROOT) but has no host capabilities. Root hosts may omit
// CLONE_NEWUSER when user namespaces are unavailable (D6): mount/net
// namespaces are then created directly.
func (l *platformLimits) fullSysProcAttr() *syscall.SysProcAttr {
	attr := fallbackSysProcAttr()
	attr.Chroot = l.root
	attr.Cloneflags = syscall.CLONE_NEWNS | syscall.CLONE_NEWNET
	if l.userNS {
		attr.Cloneflags |= syscall.CLONE_NEWUSER
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
		attr.GidMappingsEnableSetgroups = false
	}
	return attr
}

// prepareFullSandbox creates the per-invocation minimal root and decides the
// namespace strategy. It performs every fallible parent-side step that does
// not require starting the child; a failure is returned so configureCmd can
// fail closed or fall back.
func (l *platformLimits) prepareFullSandbox(binaryPath string) error {
	if err := checkSeccompSupport(); err != nil {
		return err
	}
	useUser, err := namespacePrereqs()
	if err != nil {
		return err
	}
	if binaryPath == "" {
		return fmt.Errorf("child binary path is empty")
	}
	abs, err := filepath.Abs(binaryPath)
	if err != nil {
		return fmt.Errorf("resolve child binary %q: %w", binaryPath, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("resolve child binary symlinks %s: %w", abs, err)
	}
	abs = resolved
	if err := checkStaticELF(abs); err != nil {
		return err
	}
	root, err := l.createRoot(abs)
	if err != nil {
		return err
	}
	l.root = root
	l.userNS = useUser
	return nil
}

// createRoot builds the minimal chroot: the child binary (hard-linked when
// possible, copied otherwise, SHA-256 verified) and a 01777 /tmp. No /proc,
// /sys, /dev, or host mounts are exposed; the Go runtime and wazero run
// without them (verified by the Linux handlerhost suite).
func (l *platformLimits) createRoot(binaryPath string) (string, error) {
	root := ""
	if l.keepRoot {
		// Test seam: the caller fixes the exact root and owns cleanup.
		root = l.rootBase
		if err := os.MkdirAll(root, 0o700); err != nil {
			return "", fmt.Errorf("create sandbox root %s: %w", root, err)
		}
	} else {
		base := sandboxRootBase()
		if err := os.MkdirAll(base, 0o700); err != nil {
			return "", fmt.Errorf("create sandbox root base %s: %w", base, err)
		}
		dir, err := os.MkdirTemp(base, "relando-handler-root-")
		if err != nil {
			return "", fmt.Errorf("create sandbox root under %s: %w", base, err)
		}
		root = dir
	}
	cleanup := func(err error) (string, error) {
		_ = os.RemoveAll(root)
		return "", err
	}
	dst := filepath.Join(root, rootChildName)
	if err := installRootBinary(binaryPath, dst); err != nil {
		return cleanup(err)
	}
	tmp := filepath.Join(root, "tmp")
	if err := os.Mkdir(tmp, 0o777); err != nil {
		return cleanup(fmt.Errorf("create root tmp: %w", err))
	}
	// Mkdir applies the umask and os.FileMode special bits are not the raw
	// 01000 bit; chmod explicitly with ModeSticky so the sticky/world-writable
	// mode is deterministic.
	if err := os.Chmod(tmp, 0o777|os.ModeSticky); err != nil {
		return cleanup(fmt.Errorf("chmod root tmp: %w", err))
	}
	return root, nil
}

// sandboxRootBase returns the configured per-invocation root base. Tests that
// need a known root pass Host.SandboxRoot (the exact root) instead.
func sandboxRootBase() string {
	if raw := strings.TrimSpace(os.Getenv(envSandboxRootBase)); raw != "" {
		return raw
	}
	return os.TempDir()
}

// installRootBinary places the child binary inside the root. A hardlink is
// preferred (no copy, same inode); a copy is SHA-256 verified against the
// source. The destination must be executable.
func installRootBinary(src, dst string) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("stat child binary %s: %w", src, err)
	}
	if srcInfo.IsDir() || srcInfo.Mode()&0o111 == 0 {
		return fmt.Errorf("child binary %s is not an executable file", src)
	}
	if err := os.Link(src, dst); err == nil {
		dstInfo, statErr := os.Stat(dst)
		if statErr != nil {
			return fmt.Errorf("stat hard-linked child binary: %w", statErr)
		}
		if !os.SameFile(srcInfo, dstInfo) {
			return fmt.Errorf("hardlink %s does not reference the source inode", dst)
		}
		return nil
	}
	sum, err := fileSHA256(src)
	if err != nil {
		return fmt.Errorf("hash child binary %s: %w", src, err)
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open child binary %s: %w", src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("create root child binary %s: %w", dst, err)
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, hasher), in)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("copy child binary %s: %w", src, copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close root child binary %s: %w", dst, closeErr)
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != sum {
		return fmt.Errorf("child binary %s changed while copying (hash %s, want %s)", src, got, sum)
	}
	if got, err := fileSHA256(dst); err != nil || got != sum {
		return fmt.Errorf("verify root child binary %s: hash %s, want %s (%v)", dst, got, sum, err)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkStaticELF rejects a dynamically linked child: the minimal root has no
// loader or shared libraries. Production child builds use CGO_ENABLED=0.
func checkStaticELF(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("child binary %s is not a readable ELF executable: %w", path, err)
	}
	defer f.Close()
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_INTERP {
			return fmt.Errorf("child binary %s is dynamically linked (PT_INTERP); the minimal chroot requires a static build (CGO_ENABLED=0)", path)
		}
	}
	return nil
}

// namespacePrereqs checks the namespace facility before the launch. A
// non-root host requires unprivileged user namespaces; root may use mount/net
// namespaces directly when user namespaces are unavailable (D6). The actual
// clone can still fail (for example an LSM policy); startChild then fails
// closed or falls back according to policy.
func namespacePrereqs() (useUser bool, err error) {
	for _, ns := range []string{"mnt", "net"} {
		if _, statErr := os.Stat("/proc/self/ns/" + ns); statErr != nil {
			return false, fmt.Errorf("mount/network namespaces unavailable (/proc/self/ns/%s: %v)", ns, statErr)
		}
	}
	maxUser, maxKnown := readSysctlUint("/proc/sys/user/max_user_namespaces")
	userNSExists := true
	if _, statErr := os.Stat("/proc/self/ns/user"); statErr != nil {
		userNSExists = false
	}
	euid := os.Geteuid()
	if euid != 0 {
		if maxKnown && maxUser == 0 {
			return false, fmt.Errorf("unprivileged user namespaces are disabled (user.max_user_namespaces=0)")
		}
		if v, ok := readSysctlUint("/proc/sys/kernel/unprivileged_userns_clone"); ok && v == 0 {
			return false, fmt.Errorf("unprivileged user namespaces are disabled (kernel.unprivileged_userns_clone=0)")
		}
		if !userNSExists {
			return false, fmt.Errorf("user namespaces unavailable for a non-root Agent (D6 requires them)")
		}
		return true, nil
	}
	if maxKnown && maxUser == 0 {
		return false, nil
	}
	if !userNSExists {
		return false, nil
	}
	return true, nil
}

// readSysctlUint reads a small unsigned sysctl file. A missing or unreadable
// file is reported as unknown so the caller can defer to the launch.
func readSysctlUint(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// startChild launches the child. When the full sandbox is configured, a
// launch-time failure (for example a clone rejected by an LSM) fails closed for
// a required route; a signed low/medium-risk invocation under auto rebuilds
// the command without namespaces/chroot and retries once. The child has not
// started in that path, so this is a parent-side fallback, not a retry after
// the child began executing.
func (l *platformLimits) startChild(cmd *exec.Cmd, env []string) (*exec.Cmd, childStdio, error) {
	if !l.full {
		stdio, err := startStdio(cmd)
		if err != nil {
			return nil, childStdio{}, err
		}
		return cmd, stdio, nil
	}
	stdio, err := startStdio(cmd)
	if err == nil {
		return cmd, stdio, nil
	}
	if l.required {
		return nil, childStdio{}, sandboxSetupf(SandboxNamespacesSeccomp, "handler host: full sandbox launch failed: %w (fail-closed)", err)
	}
	if l.logf != nil {
		l.logf("handler host: full sandbox launch failed (%v); signed low/medium-risk invocation falls back to sandbox=%s", err, SandboxCgroupOnly)
	}
	l.recordSandboxFallback(SandboxNamespacesSeccomp, SandboxCgroupOnly)
	fallback := l.fallbackCommand(env)
	l.full = false
	l.cleanupRoot()
	stdio, err = startStdio(fallback)
	if err != nil {
		return nil, childStdio{}, err
	}
	return fallback, stdio, nil
}

// fallbackCommand rebuilds the original launch without namespaces/chroot for
// the auto-policy fallback. The seccomp marker is removed so the child does
// not install a filter that no longer matches the active sandbox mode.
func (l *platformLimits) fallbackCommand(env []string) *exec.Cmd {
	args := append([]string(nil), l.origArgs...)
	if len(args) == 0 {
		args = []string{l.origPath}
	}
	return &exec.Cmd{
		Path:        l.origPath,
		Args:        args,
		Env:         withoutSandboxMarker(env),
		Dir:         l.origDir,
		SysProcAttr: fallbackSysProcAttr(),
	}
}

func withoutSandboxMarker(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, envSandboxFull+"=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func (l *platformLimits) cleanupRoot() {
	if l.root == "" {
		return
	}
	if !l.keepRoot {
		_ = os.RemoveAll(l.root)
	}
	l.root = ""
}

// SandboxMode reports the active Linux containment: namespaces_seccomp when
// the full sandbox is configured, cgroup_only when only cgroup v2 is active,
// process_group otherwise.
func (l *platformLimits) SandboxMode() string {
	if l == nil {
		return SandboxNone
	}
	if l.full {
		return SandboxNamespacesSeccomp
	}
	if l.cgroup != nil {
		return SandboxCgroupOnly
	}
	return SandboxProcessGroup
}

// usesUserNamespace reports whether CLONE_NEWUSER is part of the active
// namespace set (test/diagnostic accessor).
func (l *platformLimits) usesUserNamespace() bool { return l != nil && l.userNS }

// attach moves the started child into the invocation cgroup. The child blocks
// on the handshake until the parent writes, so the assignment window is not
// guest-controlled code. The user namespace does not prevent the parent
// (outside it) from moving the child.
func (l *platformLimits) attach(cmd *exec.Cmd) error {
	if l.cgroup == nil {
		return nil
	}
	if cmd.Process == nil {
		return fmt.Errorf("handler host: child process missing for cgroup attach (fail-closed)")
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	if err := l.cgroup.write("cgroup.procs", pid); err != nil {
		return fmt.Errorf("handler host: attach child pid %s to cgroup %s: %w (fail-closed)", pid, l.cgroup.path, err)
	}
	return nil
}

// kill terminates the whole process group and the cgroup.
func (l *platformLimits) kill(cmd *exec.Cmd) {
	if l.cgroup != nil {
		l.cgroup.kill()
	}
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

func (l *platformLimits) release() {
	if l.cgroup != nil {
		l.cgroup.remove()
		l.cgroup = nil
	}
	l.cleanupRoot()
	l.full = false
}

// childEnvVars passes the rlimit values and the seccomp marker the child
// applies before the handshake. Host paths never reach the child.
func (l *platformLimits) childEnvVars() []string {
	env := []string{fmt.Sprintf("%s=%d", envRLimitCPU, l.cpuSeconds)}
	if l.full {
		env = append(env, envSandboxFull+"=1")
	}
	return env
}

// peakMemoryBytes returns the child's peak resident set size. Linux reports
// ru_maxrss in KiB; convert to bytes for the Agent metric.
func peakMemoryBytes(cmd *exec.Cmd, _ *platformLimits) int64 {
	if cmd == nil || cmd.ProcessState == nil {
		return 0
	}
	usage, ok := cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if !ok || usage == nil {
		return 0
	}
	return int64(usage.Maxrss) * 1024
}

// applyChildLimits runs in the child before any guest code. Missing or
// invalid values fail closed: the parent always sets them. When the parent
// marks the full sandbox, the seccomp denylist is installed after the rlimits
// and before the handshake; a failure exits before hello, so the parent fails
// the step closed without retrying.
func applyChildLimits() error {
	cpu, err := strconv.ParseUint(os.Getenv(envRLimitCPU), 10, 64)
	if err != nil || cpu == 0 {
		return fmt.Errorf("child limits: missing or invalid %s (fail-closed)", envRLimitCPU)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CPU, &unix.Rlimit{Cur: cpu, Max: cpu}); err != nil {
		return fmt.Errorf("child limits: setrlimit RLIMIT_CPU=%ds: %w (fail-closed)", cpu, err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 64, Max: 64}); err != nil {
		return fmt.Errorf("child limits: setrlimit RLIMIT_NOFILE: %w (fail-closed)", err)
	}
	if os.Getenv(envSandboxFull) == "1" {
		if err := installSeccomp(); err != nil {
			return fmt.Errorf("child limits: seccomp: %w (fail-closed)", err)
		}
	}
	return nil
}
