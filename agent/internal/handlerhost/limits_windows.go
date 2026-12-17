//go:build windows

package handlerhost

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// platformLimits is the Windows containment for one child process: a job
// object with a committed-memory cap, a single active process, kill-on-close,
// and either the full AppContainer (P2.2, default) or the restricted LUA token
// fallback (only for signed low/medium-risk invocations with
// AGENT_HANDLER_SANDBOX=auto).
type platformLimits struct {
	job         windows.Handle
	token       windows.Token
	process     windows.Handle
	memoryBytes int64
	ac          *appContainerProfile
	policy      SandboxPolicy
	require     bool
	logf        func(string, ...any)

	// fallbackFrom/fallbackTo record a policy-permitted downgrade for the
	// audit line (for example appcontainer -> restricted_token).
	fallbackFrom string
	fallbackTo   string
}

const (
	// createRestrictedToken flags: DISABLE_MAX_PRIVILEGE (0x1) removes all
	// privileges; LUA_TOKEN (0x4) makes administrator group SIDs deny-only.
	restrictedTokenFlags = 0x1 | 0x4
)

var (
	advapi32                  = windows.NewLazySystemDLL("advapi32.dll")
	procCreateRestrictedToken = advapi32.NewProc("CreateRestrictedToken")
)

// newJobObject creates the per-invocation job: committed-memory cap, a single
// active process, and kill-on-close.
func newJobObject(memoryLimitBytes int64) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, fmt.Errorf("create job object: %w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY |
		windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	info.BasicLimitInformation.ActiveProcessLimit = 1
	if memoryLimitBytes > 0 {
		info.ProcessMemoryLimit = uintptr(memoryLimitBytes)
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return 0, fmt.Errorf("configure job object: %w", err)
	}
	return job, nil
}

// prepareLimits creates the Windows containment for one invocation. The job
// object is always created. The AppContainer is required for every
// invocation under the default require policy and for every high-risk or
// unsigned invocation; only a signed low/medium-risk invocation with policy
// auto may downgrade to the restricted token + job object.
func prepareLimits(memoryLimitBytes int64, _ time.Duration, require bool, policy SandboxPolicy, _ string, logf func(string, ...any)) (*platformLimits, error) {
	job, err := newJobObject(memoryLimitBytes)
	if err != nil {
		return nil, sandboxSetupf(SandboxJobObject, "handler host: %s (fail-closed)", err)
	}
	limits := &platformLimits{
		job:         job,
		memoryBytes: memoryLimitBytes,
		policy:      policy.normalized(),
		require:     require,
		logf:        logf,
	}
	required := require || !limits.policy.allowsFallback()

	ac, acErr := loadAppContainerProfile()
	if acErr == nil {
		limits.ac = ac
		if !required {
			// auto + signed low/medium: keep the restricted token as the
			// fallback plan in case the launch-time setup (binary copy, pipe
			// labeling, CreateProcess) fails.
			if token, err := newRestrictedToken(); err == nil {
				limits.token = token
			} else if logf != nil {
				logf("handler host: restricted-token fallback unavailable (%v); a launch-time appcontainer failure would run with the Agent token + job object", err)
			}
		}
		return limits, nil
	}
	if required {
		windows.CloseHandle(job)
		return nil, sandboxSetupf(SandboxAppContainer, "handler host: appcontainer required for this invocation but unavailable: %w (fail-closed)", acErr)
	}

	if logf != nil {
		logf("handler host: appcontainer unavailable (%v); signed low/medium-risk invocation falls back to the restricted token + job object", acErr)
	}
	limits.recordSandboxFallback(SandboxAppContainer, SandboxRestrictedToken)
	token, err := newRestrictedToken()
	if err != nil {
		if logf != nil {
			logf("handler host: restricted token unavailable (%v); signed low/medium-risk invocation runs with the Agent token + job object", err)
		}
		limits.recordSandboxFallback(SandboxRestrictedToken, SandboxJobObject)
		return limits, nil
	}
	limits.token = token
	return limits, nil
}

// newRestrictedToken creates a primary LUA token with all privileges disabled.
// It keeps the user identity and medium integrity so inherited stdio pipes
// continue to work. It is the documented fallback for signed low/medium-risk
// invocations only; it is not a substitute for the AppContainer.
func newRestrictedToken() (windows.Token, error) {
	var base windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(),
		windows.TOKEN_DUPLICATE|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_QUERY, &base); err != nil {
		return 0, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer base.Close()

	var restricted windows.Token
	r1, _, e1 := procCreateRestrictedToken.Call(
		uintptr(base),
		uintptr(restrictedTokenFlags),
		0, 0, // no SIDs to disable
		0, 0, // no privileges to delete (DISABLE_MAX_PRIVILEGE removes all)
		0, 0, // no restricted SIDs
		uintptr(unsafe.Pointer(&restricted)),
	)
	if r1 == 0 {
		if e1 != nil {
			return 0, fmt.Errorf("CreateRestrictedToken: %w", e1)
		}
		return 0, fmt.Errorf("CreateRestrictedToken failed")
	}
	return restricted, nil
}

// configureCmd runs the child with the restricted token when it is the active
// containment. The AppContainer launch path ignores SysProcAttr and uses
// STARTUPINFOEX instead.
func (l *platformLimits) configureCmd(cmd *exec.Cmd) error {
	if l.token != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Token: syscall.Token(l.token)}
	}
	return nil
}

// startChild launches the child with the active containment: the
// AppContainer launcher when the profile is available, otherwise the normal
// os/exec path with the restricted token. A launch-time AppContainer failure
// falls back only for a signed low/medium-risk invocation with policy auto.
func (l *platformLimits) startChild(cmd *exec.Cmd, env []string) (*exec.Cmd, childStdio, error) {
	if l.ac == nil {
		stdio, err := startStdio(cmd)
		if err != nil {
			return nil, childStdio{}, err
		}
		return cmd, stdio, nil
	}
	stdio, err := l.startAppContainer(cmd, env)
	if err == nil {
		return cmd, stdio, nil
	}
	if l.require || !l.policy.allowsFallback() {
		return nil, childStdio{}, err
	}
	l.ac = nil
	mode := l.SandboxMode()
	l.recordSandboxFallback(SandboxAppContainer, mode)
	if l.logf != nil {
		l.logf("handler host: appcontainer launch failed (%v); signed low/medium-risk invocation falls back to sandbox=%s", err, mode)
	}
	stdio, err = startStdio(cmd)
	if err != nil {
		return nil, childStdio{}, err
	}
	return cmd, stdio, nil
}

// SandboxMode reports the active Windows containment.
func (l *platformLimits) SandboxMode() string {
	if l == nil {
		return SandboxNone
	}
	if l.ac != nil {
		return SandboxAppContainer
	}
	if l.token != 0 {
		return SandboxRestrictedToken
	}
	return SandboxJobObject
}

// attach assigns the started child to the job object. The child blocks on the
// handshake until the parent writes, so the assignment window is not
// guest-controlled code. The AppContainer launcher already holds a process
// handle; the os/exec path opens one.
func (l *platformLimits) attach(cmd *exec.Cmd) error {
	h := l.process
	if h == 0 {
		if cmd.Process == nil {
			return fmt.Errorf("handler host: child process missing for job assignment (fail-closed)")
		}
		var err error
		h, err = windows.OpenProcess(
			windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|
				windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ,
			false, uint32(cmd.Process.Pid))
		if err != nil {
			return fmt.Errorf("open child process: %w (fail-closed)", err)
		}
	}
	if err := windows.AssignProcessToJobObject(l.job, h); err != nil {
		if l.process == 0 {
			windows.CloseHandle(h)
		}
		return fmt.Errorf("assign job object (memory limit %d MiB): %w (fail-closed)", l.memoryBytes>>20, err)
	}
	// Keep the handle for the post-exit peak-memory query.
	l.process = h
	return nil
}

// kill terminates the whole job (the child and any descendants it attempted).
func (l *platformLimits) kill(cmd *exec.Cmd) {
	if l.job != 0 {
		_ = windows.TerminateJobObject(l.job, 1)
		return
	}
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (l *platformLimits) release() {
	if l.process != 0 {
		windows.CloseHandle(l.process)
		l.process = 0
	}
	if l.token != 0 {
		_ = l.token.Close()
		l.token = 0
	}
	if l.job != 0 {
		windows.CloseHandle(l.job) // KILL_ON_JOB_CLOSE reaps any survivor
		l.job = 0
	}
}

// processMemoryCounters mirrors PROCESS_MEMORY_COUNTERS (psapi).
type processMemoryCounters struct {
	CB                      uint32
	PageFaultCount          uint32
	PeakWorkingSetSize      uintptr
	WorkingSetSize          uintptr
	QuotaPeakPagedPoolUsage uintptr
	QuotaPagedPoolUsage     uintptr
	QuotaPeakNonPagedPool   uintptr
	QuotaNonPagedPoolUsage  uintptr
	PagefileUsage           uintptr
	PeakPagefileUsage       uintptr
}

var (
	psapi                    = windows.NewLazySystemDLL("psapi.dll")
	procGetProcessMemoryInfo = psapi.NewProc("GetProcessMemoryInfo")
)

// peakMemoryBytes returns the child's peak working set. The process handle
// keeps the process object alive after exit, so the query runs in close()
// before release().
func peakMemoryBytes(_ *exec.Cmd, l *platformLimits) int64 {
	if l == nil || l.process == 0 {
		return 0
	}
	var counters processMemoryCounters
	counters.CB = uint32(unsafe.Sizeof(counters))
	r1, _, _ := procGetProcessMemoryInfo.Call(
		uintptr(l.process),
		uintptr(unsafe.Pointer(&counters)),
		uintptr(counters.CB),
	)
	if r1 == 0 {
		return 0
	}
	return int64(counters.PeakWorkingSetSize)
}

// childEnvVars adds the standard Windows variables the child needs:
// SYSTEMROOT for the Go runtime, and LOCALAPPDATA because CreateProcessW
// resolves the AppContainer profile under it (an AppContainer launch fails
// with ERROR_ENVVAR_NOT_FOUND when it is missing). Everything else stays
// minimal; AGENT_*/ENGINE_* never reach the child.
func (l *platformLimits) childEnvVars() []string {
	var env []string
	for _, name := range []string{"SYSTEMROOT", "LOCALAPPDATA"} {
		if v := os.Getenv(name); v != "" {
			env = append(env, name+"="+v)
		}
	}
	return env
}

// applyChildLimits is a no-op on Windows: the parent-side job object owns the
// memory limit.
func applyChildLimits() error { return nil }
