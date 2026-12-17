//go:build !windows && !linux

package handlerhost

import (
	"os/exec"
	"sync"
	"time"
)

// platformLimits is a no-op containment for development platforms that are
// not production targets (review §5 targets Windows and Linux). The process
// boundary still contains crashes; OS-level limits are documented as
// unavailable and the host logs a one-time warning.
type platformLimits struct {
	// fallbackFrom/fallbackTo exist for the shared sandbox helpers; this
	// platform never falls back (high-risk/unsigned fail closed).
	fallbackFrom string
	fallbackTo   string
}

var unsupportedWarn sync.Once

func prepareLimits(_ int64, _ time.Duration, require bool, _ SandboxPolicy, _ string, logf func(string, ...any)) (*platformLimits, error) {
	if require {
		return nil, sandboxSetupf(SandboxNone, "handler host: OS-level child limits are unavailable on this platform; high-risk or unsigned invocations fail closed (production targets Windows and Linux)")
	}
	unsupportedWarn.Do(func() {
		logf("handler host: OS-level child limits are unavailable on this platform (containment without memory/CPU caps; production targets Windows and Linux)")
	})
	return &platformLimits{}, nil
}

func (l *platformLimits) configureCmd(_ *exec.Cmd) error { return nil }

// startChild uses the normal os/exec launch; no OS sandbox exists here.
func (l *platformLimits) startChild(cmd *exec.Cmd, _ []string) (*exec.Cmd, childStdio, error) {
	stdio, err := startStdio(cmd)
	if err != nil {
		return nil, childStdio{}, err
	}
	return cmd, stdio, nil
}

// SandboxMode reports that no OS sandbox is available on development platforms.
func (l *platformLimits) SandboxMode() string { return SandboxNone }

func (l *platformLimits) attach(_ *exec.Cmd) error { return nil }

func (l *platformLimits) kill(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func (l *platformLimits) release() {}

func (l *platformLimits) childEnvVars() []string { return nil }

func applyChildLimits() error { return nil }

// peakMemoryBytes is unavailable on development platforms.
func peakMemoryBytes(*exec.Cmd, *platformLimits) int64 { return 0 }
