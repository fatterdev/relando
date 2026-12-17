package handlerhost

import (
	"errors"
	"fmt"
	"strings"

	"github.com/fatterdev/relando/agent/internal/metrics"
)

// Sandbox mode identifiers. They describe the active OS containment for one
// child invocation and are reported in the audit line, the handler_sandbox
// metrics label, and the sandbox failure/fallback counters.
const (
	SandboxAppContainer      = "appcontainer"
	SandboxNamespacesSeccomp = "namespaces_seccomp"
	SandboxRestrictedToken   = "restricted_token"
	SandboxCgroupOnly        = "cgroup_only"
	SandboxJobObject         = "job_object"
	SandboxProcessGroup      = "process_group"
	SandboxNone              = "none"

	metricSandboxSetupFailures = "relando_agent_handler_sandbox_setup_failures_total"
	metricSandboxFallbacks     = "relando_agent_handler_sandbox_fallbacks_total"
	labelHandlerSandbox        = "handler_sandbox"
)

// SandboxPolicy is the startup policy for the full OS sandbox (D1/D2,
// 2026-11-10): require is the default and permits no fallback for any
// subprocess invocation; auto lets a signed low/medium-risk invocation fall
// back to the weaker platform containment (restricted LUA token + job object
// on Windows, cgroup v2 + process group/CPU/NOFILE on Linux) when the full
// sandbox cannot be created. auto never relaxes the high-risk/unsigned
// requirement.
type SandboxPolicy string

const (
	// SandboxPolicyRequire requires the full OS sandbox for every subprocess
	// invocation and fails closed when it cannot be created.
	SandboxPolicyRequire SandboxPolicy = "require"
	// SandboxPolicyAuto prefers the full OS sandbox and allows the documented
	// fallback for signed low/medium-risk invocations only.
	SandboxPolicyAuto SandboxPolicy = "auto"
)

// ParseSandboxPolicy validates an AGENT_HANDLER_SANDBOX value. The empty value
// selects the default (require); anything else fails closed so a typo cannot
// silently weaken the sandbox.
func ParseSandboxPolicy(raw string) (SandboxPolicy, error) {
	switch strings.TrimSpace(raw) {
	case "", string(SandboxPolicyRequire):
		return SandboxPolicyRequire, nil
	case string(SandboxPolicyAuto):
		return SandboxPolicyAuto, nil
	default:
		return "", fmt.Errorf("%s %q is invalid (want require|auto; fail-closed)", EnvSandbox, raw)
	}
}

// normalized returns the effective policy, treating the zero value as the
// secure default.
func (p SandboxPolicy) normalized() SandboxPolicy {
	if p == "" {
		return SandboxPolicyRequire
	}
	return p
}

// allowsFallback reports whether a signed low/medium-risk invocation may use
// the weaker platform containment when the full sandbox is unavailable.
func (p SandboxPolicy) allowsFallback() bool {
	return p.normalized() == SandboxPolicyAuto
}

// sandboxSetupError marks a fail-closed sandbox setup failure so Host.start
// can count it once in relando_agent_handler_sandbox_setup_failures_total and
// label the mode whose setup failed.
type sandboxSetupError struct {
	mode string
	err  error
}

func (e *sandboxSetupError) Error() string { return e.err.Error() }
func (e *sandboxSetupError) Unwrap() error { return e.err }

// SandboxMode reports the sandbox mode whose setup failed.
func (e *sandboxSetupError) SandboxMode() string { return e.mode }

// sandboxSetupf builds a fail-closed sandbox setup error for mode.
func sandboxSetupf(mode, format string, args ...any) error {
	return &sandboxSetupError{mode: mode, err: fmt.Errorf(format, args...)}
}

// isSandboxSetupError reports whether err is a sandbox setup failure.
func isSandboxSetupError(err error) bool {
	var target *sandboxSetupError
	return err != nil && errors.As(err, &target)
}

// sandboxSetupMode returns the mode whose setup failed, or SandboxNone when err
// is not a sandbox setup failure (for example a missing child binary).
func sandboxSetupMode(err error) string {
	var target *sandboxSetupError
	if err != nil && errors.As(err, &target) && target.mode != "" {
		return target.mode
	}
	return SandboxNone
}

// recordSandboxSetupFailure increments the aggregate and per-mode setup failure
// counters once for a fail-closed sandbox setup error.
func recordSandboxSetupFailure(err error) {
	metrics.Inc(metricSandboxSetupFailures)
	metrics.IncLabeled(metricSandboxSetupFailures, sandboxSetupMode(err))
}

// recordSandboxFallback counts one policy-permitted fallback and records its
// origin and target for the audit line. The aggregate counter keeps its
// existing meaning; the labeled dimension names the weaker mode actually used
// after the fallback.
func (l *platformLimits) recordSandboxFallback(from, to string) {
	metrics.Inc(metricSandboxFallbacks)
	metrics.IncLabeled(metricSandboxFallbacks, to)
	if l.fallbackFrom == "" {
		l.fallbackFrom = from
	}
	l.fallbackTo = to
}
