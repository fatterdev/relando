package handlerhost

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// Isolation configuration (ADR-0010 isolation review §4).
const (
	// EnvIsolation selects the handler isolation mode:
	// inprocess | subprocess | auto. Default inprocess (lab compatible).
	EnvIsolation = "AGENT_HANDLER_ISOLATION"
	// EnvHostPath names the relando-handler-host child binary. Missing
	// binaries fail closed in subprocess mode and for high-risk auto
	// invocations.
	EnvHostPath = "AGENT_HANDLER_HOST_PATH"
	// EnvRequireIsolation fails startup when a high-risk grant is configured
	// without an active subprocess path (AGENT_REQUIRE_HANDLER_ISOLATION=1).
	EnvRequireIsolation = "AGENT_REQUIRE_HANDLER_ISOLATION"
	// EnvMemoryMB configures the child process memory limit in MiB. The
	// Windows job object enforces it as a committed-memory cap; Linux enforces
	// it with cgroup v2 memory.max when the per-invocation cgroup is available.
	EnvMemoryMB = "AGENT_HANDLER_HOST_MEMORY_MB"
	// EnvSandbox selects the sandbox policy: require (default) | auto. require
	// permits no fallback for any subprocess invocation; auto lets a signed
	// low/medium-risk invocation fall back to the weaker platform containment
	// when the full sandbox cannot be created (D1/D2, 2026-11-10). auto never
	// relaxes the high-risk/unsigned requirement.
	EnvSandbox = "AGENT_HANDLER_SANDBOX"

	// DefaultMemoryLimitMB is the child process memory cap (review §5).
	DefaultMemoryLimitMB = 256
	// MinMemoryLimitMB and MaxMemoryLimitMB bound the configured value.
	MinMemoryLimitMB = 16
	MaxMemoryLimitMB = 4096

	// childBinaryName is the shipped child binary name.
	childBinaryName = "relando-handler-host"
)

// Mode is one handler isolation mode.
type Mode string

const (
	// ModeInProcess runs handlers in the Agent process (default).
	ModeInProcess Mode = "inprocess"
	// ModeSubprocess runs every pack handler/bundle-engine invocation in the
	// child host.
	ModeSubprocess Mode = "subprocess"
	// ModeAuto routes high-risk invocations (tool_run, store_exec, net_http,
	// net_tcp in the entry capabilities or module imports) to the child host
	// and everything else in process.
	ModeAuto Mode = "auto"
)

// Config is the resolved handler isolation configuration.
type Config struct {
	Mode             Mode
	HostPath         string
	MemoryLimitMB    int
	RequireIsolation bool
	SandboxPolicy    SandboxPolicy
}

// LoadConfigFromEnv reads the isolation env surface. Invalid values fail
// closed (the caller decides whether that is fatal).
func LoadConfigFromEnv() (Config, error) {
	cfg := Config{MemoryLimitMB: DefaultMemoryLimitMB, SandboxPolicy: SandboxPolicyRequire}
	switch raw := strings.TrimSpace(os.Getenv(EnvIsolation)); raw {
	case "", string(ModeInProcess):
		cfg.Mode = ModeInProcess
	case string(ModeSubprocess):
		cfg.Mode = ModeSubprocess
	case string(ModeAuto):
		cfg.Mode = ModeAuto
	default:
		return Config{}, fmt.Errorf("%s %q is invalid (want inprocess|subprocess|auto; fail-closed)", EnvIsolation, raw)
	}
	cfg.RequireIsolation = os.Getenv(EnvRequireIsolation) == "1"
	policy, err := ParseSandboxPolicy(os.Getenv(EnvSandbox))
	if err != nil {
		return Config{}, err
	}
	cfg.SandboxPolicy = policy
	if raw := strings.TrimSpace(os.Getenv(EnvMemoryMB)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < MinMemoryLimitMB || n > MaxMemoryLimitMB {
			return Config{}, fmt.Errorf("%s %q is invalid (want %d..%d MiB; fail-closed)", EnvMemoryMB, raw, MinMemoryLimitMB, MaxMemoryLimitMB)
		}
		cfg.MemoryLimitMB = n
	}
	cfg.HostPath = resolveHostPath()
	return cfg, nil
}

// resolveHostPath returns the configured child binary or, when the env var is
// unset, the shipped binary next to the Agent executable. Empty means the
// child is not available and subprocess-routed invocations fail closed.
func resolveHostPath() string {
	if raw := strings.TrimSpace(os.Getenv(EnvHostPath)); raw != "" {
		return raw
	}
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	name := childBinaryName
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	candidate := filepath.Join(filepath.Dir(exe), name)
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		return candidate
	}
	return ""
}

// Resolve routes one invocation (review §4 plus the 2026-11-09 decision):
//
//	subprocess if the mode is subprocess, or the mode is auto and any entry
//	capability / module import is high-risk (tool_run, store_exec, net_http,
//	net_tcp), or the pack is not host-trusted (unsigned). Otherwise
//	in-process. A missing child binary fails closed whenever the route would
//	be subprocess. ModeInProcess is an explicit lab override; production sets
//	auto plus AGENT_REQUIRE_HANDLER_ISOLATION=1.
func (c Config) Resolve(highRisk, unsigned bool) (Mode, error) {
	switch c.Mode {
	case ModeSubprocess:
		if strings.TrimSpace(c.HostPath) == "" {
			return "", fmt.Errorf("handler isolation subprocess requires %s (child binary missing; fail-closed)", EnvHostPath)
		}
		return ModeSubprocess, nil
	case ModeAuto:
		if !highRisk && !unsigned {
			return ModeInProcess, nil
		}
		if strings.TrimSpace(c.HostPath) == "" {
			return "", fmt.Errorf("handler isolation auto routes high-risk or unsigned invocations to the subprocess host but %s is not configured (fail-closed)", EnvHostPath)
		}
		return ModeSubprocess, nil
	default:
		return ModeInProcess, nil
	}
}

// HighRiskCaps reports whether any capability is in the high-risk set
// ({tool_run, store_exec, net_http, net_tcp}).
func HighRiskCaps(caps []packmanifest.Capability) bool {
	for _, c := range caps {
		if packmanifest.IsHighRisk(c) {
			return true
		}
	}
	return false
}

// ProfileHasHighRiskGrant reports whether the host-wide or any per-pack grant
// is high-risk.
func ProfileHasHighRiskGrant(profile *capability.Profile) bool {
	if profile == nil {
		return false
	}
	if profileHasHighRiskNames(profile.Grant) {
		return true
	}
	for _, pack := range profile.Packs {
		if profileHasHighRiskNames(pack.Grant) {
			return true
		}
	}
	return false
}

func profileHasHighRiskNames(names []string) bool {
	for _, name := range names {
		if c, ok := packmanifest.ParseCapability(name); ok && packmanifest.IsHighRisk(c) {
			return true
		}
	}
	return false
}

// CheckStartup fails closed when AGENT_REQUIRE_HANDLER_ISOLATION=1 is set and
// a high-risk grant is configured without an active subprocess path.
func (c Config) CheckStartup(profile *capability.Profile) error {
	if !c.RequireIsolation {
		return nil
	}
	if c.Mode == ModeInProcess {
		return fmt.Errorf("%s=1 requires %s=auto|subprocess, got inprocess (fail-closed)",
			EnvRequireIsolation, EnvIsolation)
	}
	if !ProfileHasHighRiskGrant(profile) {
		// Unsigned packs still route through auto; the child path must be
		// present even when no high-risk grant is configured.
		if _, err := os.Stat(c.HostPath); err != nil {
			return fmt.Errorf("%s=1: handler host binary %s: %w (fail-closed)", EnvRequireIsolation, c.HostPath, err)
		}
		return nil
	}
	mode, err := c.Resolve(true, false)
	if err != nil || mode != ModeSubprocess {
		return fmt.Errorf("%s=1 but high-risk grants have no active subprocess path (mode=%q path=%q; fail-closed)",
			EnvRequireIsolation, c.Mode, c.HostPath)
	}
	if _, err := os.Stat(c.HostPath); err != nil {
		return fmt.Errorf("%s=1: handler host binary %s: %w (fail-closed)", EnvRequireIsolation, c.HostPath, err)
	}
	return nil
}

// MemoryLimitBytes returns the configured child memory limit in bytes.
func (c Config) MemoryLimitBytes() int64 {
	mb := c.MemoryLimitMB
	if mb <= 0 {
		mb = DefaultMemoryLimitMB
	}
	return int64(mb) << 20
}
