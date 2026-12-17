package handlerhost

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/wasmrun"
)

// TestConfigureCmdReturnsError pins the P2.1 platform hook signature: both
// sandbox implementations can fail closed before the child starts.
func TestConfigureCmdReturnsError(t *testing.T) {
	var cmd exec.Cmd
	if err := (&platformLimits{}).configureCmd(&cmd); err != nil {
		t.Fatalf("configureCmd: %v", err)
	}
}

// TestSandboxModeNonEmpty proves the active containment is reported and stays
// within the known mode set. On Windows the default require policy selects the
// AppContainer; a failure to create it fails the test closed (never skipped).
// On Linux the probe uses the auto policy so a developer host without the full
// namespaces sandbox still reports a real fallback mode; TestSandboxModeFull
// covers the required full-sandbox mode.
func TestSandboxModeNonEmpty(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("no OS sandbox on this platform")
	}
	policy := SandboxPolicyRequire
	if runtime.GOOS == "linux" {
		policy = SandboxPolicyAuto
	}
	limits, err := prepareLimits(64<<20, time.Second, false, policy, "", nil)
	if err != nil {
		t.Fatalf("prepareLimits: %v", err)
	}
	defer limits.release()
	cmd := exec.Command(os.Args[0])
	if err := limits.configureCmd(cmd); err != nil {
		t.Fatalf("configureCmd: %v", err)
	}
	mode := limits.SandboxMode()
	switch mode {
	case SandboxAppContainer, SandboxRestrictedToken, SandboxJobObject, SandboxNamespacesSeccomp, SandboxCgroupOnly, SandboxProcessGroup:
	default:
		t.Fatalf("sandbox mode = %q, want an active containment mode", mode)
	}
	if runtime.GOOS == "windows" && mode != SandboxAppContainer {
		t.Fatalf("sandbox mode = %q, want appcontainer under the default require policy", mode)
	}
}

// TestAuditIncludesSandboxMode pins the audit line field added by P2.1.
func TestAuditIncludesSandboxMode(t *testing.T) {
	var got string
	s := &session{
		limits:     &platformLimits{},
		sandbox:    (&platformLimits{}).SandboxMode(),
		logf:       func(format string, args ...any) { got = format },
		entrypoint: "apply",
	}
	s.invID = "inv-1"
	s.inv = wasmrun.Invocation{ExecID: "ext.test.pack@1#audit", ExecRev: 1}
	s.audit(wasmrun.Outcome{})
	if !strings.Contains(got, "sandbox=") {
		t.Fatalf("audit format %q does not include sandbox", got)
	}
}

// TestAuditFallbackContext pins the P3.2 audit field: a policy-permitted
// fallback adds sandboxFallback=<from-mode> next to the launched sandbox, and
// the field is absent when the strongest available mode launched.
func TestAuditFallbackContext(t *testing.T) {
	var got string
	s := &session{
		limits:          &platformLimits{},
		sandbox:         SandboxCgroupOnly,
		sandboxFallback: SandboxNamespacesSeccomp,
		logf:            func(format string, args ...any) { got = fmt.Sprintf(format, args...) },
		entrypoint:      "apply",
	}
	s.invID = "inv-1"
	s.inv = wasmrun.Invocation{ExecID: "ext.test.pack@1#audit", ExecRev: 1}
	s.audit(wasmrun.Outcome{})
	if !strings.Contains(got, "sandbox=cgroup_only") {
		t.Fatalf("audit %q does not include the launched sandbox", got)
	}
	if !strings.Contains(got, "sandboxFallback=namespaces_seccomp") {
		t.Fatalf("audit %q does not include the fallback origin", got)
	}

	got = ""
	s.sandbox = SandboxAppContainer
	s.sandboxFallback = ""
	s.audit(wasmrun.Outcome{})
	if strings.Contains(got, "sandboxFallback=") {
		t.Fatalf("audit %q invented a fallback field", got)
	}
}

// TestSandboxSetupErrorCarriesMode pins the mode label source for
// relando_agent_handler_sandbox_setup_failures_total{mode=...}.
func TestSandboxSetupErrorCarriesMode(t *testing.T) {
	err := sandboxSetupf(SandboxAppContainer, "profile: %s", "denied")
	if !isSandboxSetupError(err) {
		t.Fatalf("%v is not a sandbox setup error", err)
	}
	if got := sandboxSetupMode(err); got != SandboxAppContainer {
		t.Fatalf("mode = %q, want %q", got, SandboxAppContainer)
	}
	if got := sandboxSetupMode(fmt.Errorf("plain")); got != SandboxNone {
		t.Fatalf("plain error mode = %q, want %q", got, SandboxNone)
	}
}

// TestRecordSandboxFallback pins the aggregate + labeled counter and the
// fallback origin/target used by the audit line.
func TestRecordSandboxFallback(t *testing.T) {
	beforeFlat := counterValue(metricSandboxFallbacks)
	beforeLabeled := labeledCounterValue(metricSandboxFallbacks, SandboxCgroupOnly)
	l := &platformLimits{}
	l.recordSandboxFallback(SandboxNamespacesSeccomp, SandboxCgroupOnly)
	if got := counterValue(metricSandboxFallbacks) - beforeFlat; got != 1 {
		t.Fatalf("flat fallback counter delta = %d, want 1", got)
	}
	if got := labeledCounterValue(metricSandboxFallbacks, SandboxCgroupOnly) - beforeLabeled; got != 1 {
		t.Fatalf("cgroup_only labeled counter delta = %d, want 1", got)
	}
	if l.fallbackFrom != SandboxNamespacesSeccomp || l.fallbackTo != SandboxCgroupOnly {
		t.Fatalf("fallback = %q -> %q, want %q -> %q", l.fallbackFrom, l.fallbackTo, SandboxNamespacesSeccomp, SandboxCgroupOnly)
	}
	// A later downgrade keeps the original origin and moves the target.
	l.recordSandboxFallback(SandboxCgroupOnly, SandboxProcessGroup)
	if l.fallbackFrom != SandboxNamespacesSeccomp || l.fallbackTo != SandboxProcessGroup {
		t.Fatalf("second fallback = %q -> %q, want origin preserved and target process_group", l.fallbackFrom, l.fallbackTo)
	}
}

// TestRecordSandboxSetupFailure pins the aggregate + per-mode setup failure
// counters.
func TestRecordSandboxSetupFailure(t *testing.T) {
	beforeFlat := counterValue(metricSandboxSetupFailures)
	beforeLabeled := labeledCounterValue(metricSandboxSetupFailures, SandboxAppContainer)
	recordSandboxSetupFailure(sandboxSetupf(SandboxAppContainer, "profile unavailable"))
	if got := counterValue(metricSandboxSetupFailures) - beforeFlat; got != 1 {
		t.Fatalf("flat setup failure delta = %d, want 1", got)
	}
	if got := labeledCounterValue(metricSandboxSetupFailures, SandboxAppContainer) - beforeLabeled; got != 1 {
		t.Fatalf("appcontainer labeled setup failure delta = %d, want 1", got)
	}
	// A non-sandbox error is labeled none; it does not invent a mode.
	beforeNone := labeledCounterValue(metricSandboxSetupFailures, SandboxNone)
	recordSandboxSetupFailure(fmt.Errorf("child binary missing"))
	if got := labeledCounterValue(metricSandboxSetupFailures, SandboxNone) - beforeNone; got != 1 {
		t.Fatalf("none labeled setup failure delta = %d, want 1", got)
	}
}
