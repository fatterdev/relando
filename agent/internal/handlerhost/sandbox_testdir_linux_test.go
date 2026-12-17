//go:build linux

package handlerhost

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// sandboxTestCWD is the chroot working directory the full sandbox uses.
func sandboxTestCWD(t *testing.T) string { t.Helper(); return rootTmpPath }

// sandboxRootForTest creates the exact per-invocation root the test host
// passes through Host.SandboxRoot. The test owns cleanup.
func sandboxRootForTest(t *testing.T) string { t.Helper(); return t.TempDir() }

// sandboxReportPaths maps a child-visible /tmp report to the parent-side
// <root>/tmp path.
func sandboxReportPaths(t *testing.T, root, name string) (string, string) {
	t.Helper()
	file := fmt.Sprintf("%s-%d.json", name, os.Getpid())
	return filepath.Join(rootTmpPath, file), filepath.Join(root, "tmp", file)
}

// requireFullSandbox skips a test when the host cannot provide the full Linux
// sandbox (no user namespaces, no cgroup v2, or a dynamically linked test
// binary). The required-route fail-closed behavior is covered by
// TestSandboxAutoFallback and TestSandboxModeFull.
func requireFullSandbox(t *testing.T) {
	t.Helper()
	if err := linuxSandboxPrereqs(); err != nil {
		t.Skipf("full Linux sandbox unavailable: %v", err)
	}
}

// linuxSandboxPrereqs probes the parent-side prerequisites without starting a
// child: seccomp table, namespaces, static test binary, and a writable cgroup
// v2 base.
func linuxSandboxPrereqs() error {
	if err := checkSeccompSupport(); err != nil {
		return err
	}
	if _, err := namespacePrereqs(); err != nil {
		return err
	}
	if err := checkStaticELF(os.Args[0]); err != nil {
		return fmt.Errorf("%w (run with CGO_ENABLED=0)", err)
	}
	cg, err := newCgroupV2(64<<20, nil)
	if err != nil {
		return err
	}
	cg.remove()
	return nil
}
