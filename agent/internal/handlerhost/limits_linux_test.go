//go:build linux

package handlerhost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCgroupV2Limits pins the cgroup v2 values: committed-memory cap,
// process/task cap, and one-CPU quota. It skips when the environment has no
// writable cgroup v2 (developer workstation); CI/high-risk hosts run it as a
// delegated user or root.
func TestCgroupV2Limits(t *testing.T) {
	cg, err := newCgroupV2(64<<20, t.Logf)
	if err != nil {
		t.Skipf("cgroup v2 unavailable: %v", err)
	}
	defer cg.remove()
	want := map[string]string{
		"memory.max": "67108864",
		"pids.max":   cgroupPIDMax,
		"cpu.max":    cgroupCPUQuota,
	}
	for name, expected := range want {
		got, err := os.ReadFile(filepath.Join(cg.path, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if strings.TrimSpace(string(got)) != expected {
			t.Fatalf("%s = %q, want %q", name, strings.TrimSpace(string(got)), expected)
		}
	}
}

// TestCgroupV2RequiredFailsClosed proves a required OS-limit route cannot
// silently fall back when the cgroup base is not writable.
func TestCgroupV2RequiredFailsClosed(t *testing.T) {
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envCgroupBase, file)
	if _, err := prepareLimits(64<<20, time.Second, true, SandboxPolicyRequire, "", func(string, ...any) {}); err == nil {
		t.Fatal("required cgroup limits with an invalid base must fail closed")
	}
}
