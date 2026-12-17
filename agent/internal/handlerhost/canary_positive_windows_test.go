//go:build windows

package handlerhost

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// TestCanaryDetectsInheritedHandle is the positive control for the handle
// canary: an explicitly inherited key-file handle must be detected as valid,
// proving the negative canary is not a false negative.
func TestCanaryDetectsInheritedHandle(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "agent.key")
	if err := os.WriteFile(keyPath, []byte("CANARY_KEY_MATERIAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := os.Open(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	h := windows.Handle(key.Fd())
	if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		t.Fatalf("mark key handle inheritable: %v", err)
	}
	defer windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, 0)

	reportPath := filepath.Join(t.TempDir(), "canary.json")
	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{
		EnvChild + "=1",
		envTestChild + "=probe",
		envCanaryReport + "=" + reportPath,
		envCanaryHandle + "=" + strconv.FormatUint(uint64(h), 10),
		envCanaryHandlePath + "=" + keyPath,
	}
	if v := os.Getenv("SYSTEMROOT"); v != "" {
		cmd.Env = append(cmd.Env, "SYSTEMROOT="+v)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(h)},
	}
	cmd.Dir = os.TempDir()
	driveProbeParent(t, cmd)

	report := readCanaryReport(t, reportPath)
	if !report.HandleSupported || !report.HandleValid {
		t.Fatalf("canary did not detect the explicitly inherited handle: %+v", report)
	}
}
