//go:build linux

package handlerhost

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestCanaryDetectsInheritedHandle is the positive control for the fd canary:
// an explicitly inherited key-file descriptor must be detected as valid,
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

	reportPath := filepath.Join(t.TempDir(), "canary.json")
	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{
		EnvChild + "=1",
		envTestChild + "=probe",
		envCanaryReport + "=" + reportPath,
		// ExtraFiles are mapped to child descriptors starting at 3.
		envCanaryHandle + "=3",
		envCanaryHandlePath + "=" + keyPath,
	}
	cmd.ExtraFiles = []*os.File{key}
	cmd.Dir = os.TempDir()
	driveProbeParent(t, cmd)

	report := readCanaryReport(t, reportPath)
	if !report.HandleSupported || !report.HandleValid {
		t.Fatalf("canary did not detect the explicitly inherited descriptor: %+v", report)
	}
}
