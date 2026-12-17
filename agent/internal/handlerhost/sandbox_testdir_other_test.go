//go:build !windows && !linux

package handlerhost

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func sandboxTestDir(t *testing.T) string { t.Helper(); return t.TempDir() }

func sandboxTestCWD(t *testing.T) string { t.Helper(); return os.TempDir() }

func sandboxRootForTest(t *testing.T) string { return "" }

func sandboxReportPaths(t *testing.T, _ string, name string) (string, string) {
	t.Helper()
	p := filepath.Join(sandboxTestDir(t), fmt.Sprintf("%s-%d.json", name, os.Getpid()))
	return p, p
}

// requireFullSandbox is a no-op on development platforms: there is no OS
// sandbox and the shared tests run without one (production targets Windows and
// Linux).
func requireFullSandbox(t *testing.T) {}
