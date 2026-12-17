//go:build windows

package handlerhost

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// appContainerTestDir returns the AppContainer-writable folder when the
// profile can be created, or "" when the test should use a temp dir (for
// example policy auto on a host where the profile cannot be created).
func appContainerTestDir() string {
	prof, err := loadAppContainerProfile()
	if err != nil {
		return ""
	}
	return prof.folder
}

func sandboxTestDir(t *testing.T) string {
	t.Helper()
	if dir := appContainerTestDir(); dir != "" {
		return dir
	}
	return t.TempDir()
}

func sandboxTestCWD(t *testing.T) string {
	t.Helper()
	if dir := appContainerTestDir(); dir != "" {
		return dir
	}
	return os.TempDir()
}

// sandboxReportPath returns a unique child-writable report path in the
// AppContainer folder (the only low-integrity child-writable location).
func sandboxReportPath(t *testing.T, name string) string {
	t.Helper()
	return filepath.Join(sandboxTestDir(t), fmt.Sprintf("%s-%d.json", name, os.Getpid()))
}

// sandboxRootForTest is empty on Windows: there is no chroot.
func sandboxRootForTest(t *testing.T) string { return "" }

// sandboxReportPaths uses the AppContainer-writable folder for both paths.
func sandboxReportPaths(t *testing.T, _ string, name string) (string, string) {
	t.Helper()
	p := filepath.Join(sandboxTestDir(t), fmt.Sprintf("%s-%d.json", name, os.Getpid()))
	return p, p
}

// requireFullSandbox is a no-op on Windows: the AppContainer tests assert
// their own availability and fail closed when it cannot be created.
func requireFullSandbox(t *testing.T) {}
