package handlerhost

import "testing"

// sandboxRoot returns a per-test root for the Linux namespaces sandbox.
// Platforms without a chroot return "" (the root is ignored) and use the
// normal test temp directory for child-written reports.
func sandboxRoot(t *testing.T) string {
	t.Helper()
	return sandboxRootForTest(t)
}

// sandboxReport returns the path to give the child and the path the parent
// reads back for a child-written report. On Linux the child is chrooted, so
// the child path is /tmp/<name>-<pid>.json and the parent path is
// <root>/tmp/<name>-<pid>.json. On Windows both are the AppContainer-folder
// path (the only low-integrity child-writable location); other platforms use a
// plain temp file.
func sandboxReport(t *testing.T, root, name string) (childPath, hostPath string) {
	t.Helper()
	return sandboxReportPaths(t, root, name)
}
