//go:build !linux

package handlerhost

// runSandboxProbeChild is Linux-only; other platforms report the mode as
// unrecognized so the shared test-child dispatcher falls through.
func runSandboxProbeChild(mode string) (int, bool) { return 0, false }
