//go:build !windows

package handlerhost

// runAppContainerProbeChild is never reached on platforms without
// AppContainer; the probe mode is Windows-only.
func runAppContainerProbeChild() int { return 1 }
