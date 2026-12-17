//go:build !windows && !linux

package handlerhost

// canaryHandleValid is unavailable on development platforms that are not
// production targets (review §5 targets Windows and Linux).
func canaryHandleValid(uint64, string) (bool, bool, error) { return false, false, nil }

// canaryProcessAlive is unavailable on development platforms.
func canaryProcessAlive(int) (bool, bool, error) { return false, false, nil }
