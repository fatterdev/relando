//go:build windows

package handlerhost

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// canaryHandleValid reports whether a parent handle value refers to the same
// file the parent passed in expectedPath. Handle values are per-process, so a
// child can have an unrelated handle with the same number; comparing the final
// path (not just handle validity) avoids a false positive.
func canaryHandleValid(value uint64, expectedPath string) (bool, bool, error) {
	current := windows.CurrentProcess()
	var dup windows.Handle
	err := windows.DuplicateHandle(current, windows.Handle(value), current, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS)
	if err != nil {
		// A restricted/LUA token may reject DuplicateHandle with errors other
		// than ERROR_INVALID_HANDLE (for example ERROR_NOT_SUPPORTED). Any
		// failure means the child cannot duplicate the parent handle; the
		// positive control proves the same check detects an inherited handle
		// under a normal token.
		return false, true, nil
	}
	defer windows.CloseHandle(dup)

	if expectedPath == "" {
		// Without an identity we cannot distinguish an inherited handle from
		// a same-numbered unrelated handle; report valid conservatively.
		return true, true, nil
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(dup, &buf[0], uint32(len(buf)), 0)
	if err != nil {
		// A valid but non-file handle (pipe, event, thread) is a value
		// collision, not the inherited key-file handle.
		return false, true, nil
	}
	return sameWindowsPath(windows.UTF16ToString(buf[:n]), expectedPath), true, nil
}

func sameWindowsPath(a, b string) bool {
	return strings.EqualFold(normalizeWindowsPath(a), normalizeWindowsPath(b))
}

func normalizeWindowsPath(p string) string {
	switch {
	case strings.HasPrefix(p, `\\?\UNC\`):
		p = `\\` + strings.TrimPrefix(p, `\\?\UNC\`)
	case strings.HasPrefix(p, `\\?\`):
		p = strings.TrimPrefix(p, `\\?\`)
	case strings.HasPrefix(p, `\??\`):
		p = strings.TrimPrefix(p, `\??\`)
	}
	return filepath.Clean(p)
}

// canaryProcessAlive reports whether pid is still running. A process that has
// exited (even if its handle is still open) reports a non-STILL_ACTIVE exit
// code.
func canaryProcessAlive(pid int) (bool, bool, error) {
	const stillActive = 259
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return false, true, nil
		}
		return false, true, fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false, true, fmt.Errorf("GetExitCodeProcess(%d): %w", pid, err)
	}
	return code == stillActive, true, nil
}
