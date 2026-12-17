//go:build linux

package handlerhost

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// canaryHandleValid reports whether a parent file descriptor refers to the
// same file the parent passed in expectedPath. Descriptor numbers are
// per-process, so a child can have an unrelated descriptor with the same
// number; comparing the /proc link target (not just validity) avoids a false
// positive.
func canaryHandleValid(value uint64, expectedPath string) (bool, bool, error) {
	link := fmt.Sprintf("/proc/self/fd/%d", value)
	target, err := os.Readlink(link)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			return false, true, nil
		}
		return false, true, fmt.Errorf("readlink %s: %w", link, err)
	}
	if expectedPath == "" {
		// Without an identity we cannot distinguish an inherited descriptor
		// from a same-numbered unrelated descriptor; report valid
		// conservatively.
		return true, true, nil
	}
	want, err := filepath.EvalSymlinks(expectedPath)
	if err != nil {
		want = expectedPath
	}
	got, err := filepath.EvalSymlinks(target)
	if err != nil {
		got = target
	}
	return filepath.Clean(got) == filepath.Clean(want), true, nil
}

// canaryProcessAlive reports whether pid is still running. A zombie or a
// missing /proc entry is not alive.
func canaryProcessAlive(pid int) (bool, bool, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, true, nil
		}
		return false, true, fmt.Errorf("read /proc/%d/stat: %w", pid, err)
	}
	// The comm field is parenthesized and may contain spaces; the state is the
	// field after the final ')'.
	s := string(data)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return false, true, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	state := s[i+2]
	return state != 'Z' && state != 'X', true, nil
}
