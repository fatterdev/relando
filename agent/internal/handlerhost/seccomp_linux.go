//go:build linux

package handlerhost

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Seccomp denylist v1 (sandbox design 2026-11-10 §5.3, D4).
//
// The filter is installed in the child after the rlimits and before the
// handshake. It uses seccomp(2) with SECCOMP_FILTER_FLAG_TSYNC instead of
// prctl(PR_SET_SECCOMP): the Go runtime is multithreaded, and a plain
// PR_SET_SECCOMP filter only applies to the calling thread, leaving guest code
// scheduled on another OS thread unfiltered. TSYNC applies the same filter to
// every thread and fails closed when a thread cannot be synchronized.
//
// Default action ALLOW; a denylisted syscall returns EPERM. The first
// instruction pair checks seccomp_data.arch and denies (EPERM) on a mismatch,
// so a 32-bit compat syscall cannot bypass the 64-bit number checks.
const (
	seccompDataNrOffset   = 0
	seccompDataArchOffset = 4

	bpfLD  = 0x00
	bpfW   = 0x00
	bpfABS = 0x20
	bpfJMP = 0x05
	bpfJEQ = 0x10
	bpfK   = 0x00
	bpfRET = 0x06
)

// checkSeccompSupport fails closed on a Linux architecture without a vetted
// syscall table.
func checkSeccompSupport() error {
	if _, _, ok := seccompSpec(); !ok {
		return fmt.Errorf("seccomp denylist is not defined for linux/%s (fail-closed)", runtime.GOARCH)
	}
	return nil
}

// seccompExtraDenied lists defense-in-depth denials shared by the supported
// architectures for known seccomp/chroot bypass surfaces that the Go runtime
// and wazero do not use:
//
//   - io_uring can perform openat/socket/connect operations without issuing
//     the corresponding syscalls, bypassing the per-syscall denials;
//   - the new mount API (fsopen/fsconfig/fsmount/move_mount/open_tree/
//     mount_setattr) can mount filesystems without `mount`;
//   - open_by_handle_at/name_to_handle_at can escape a chroot when the caller
//     has CAP_DAC_READ_SEARCH (the root-host direct-namespace path);
//   - process_vm_readv/process_vm_writev can access a same-uid process's
//     memory, and pidfd_getfd can steal its file descriptors.
func seccompExtraDenied() []uint32 {
	return []uint32{
		unix.SYS_IO_URING_SETUP,
		unix.SYS_IO_URING_ENTER,
		unix.SYS_IO_URING_REGISTER,
		unix.SYS_OPEN_TREE,
		unix.SYS_MOVE_MOUNT,
		unix.SYS_FSOPEN,
		unix.SYS_FSCONFIG,
		unix.SYS_FSMOUNT,
		unix.SYS_MOUNT_SETATTR,
		unix.SYS_OPEN_BY_HANDLE_AT,
		unix.SYS_NAME_TO_HANDLE_AT,
		unix.SYS_PROCESS_VM_READV,
		unix.SYS_PROCESS_VM_WRITEV,
		unix.SYS_PIDFD_GETFD,
	}
}

// buildSeccompFilter renders the BPF program: arch check, one compare/deny
// pair per syscall, and a final ALLOW.
func buildSeccompFilter(arch uint32, denied []uint32) []unix.SockFilter {
	seen := make(map[uint32]struct{}, len(denied))
	filter := make([]unix.SockFilter, 0, 4+2*len(denied)+1)
	filter = append(filter,
		unix.SockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompDataArchOffset},
		unix.SockFilter{Code: bpfJMP | bpfJEQ | bpfK, Jt: 1, Jf: 0, K: arch},
		// Arch mismatch: fail closed, never allow.
		unix.SockFilter{Code: bpfRET | bpfK, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		unix.SockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompDataNrOffset},
	)
	for _, nr := range denied {
		if _, dup := seen[nr]; dup {
			continue
		}
		seen[nr] = struct{}{}
		filter = append(filter,
			unix.SockFilter{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: 1, K: nr},
			unix.SockFilter{Code: bpfRET | bpfK, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)},
		)
	}
	filter = append(filter, unix.SockFilter{Code: bpfRET | bpfK, K: unix.SECCOMP_RET_ALLOW})
	return filter
}

// installSeccomp sets no_new_privs and installs the denylist on every thread.
func installSeccomp() error {
	arch, denied, ok := seccompSpec()
	if !ok {
		return fmt.Errorf("seccomp denylist is not defined for linux/%s", runtime.GOARCH)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("PR_SET_NO_NEW_PRIVS: %w", err)
	}
	filter := buildSeccompFilter(arch, denied)
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// TSYNC fails with ESRCH when a thread vanished during synchronization
	// (the kernel then installs the filter on no thread). A bounded retry is
	// safe and avoids a rare false failure; any other error fails closed.
	for attempt := 0; attempt < 3; attempt++ {
		_, _, errno := unix.Syscall(
			unix.SYS_SECCOMP,
			unix.SECCOMP_SET_MODE_FILTER,
			unix.SECCOMP_FILTER_FLAG_TSYNC,
			uintptr(unsafe.Pointer(&prog)),
		)
		if errno == 0 {
			return nil
		}
		if errno != unix.ESRCH {
			return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER, TSYNC): %w", errno)
		}
	}
	return fmt.Errorf("seccomp(SECCOMP_SET_MODE_FILTER, TSYNC): %w after 3 attempts", unix.ESRCH)
}
