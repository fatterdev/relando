//go:build linux && arm64

package handlerhost

import "golang.org/x/sys/unix"

// seccompSpec returns the arm64 audit arch and denylist v1. arm64 has no
// open/fork/vfork/creat syscalls: openat/openat2 are the filesystem entry
// points, and clone/clone3 are the only process creation calls (clone stays
// allowed for Go threads; clone3 is denied). The cgroup pids.max cap bounds
// thread creation.
func seccompSpec() (uint32, []uint32, bool) {
	denied := []uint32{
		// network
		unix.SYS_SOCKET,
		unix.SYS_SOCKETPAIR,
		unix.SYS_CONNECT,
		unix.SYS_BIND,
		unix.SYS_LISTEN,
		unix.SYS_ACCEPT,
		unix.SYS_ACCEPT4,
		unix.SYS_SENDTO,
		unix.SYS_RECVFROM,
		unix.SYS_SENDMSG,
		unix.SYS_RECVMSG,
		// exec
		unix.SYS_EXECVE,
		unix.SYS_EXECVEAT,
		// process tree (clone is allowed for Go threads)
		unix.SYS_CLONE3,
		// sandbox changes
		unix.SYS_MOUNT,
		unix.SYS_UMOUNT2,
		unix.SYS_PIVOT_ROOT,
		unix.SYS_CHROOT,
		unix.SYS_SETNS,
		unix.SYS_UNSHARE,
		unix.SYS_PTRACE,
		// post-start filesystem access
		unix.SYS_OPENAT,
		unix.SYS_OPENAT2,
	}
	return unix.AUDIT_ARCH_AARCH64, append(denied, seccompExtraDenied()...), true
}
