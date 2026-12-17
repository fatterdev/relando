//go:build linux && amd64

package handlerhost

import "golang.org/x/sys/unix"

// seccompSpec returns the amd64 audit arch and denylist v1 (sandbox design
// 2026-11-10 §5.3, D4). `clone` stays allowed for Go runtime threads; the
// cgroup pids.max cap bounds thread creation.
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
		unix.SYS_FORK,
		unix.SYS_VFORK,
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
		unix.SYS_OPEN,
		unix.SYS_OPENAT2,
		unix.SYS_CREAT,
	}
	return unix.AUDIT_ARCH_X86_64, append(denied, seccompExtraDenied()...), true
}
