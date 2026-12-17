//go:build linux && arm64

package handlerhost

import (
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sandboxProbeSyscalls returns the denylist probes for arm64. arm64 has no
// open/fork/vfork/creat syscalls; openat/openat2 and clone3 cover the same
// surface.
func sandboxProbeSyscalls() []sandboxProbeCall {
	return []sandboxProbeCall{
		// network
		{Name: "socket", Call: func() error { _, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0); return err }},
		{Name: "socketpair", Call: func() error { _, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0); return err }},
		{Name: "connect", Call: func() error { return unix.Connect(-1, &unix.SockaddrInet4{}) }},
		{Name: "bind", Call: func() error { return unix.Bind(-1, &unix.SockaddrInet4{}) }},
		{Name: "listen", Call: func() error { return unix.Listen(-1, 1) }},
		{Name: "accept", Call: func() error { _, _, err := unix.Accept(-1); return err }},
		{Name: "accept4", Call: func() error { _, _, err := unix.Accept4(-1, 0); return err }},
		{Name: "sendto", Call: func() error { return unix.Sendto(-1, []byte("x"), 0, nil) }},
		{Name: "recvfrom", Call: func() error { _, _, err := unix.Recvfrom(-1, make([]byte, 1), 0); return err }},
		{Name: "sendmsg", Call: func() error { return unix.Sendmsg(-1, nil, nil, nil, 0) }},
		{Name: "recvmsg", Call: func() error { _, _, _, _, err := unix.Recvmsg(-1, make([]byte, 1), nil, 0); return err }},
		// exec
		{Name: "execve", Call: func() error {
			_, _, errno := unix.RawSyscall(unix.SYS_EXECVE, cStringPtr("/nonexistent-relando-probe"), 0, 0)
			return syscallErrno(errno)
		}},
		{Name: "execveat", Call: func() error {
			_, _, errno := unix.RawSyscall6(unix.SYS_EXECVEAT, atFDCWD(), cStringPtr("/nonexistent-relando-probe"), 0, 0, 0, 0)
			return syscallErrno(errno)
		}},
		// process tree (clone is allowed for Go threads)
		{Name: "clone3", Call: func() error {
			var args [64]byte
			_, _, errno := unix.RawSyscall(unix.SYS_CLONE3, uintptr(unsafe.Pointer(&args[0])), uintptr(len(args)), 0)
			return syscallErrno(errno)
		}},
		// sandbox changes
		{Name: "mount", Call: func() error { return unix.Mount("none", "/tmp", "tmpfs", 0, "") }},
		{Name: "umount2", Call: func() error { return unix.Unmount("/tmp", 0) }},
		{Name: "pivot_root", Call: func() error {
			_, _, errno := unix.RawSyscall(unix.SYS_PIVOT_ROOT, cStringPtr("/tmp"), cStringPtr("/tmp"), 0)
			return syscallErrno(errno)
		}},
		{Name: "chroot", Call: func() error { return unix.Chroot("/tmp") }},
		{Name: "setns", Call: func() error { return unix.Setns(-1, 0) }},
		{Name: "unshare", Call: func() error { return unix.Unshare(unix.CLONE_NEWNS) }},
		{Name: "ptrace", Call: func() error { return unix.PtraceAttach(os.Getpid()) }},
		// post-start filesystem
		{Name: "openat", Call: func() error {
			_, err := unix.Openat(unix.AT_FDCWD, "/etc/passwd", unix.O_RDONLY, 0)
			return err
		}},
		{Name: "openat2", Call: func() error {
			_, err := unix.Openat2(unix.AT_FDCWD, "/etc/passwd", &unix.OpenHow{Flags: unix.O_RDONLY})
			return err
		}},
		// defense-in-depth bypass surfaces
		{Name: "io_uring_setup", Call: func() error {
			var params [120]byte
			_, _, errno := unix.RawSyscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params[0])), 0)
			return syscallErrno(errno)
		}},
		{Name: "open_by_handle_at", Call: func() error {
			_, _, errno := unix.RawSyscall(unix.SYS_OPEN_BY_HANDLE_AT, ^uintptr(0), 0, 0)
			return syscallErrno(errno)
		}},
		{Name: "process_vm_readv", Call: func() error {
			_, _, errno := unix.RawSyscall6(unix.SYS_PROCESS_VM_READV, uintptr(os.Getpid()), 0, 0, 0, 0, 0)
			return syscallErrno(errno)
		}},
	}
}
