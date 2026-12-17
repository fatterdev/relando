//go:build windows

package handlerhost

import (
	"os"
	"testing"
	"time"
)

// TestOrphanKillOnParentJobClose simulates parent exit: the OS closes the job
// handle, and KILL_ON_JOB_CLOSE must terminate the child without an explicit
// TerminateJobObject call.
func TestOrphanKillOnParentJobClose(t *testing.T) {
	host := &Host{
		Path:          os.Args[0],
		Env:           []string{envTestChild + "=ignoreall"},
		MemoryLimitMB: DefaultMemoryLimitMB,
		Logf:          func(string, ...any) {},
	}
	s, err := host.start(5*time.Second, false)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	s.limits.release() // parent-exit equivalent: close the job handle
	select {
	case <-s.exitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("child survived job handle close")
	}
	s.close()
}
