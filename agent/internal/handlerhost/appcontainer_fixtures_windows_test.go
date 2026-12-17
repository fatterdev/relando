//go:build windows

package handlerhost

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// AppContainer probe child (test-only). It reports the token's AppContainer
// flag, a direct network attempt, canary host-file reads, and (optionally) one
// capability RPC, then completes the invocation normally.
const (
	envACReport     = "RELANDO_AC_REPORT"
	envACNetAddr    = "RELANDO_AC_NET_ADDR"
	envACStatePaths = "RELANDO_AC_STATE_PATHS"
	envACCaps       = "RELANDO_AC_CAPS"

	// tokenIsAppContainerClass is TOKEN_INFORMATION_CLASS.TokenIsAppContainer
	// (29), which x/sys/windows does not define.
	tokenIsAppContainerClass = 29
)

// appContainerProbeReport is written by the probe child to the
// AppContainer-writable report path.
type appContainerProbeReport struct {
	ChildPID            int      `json:"childPid"`
	Argv0               string   `json:"argv0,omitempty"`
	TokenSupported      bool     `json:"tokenSupported"`
	TokenIsAppContainer bool     `json:"tokenIsAppContainer"`
	TokenError          string   `json:"tokenError,omitempty"`
	CWD                 string   `json:"cwd"`
	NetAddr             string   `json:"netAddr,omitempty"`
	NetConnected        bool     `json:"netConnected"`
	NetErrno            uint32   `json:"netErrno,omitempty"`
	NetError            string   `json:"netError,omitempty"`
	StatePaths          []string `json:"statePaths,omitempty"`
	StateReadable       []bool   `json:"stateReadable,omitempty"`
	StateErrors         []string `json:"stateErrors,omitempty"`
	CapStatus           int32    `json:"capStatus"`
	CapData             string   `json:"capData,omitempty"`
	CapError            string   `json:"capError,omitempty"`
}

// tokenIsAppContainer reports whether the current process token is an
// AppContainer token.
func tokenIsAppContainer() (bool, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return false, fmt.Errorf("OpenProcessToken: %w", err)
	}
	defer tok.Close()
	var value uint32
	var retLen uint32
	if err := windows.GetTokenInformation(tok, tokenIsAppContainerClass,
		(*byte)(unsafe.Pointer(&value)), uint32(unsafe.Sizeof(value)), &retLen); err != nil {
		return false, fmt.Errorf("GetTokenInformation(TokenIsAppContainer): %w", err)
	}
	return value != 0, nil
}

// runAppContainerProbeChild drives the appcontainer-probe mode.
func runAppContainerProbeChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	msg, err := canaryReadInvoke(fr)
	if err != nil {
		return 1
	}
	report := appContainerProbeReport{ChildPID: os.Getpid(), TokenSupported: true}
	if len(os.Args) > 0 {
		report.Argv0 = os.Args[0]
	}
	report.CWD, _ = os.Getwd()

	if isAC, err := tokenIsAppContainer(); err != nil {
		report.TokenError = err.Error()
	} else {
		report.TokenIsAppContainer = isAC
	}

	if addr := os.Getenv(envACNetAddr); addr != "" {
		report.NetAddr = addr
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			report.NetError = err.Error()
			var errno syscall.Errno
			if errors.As(err, &errno) {
				report.NetErrno = uint32(errno)
			}
		} else {
			report.NetConnected = true
			_ = conn.Close()
		}
	}

	if raw := os.Getenv(envACStatePaths); raw != "" {
		var paths []string
		if err := json.Unmarshal([]byte(raw), &paths); err == nil {
			report.StatePaths = paths
			for _, path := range paths {
				if _, err := os.ReadFile(path); err != nil {
					report.StateReadable = append(report.StateReadable, false)
					report.StateErrors = append(report.StateErrors, err.Error())
				} else {
					report.StateReadable = append(report.StateReadable, true)
					report.StateErrors = append(report.StateErrors, "")
				}
			}
		}
	}

	if os.Getenv(envACCaps) == "1" {
		c := &child{reader: fr, writer: fw}
		res := c.rpc(capability.RPCCall{
			Call: capability.RPCCallFSRead,
			Args: json.RawMessage(`{"root":"app","path":"probe.txt"}`),
		}, nil)
		report.CapStatus = res.Status
		report.CapData = string(res.Data)
		if c.fatal != nil {
			report.CapError = c.fatal.Error()
		}
	}

	writeCanaryReport(os.Getenv(envACReport), report)

	if err := fw.writeJSON(FrameResult, ResultMsg{Type: "result", ID: msg.ID, Status: 0}); err != nil {
		return 1
	}
	return 0
}
