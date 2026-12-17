package handlerhost

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// Canary and hardening test-child environment. These are test-only seams on
// Host.Env; production never sets them.
const (
	envCanaryReport     = "RELANDO_CANARY_REPORT"
	envCanaryHandle     = "RELANDO_CANARY_HANDLE"
	envCanaryHandlePath = "RELANDO_CANARY_HANDLE_PATH"
	envCanarySecret     = "RELANDO_CANARY_SECRET"
	envOrphanReport     = "RELANDO_ORPHAN_REPORT"
	envOrphanPID        = "RELANDO_ORPHAN_PID"
)

// canaryReport is written by the probe child. It records what the child can
// see: its environment, working directory, and whether a specific parent file
// handle was inherited.
type canaryReport struct {
	ChildPID        int      `json:"childPid"`
	CWD             string   `json:"cwd"`
	Temp            string   `json:"temp"`
	ChildMarker     string   `json:"childMarker"`
	AgentEnv        []string `json:"agentEnv,omitempty"`
	SecretEnv       []string `json:"secretEnv,omitempty"`
	HandleValue     string   `json:"handleValue,omitempty"`
	HandleSupported bool     `json:"handleSupported"`
	HandleValid     bool     `json:"handleValid"`
	HandleError     string   `json:"handleError,omitempty"`
}

// orphanReport is written by the orphan child before it tries to survive.
type orphanReport struct {
	ChildPID      int    `json:"childPid"`
	GrandchildPID int    `json:"grandchildPid,omitempty"`
	SpawnError    string `json:"spawnError,omitempty"`
}

// runCanaryChild drives the canary/hardening child modes. The bool reports
// whether the mode was recognized.
func runCanaryChild(mode string) (int, bool) {
	switch mode {
	case "probe":
		return runProbeChild(), true
	case "stderr-secret":
		return runStderrSecretChild(), true
	case "error-secret":
		return runErrorSecretChild(), true
	case "orphan":
		return runOrphanChild(), true
	case "grandchild":
		return runGrandchild(), true
	case "unexpected":
		return runUnexpectedFrameChild(), true
	case "streambeyond":
		return runStreamBeyondChild(), true
	case "badframe-zero":
		return runBadFrameChild(0), true
	case "badframe-over":
		return runBadFrameChild(MaxFrameBytes + 1), true
	case "truncated":
		return runTruncatedChild(), true
	case "result-exit":
		return runResultExitChild(), true
	case "result-over":
		return runResultOverChild(), true
	case "result-bad-id":
		return runResultBadIDChild(), true
	case "error-huge":
		return runHugeErrorChild(), true
	case "emptychunk":
		return runEmptyChunkChild(), true
	case "appcontainer-probe":
		return runAppContainerProbeChild(), true
	default:
		return 0, false
	}
}

// canaryHandshake performs the child side of the hello/hello_ok exchange.
func canaryHandshake(fr *frameReader, fw *frameWriter) error {
	if err := fw.writeJSON(FrameHello, HelloMsg{
		Type:     "hello",
		Protocol: ProtocolVersion,
		AgentAPI: AgentAPI,
		GuestABI: GuestABI,
		Build:    BuildID(),
		PID:      os.Getpid(),
	}); err != nil {
		return err
	}
	t, body, err := fr.readWithTimeout(handshakeTimeout)
	if err != nil {
		return err
	}
	if t != FrameHelloOK {
		return fmt.Errorf("expected hello_ok, got frame 0x%02x", byte(t))
	}
	var ack HelloMsg
	if err := decodeStrict(body, &ack); err != nil {
		return err
	}
	if ack.Protocol != ProtocolVersion || ack.AgentAPI != AgentAPI || ack.GuestABI != GuestABI {
		return fmt.Errorf("hello_ok mismatch")
	}
	return nil
}

// canaryReadInvoke reads the invoke frame and consumes its module/params
// streams so the parent can proceed to the dispatch loop.
func canaryReadInvoke(fr *frameReader) (*InvokeMsg, error) {
	t, body, err := fr.read()
	if err != nil {
		return nil, err
	}
	if t != FrameInvoke {
		return nil, fmt.Errorf("expected invoke, got frame 0x%02x", byte(t))
	}
	var msg InvokeMsg
	if err := decodeStrict(body, &msg); err != nil {
		return nil, err
	}
	if _, err := fr.readStream(msg.ModuleStream, msg.ModuleBytes); err != nil {
		return nil, err
	}
	if _, err := fr.readStream(msg.ParamsStream, msg.ParamsBytes); err != nil {
		return nil, err
	}
	return &msg, nil
}

func writeCanaryReport(path string, v any) {
	if path == "" {
		return
	}
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0o600)
}

// runProbeChild inspects the child environment, cwd, and one parent handle
// value, reports the result, and completes the invocation normally.
func runProbeChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	msg, err := canaryReadInvoke(fr)
	if err != nil {
		return 1
	}

	report := canaryReport{
		ChildPID:    os.Getpid(),
		ChildMarker: os.Getenv(EnvChild),
	}
	report.CWD, _ = os.Getwd()
	report.Temp = os.TempDir()
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "AGENT_") || strings.HasPrefix(name, "ENGINE_") {
			report.AgentEnv = append(report.AgentEnv, name)
		}
		if name == "AGENT_SECRETS" || strings.HasPrefix(name, "AGENT_SECRET_") {
			report.SecretEnv = append(report.SecretEnv, name)
		}
	}
	if raw := os.Getenv(envCanaryHandle); raw != "" {
		report.HandleValue = raw
		value, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			report.HandleError = err.Error()
		} else {
			valid, supported, err := canaryHandleValid(value, os.Getenv(envCanaryHandlePath))
			report.HandleSupported = supported
			report.HandleValid = valid
			if err != nil {
				report.HandleError = err.Error()
			}
		}
	}
	writeCanaryReport(os.Getenv(envCanaryReport), report)

	if err := fw.writeJSON(FrameResult, ResultMsg{Type: "result", ID: msg.ID, Status: 0}); err != nil {
		return 1
	}
	return 0
}

// runStderrSecretChild writes a known in-scope secret to stderr and exits
// before sending a result; the parent must redact the stderr tail.
func runStderrSecretChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	fmt.Fprintf(os.Stderr, "canary child: leaked %s\n", os.Getenv(envCanarySecret))
	return 7
}

// runErrorSecretChild sends an error frame that embeds a known in-scope
// secret; the parent must redact it before surfacing the error.
func runErrorSecretChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	if err := fw.writeJSON(FrameError, ErrorMsg{
		Type:    "error",
		Class:   "protocol",
		Message: "child failure: " + os.Getenv(envCanarySecret),
	}); err != nil {
		return 1
	}
	return 0
}

// runOrphanChild spawns a grandchild that tries to survive, reports both pids,
// then ignores cancellation and sleeps. The parent must kill the whole tree.
func runOrphanChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	report := orphanReport{ChildPID: os.Getpid()}
	cmd := exec.Command(os.Args[0])
	cmd.Env = grandchildEnv()
	if err := cmd.Start(); err != nil {
		report.SpawnError = err.Error()
	} else {
		report.GrandchildPID = cmd.Process.Pid
	}
	writeCanaryReport(os.Getenv(envOrphanReport), report)
	// Ignore cancel: the parent must fall through to the kill path.
	for {
		if _, _, err := fr.read(); err != nil {
			time.Sleep(60 * time.Second)
			return 0
		}
	}
}

// runGrandchild records its pid and sleeps; it is killed by the job object or
// process group when the parent kills the child tree.
func runGrandchild() int {
	if path := os.Getenv(envOrphanPID); path != "" {
		_ = os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	time.Sleep(60 * time.Second)
	return 0
}

// grandchildEnv is the minimal environment for the orphan grandchild. It must
// not inherit the parent's test-child marker or secrets.
func grandchildEnv() []string {
	env := []string{envTestChild + "=grandchild"}
	for _, name := range []string{"SYSTEMROOT", "TMP", "TEMP", "TMPDIR", envOrphanPID} {
		if v := os.Getenv(name); v != "" {
			env = append(env, name+"="+v)
		}
	}
	return env
}

// runUnexpectedFrameChild sends a valid frame type that is not allowed in the
// dispatch phase.
func runUnexpectedFrameChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	if err := fw.writeJSON(FrameHello, HelloMsg{Type: "hello", Protocol: ProtocolVersion, AgentAPI: AgentAPI, GuestABI: GuestABI, Build: BuildID()}); err != nil {
		return 1
	}
	time.Sleep(30 * time.Second)
	return 0
}

// runStreamBeyondChild declares a 4-byte capability payload but sends 8 bytes
// in one chunk.
func runStreamBeyondChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	capMsg := CapMsg{
		Type: "cap",
		ID:   1,
		RPCCall: capability.RPCCall{
			Call:       capability.RPCCallFSRead,
			DataBytes:  4,
			DataStream: StreamChildData,
		},
	}
	if err := fw.writeJSON(FrameCap, capMsg); err != nil {
		return 1
	}
	body := make([]byte, 4+8)
	binary.BigEndian.PutUint32(body[:4], StreamChildData)
	copy(body[4:], "abcdefgh")
	if err := fw.write(FrameData, body); err != nil {
		return 1
	}
	time.Sleep(30 * time.Second)
	return 0
}

// runBadFrameChild writes an out-of-range length prefix after the handshake.
func runBadFrameChild(n int) int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(n))
	_, _ = os.Stdout.Write(hdr[:])
	time.Sleep(30 * time.Second)
	return 0
}

// runTruncatedChild writes a length prefix and a partial body, then exits.
func runTruncatedChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 16)
	_, _ = os.Stdout.Write(hdr[:])
	_, _ = os.Stdout.Write([]byte{0x01, 0x02, 0x03})
	return 0
}

// runResultExitChild writes a successful result and exits immediately. The
// parent must prefer the queued frame over the exit notification.
func runResultExitChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	msg, err := canaryReadInvoke(fr)
	if err != nil {
		return 1
	}
	if err := fw.writeJSON(FrameResult, ResultMsg{Type: "result", ID: msg.ID, Status: 0}); err != nil {
		return 1
	}
	return 0
}

// runResultOverChild declares a result payload above the 64 KiB cap.
func runResultOverChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	msg, err := canaryReadInvoke(fr)
	if err != nil {
		return 1
	}
	if err := fw.writeJSON(FrameResult, ResultMsg{
		Type:         "result",
		ID:           msg.ID,
		Status:       0,
		ResultBytes:  capability.MaxResultBytes + 1,
		ResultStream: StreamChildData,
	}); err != nil {
		return 1
	}
	time.Sleep(30 * time.Second)
	return 0
}

// runResultBadIDChild sends a result for a different invocation.
func runResultBadIDChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	if err := fw.writeJSON(FrameResult, ResultMsg{Type: "result", ID: "inv-wrong", Status: 0}); err != nil {
		return 1
	}
	time.Sleep(30 * time.Second)
	return 0
}

// runHugeErrorChild sends an error message larger than the parent's cap.
func runHugeErrorChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	if err := fw.writeJSON(FrameError, ErrorMsg{
		Type:    "error",
		Class:   "protocol",
		Message: strings.Repeat("E", 64<<10),
	}); err != nil {
		return 1
	}
	time.Sleep(30 * time.Second)
	return 0
}

// runEmptyChunkChild declares 4 bytes but sends an empty data chunk. The
// assembler must reject it instead of spinning forever.
func runEmptyChunkChild() int {
	fr := newFrameReader(os.Stdin)
	fw := newFrameWriter(os.Stdout)
	if err := canaryHandshake(fr, fw); err != nil {
		return 1
	}
	if _, err := canaryReadInvoke(fr); err != nil {
		return 1
	}
	capMsg := CapMsg{
		Type: "cap",
		ID:   1,
		RPCCall: capability.RPCCall{
			Call:       capability.RPCCallFSRead,
			DataBytes:  4,
			DataStream: StreamChildData,
		},
	}
	if err := fw.writeJSON(FrameCap, capMsg); err != nil {
		return 1
	}
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body[:4], StreamChildData)
	if err := fw.write(FrameData, body); err != nil {
		return 1
	}
	time.Sleep(30 * time.Second)
	return 0
}
