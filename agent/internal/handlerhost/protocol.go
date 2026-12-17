// Package handlerhost implements the subprocess handler host (ADR-0010
// isolation review §5): a short-lived child process runs one pack handler or
// bundle-engine wasm invocation while every capability call is proxied to the
// parent-side broker over framed stdio IPC. The parent treats the child as
// untrusted and stays authoritative for pack identity, entry capabilities,
// grants, secrets, DSNs, and network policy. The child contains only the wasm
// runtime, the framed protocol, and the capability RPC client.
//
// Transport: inherited stdin/stdout pipes, no listening socket. Every frame is
// 4-byte big-endian length + 1-byte frame type + body, capped at 1 MiB; larger
// payloads travel as chunk frames carrying a 4-byte stream id. Guest log lines
// are carried as protocol frames (never raw stderr) so the parent can redact
// secrets before any host surface sees them; the child writes only its own
// diagnostics to stderr.
package handlerhost

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// Protocol identity. Parent and child ship together: any mismatch in
// protocol, Agent API, guest ABI, or build id fails the handshake closed.
const (
	// ProtocolVersion is the handler host IPC protocol version.
	ProtocolVersion = 1
	// AgentAPI mirrors the pack manifest Agent API version.
	AgentAPI = packmanifest.SupportedAgentAPI
	// GuestABI mirrors the pack manifest guest ABI version.
	GuestABI = packmanifest.SupportedGuestABI
	// EnvChild marks the child process environment (RELANDO_HANDLER_HOST=1).
	EnvChild = "RELANDO_HANDLER_HOST"
	// DefaultEntrypoint matches the wasmrun default export.
	DefaultEntrypoint = "apply"
)

// Frame and stream limits.
const (
	// MaxFrameBytes caps one IPC frame, type byte included.
	MaxFrameBytes = 1 << 20
	// maxChunkBytes caps the data of one chunk frame (stream id included).
	maxChunkBytes = MaxFrameBytes - 1 - 4
	// maxModuleBytes caps the wasm module payload (matches the bundle cap).
	maxModuleBytes = packmanifest.MaxModuleBytes
	// maxParamsBytes caps the ABI payload envelope (matches wasmrun).
	maxParamsBytes = 1 << 20
	// maxStderrTailBytes caps the parent-side stderr tail kept for crash
	// diagnostics; it is redacted before it reaches any log.
	maxStderrTailBytes = 8 << 10
	// maxErrorBytes caps a child-reported error message before redaction, so a
	// compromised child cannot bloat Agent logs with a 1 MiB frame.
	maxErrorBytes = 4 << 10
)

// Session timing.
const (
	// handshakeTimeout bounds the hello/hello_ok exchange.
	handshakeTimeout = 5 * time.Second
	// cancelGrace is how long the parent waits after cancel before killing.
	cancelGrace = 2 * time.Second
	// killGrace bounds the reap wait after a kill.
	killGrace = 5 * time.Second
	// sessionMargin budgets cancel and reap after the guest timeout.
	sessionMargin = cancelGrace + killGrace
)

// Child exit codes (diagnostics only; the parent never trusts them).
const (
	ExitOK           = 0
	ExitHandshake    = 2
	ExitProtocol     = 3
	ExitTimeout      = 4
	ExitInvokeFailed = 5
)

// Frame types.
type FrameType byte

const (
	FrameHello           FrameType = 0x01
	FrameHelloOK         FrameType = 0x02
	FrameInvoke          FrameType = 0x03
	FramePreflight       FrameType = 0x04
	FrameCap             FrameType = 0x05
	FrameCapResult       FrameType = 0x06
	FrameLog             FrameType = 0x07
	FrameResult          FrameType = 0x08
	FrameCancel          FrameType = 0x09
	FrameError           FrameType = 0x0a
	FrameData            FrameType = 0x0b
	FramePreflightResult FrameType = 0x0c
)

// Stream ids for parent -> child invoke payloads. Child -> parent data
// (cap request payloads, cap results, the final result) reuses
// StreamChildData; streams complete before the next request starts.
const (
	StreamModule    uint32 = 1
	StreamParams    uint32 = 2
	StreamChildData uint32 = 3
)

// BuildID identifies the parent/child build. Both binaries ship from the same
// commit; the VCS revision embedded at build time is the build id, with a
// constant fallback for unstamped builds. A mismatch fails the handshake.
var (
	buildOnce sync.Once
	buildID   string
)

// BuildID returns the cached build id.
func BuildID() string {
	buildOnce.Do(func() {
		buildID = "dev"
		if info, ok := debug.ReadBuildInfo(); ok {
			for _, setting := range info.Settings {
				if setting.Key == "vcs.revision" && setting.Value != "" {
					buildID = setting.Value
					return
				}
			}
		}
	})
	return buildID
}

// buildMatches compares two handshake build ids. Protocol, Agent API, and
// guest ABI always match exactly; the build id fails closed when both sides
// carry a concrete stamped build (vcs revision) and they differ. A missing or
// unstamped ("dev") id only occurs in development builds and is treated as
// wildcard so `go test`/`-buildvcs=false` mixtures keep working.
func buildMatches(peer string) bool {
	local := BuildID()
	if local == "" || local == "dev" || peer == "" || peer == "dev" {
		return true
	}
	return strings.EqualFold(local, peer)
}

// HelloMsg is the child -> parent handshake opening frame and the parent
// hello_ok answer.
type HelloMsg struct {
	Type     string `json:"type"`
	Protocol int    `json:"protocol"`
	AgentAPI int    `json:"agentApi"`
	GuestABI int    `json:"guestAbi"`
	Build    string `json:"build"`
	PID      int    `json:"pid,omitempty"`
}

// InvokeMsg opens one handler invocation. Module and params bytes follow as
// chunk frames on their declared streams.
type InvokeMsg struct {
	Type             string   `json:"type"`
	ID               string   `json:"id"`
	ExecID           string   `json:"execId"`
	ExecRev          int      `json:"execRev,omitempty"`
	Entrypoint       string   `json:"entrypoint,omitempty"`
	ModuleBytes      int      `json:"moduleBytes"`
	ModuleHash       string   `json:"moduleHash"`
	ModuleStream     uint32   `json:"moduleStream"`
	ParamsBytes      int      `json:"paramsBytes"`
	ParamsStream     uint32   `json:"paramsStream"`
	Imports          []string `json:"imports,omitempty"`
	TimeoutMs        int64    `json:"timeoutMs,omitempty"`
	MemoryLimitBytes int64    `json:"memoryLimitBytes,omitempty"`
}

// PreflightMsg opens one child-side preflight: compile, contract-check, and
// instantiate the module without running it.
type PreflightMsg struct {
	Type         string   `json:"type"`
	ID           string   `json:"id"`
	Entrypoint   string   `json:"entrypoint,omitempty"`
	ModuleBytes  int      `json:"moduleBytes"`
	ModuleHash   string   `json:"moduleHash"`
	ModuleStream uint32   `json:"moduleStream"`
	Imports      []string `json:"imports,omitempty"`
	TimeoutMs    int64    `json:"timeoutMs,omitempty"`
}

// PreflightResultMsg answers a preflight request; failures use an error frame.
type PreflightResultMsg struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	Status int32  `json:"status"`
}

// CapMsg is one capability RPC request from the child. The embedded call
// carries the wire call name, bounded arguments, and payload declarations.
type CapMsg struct {
	Type string `json:"type"`
	ID   uint32 `json:"id"`
	capability.RPCCall
}

// CapResultMsg is the parent's answer to one capability call. Status is the
// guest-visible return value (byte count for tcp_read/tcp_write); Handle is
// set for tcp_connect; payload bytes follow as chunk frames.
type CapResultMsg struct {
	Type       string `json:"type"`
	ID         uint32 `json:"id"`
	Status     int32  `json:"status"`
	Handle     int32  `json:"handle,omitempty"`
	DataBytes  int    `json:"dataBytes,omitempty"`
	DataStream uint32 `json:"dataStream,omitempty"`
}

// LogMsg is one guest log line (child -> parent), redacted and capped by the
// parent before any host surface sees it.
type LogMsg struct {
	Type string `json:"type"`
	Line string `json:"line"`
}

// ResultMsg closes a successful guest call before the child exits. Fail and
// result payloads are re-validated and redacted by the parent.
type ResultMsg struct {
	Type         string `json:"type"`
	ID           string `json:"id"`
	Status       int32  `json:"status"`
	Fail         string `json:"fail,omitempty"`
	ResultBytes  int    `json:"resultBytes,omitempty"`
	ResultStream uint32 `json:"resultStream,omitempty"`
}

// ErrorMsg reports a child-side failure (compile, instantiate, trap, timeout,
// protocol). The message must never embed guest payloads.
type ErrorMsg struct {
	Type    string `json:"type"`
	ID      string `json:"id,omitempty"`
	Class   string `json:"class,omitempty"`
	Message string `json:"message"`
}

// --- frame codec ---

// frameWriter writes length-prefixed frames. Writes are serialized; every
// frame is flushed so the peer never waits on buffered bytes.
type frameWriter struct {
	mu sync.Mutex
	w  *bufio.Writer
}

func newFrameWriter(w io.Writer) *frameWriter {
	return &frameWriter{w: bufio.NewWriterSize(w, 64<<10)}
}

func (fw *frameWriter) write(t FrameType, body []byte) error {
	if len(body)+1 > MaxFrameBytes {
		return fmt.Errorf("handler host: frame body %d bytes exceeds cap %d (fail-closed)", len(body), MaxFrameBytes)
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(body)+1))
	if _, err := fw.w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := fw.w.Write([]byte{byte(t)}); err != nil {
		return err
	}
	if _, err := fw.w.Write(body); err != nil {
		return err
	}
	return fw.w.Flush()
}

func (fw *frameWriter) writeJSON(t FrameType, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("handler host: marshal frame: %w", err)
	}
	return fw.write(t, data)
}

// writeData writes one chunk frame: 4-byte stream id + chunk bytes.
func (fw *frameWriter) writeData(stream uint32, chunk []byte) error {
	body := make([]byte, 4+len(chunk))
	binary.BigEndian.PutUint32(body[:4], stream)
	copy(body[4:], chunk)
	return fw.write(FrameData, body)
}

// writeChunks splits data into chunk frames on one stream.
func (fw *frameWriter) writeChunks(stream uint32, data []byte) error {
	for len(data) > 0 {
		n := len(data)
		if n > maxChunkBytes {
			n = maxChunkBytes
		}
		if err := fw.writeData(stream, data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// frameReader decodes length-prefixed frames.
type frameReader struct {
	r *bufio.Reader
}

func newFrameReader(r io.Reader) *frameReader {
	return &frameReader{r: bufio.NewReaderSize(r, 64<<10)}
}

func (fr *frameReader) read() (FrameType, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(fr.r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < 1 || n > MaxFrameBytes {
		return 0, nil, fmt.Errorf("handler host: frame size %d out of range (fail-closed)", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(fr.r, body); err != nil {
		return 0, nil, err
	}
	return FrameType(body[0]), body[1:], nil
}

// frameSource yields the next decoded frame. The parent session and the child
// frame reader both feed the same stream assembler so both sides enforce the
// same chunk, stream-id, empty-chunk, and declared-size rules.
type frameSource func() (FrameType, []byte, error)

// readStreamFrom assembles one chunked stream. It rejects a declared size
// outside [0, maxTotal] before allocating, a non-data or wrong-stream frame,
// an empty chunk (which would otherwise spin forever), and any chunk that
// would exceed the declared size.
func readStreamFrom(next frameSource, stream uint32, total, maxTotal int) ([]byte, error) {
	if total < 0 || total > maxTotal {
		return nil, fmt.Errorf("handler host: stream %d declares %d bytes (cap %d; fail-closed)", stream, total, maxTotal)
	}
	if total == 0 {
		return nil, nil
	}
	data := make([]byte, 0, total)
	for len(data) < total {
		t, body, err := next()
		if err != nil {
			return nil, err
		}
		if t != FrameData {
			return nil, fmt.Errorf("handler host: frame type 0x%02x while expecting stream %d data (fail-closed)", byte(t), stream)
		}
		if len(body) < 4 {
			return nil, fmt.Errorf("handler host: chunk frame too short (fail-closed)")
		}
		id := binary.BigEndian.Uint32(body[:4])
		if id != stream {
			return nil, fmt.Errorf("handler host: chunk for stream %d while expecting %d (fail-closed)", id, stream)
		}
		chunk := body[4:]
		if len(chunk) == 0 {
			return nil, fmt.Errorf("handler host: empty chunk for stream %d (fail-closed)", stream)
		}
		if len(data)+len(chunk) > total {
			return nil, fmt.Errorf("handler host: stream %d exceeds its declared %d bytes (fail-closed)", stream, total)
		}
		data = append(data, chunk...)
	}
	return data, nil
}

// readStream reads chunk frames until total bytes have arrived on stream.
// It rejects missing, oversized, or interleaved streams.
func (fr *frameReader) readStream(stream uint32, total int) ([]byte, error) {
	return readStreamFrom(fr.read, stream, total, maxModuleBytes)
}

// readWithTimeout reads one frame, failing closed after d.
func (fr *frameReader) readWithTimeout(d time.Duration) (FrameType, []byte, error) {
	type result struct {
		t    FrameType
		body []byte
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		t, body, err := fr.read()
		ch <- result{t: t, body: body, err: err}
	}()
	select {
	case r := <-ch:
		return r.t, r.body, r.err
	case <-time.After(d):
		return 0, nil, fmt.Errorf("handler host: read timeout after %s (fail-closed)", d)
	}
}

// decodeStrict decodes one JSON message rejecting unknown fields and trailing
// content.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing JSON content")
	}
	return nil
}
