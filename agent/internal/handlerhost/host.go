package handlerhost

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// Runner is the subprocess isolation surface: wasm invocations plus
// child-side preflight, so subprocess-routed handlers never compile untrusted
// modules in the Agent process.
type Runner interface {
	wasmrun.Runner
	PreflightModule(ctx context.Context, code []byte, moduleHash, entrypoint string, imports []packmanifest.Capability, requireOSLimits bool) error
}

// Per-invocation quotas enforced by the parent RPC layer (review §5): a
// compromised child cannot burn unbounded memory, CPU-adjacent resources, or
// log volume. Exceeding a quota fails the step closed.
const (
	maxCapCallsPerInvocation = 100_000
	maxCapBytesPerInvocation = 256 << 20
	maxLogLinesPerInvocation = 10_000
)

// Host spawns one short-lived relando-handler-host child per invocation.
// Path names the child binary; Args, Env, and Stderr are test seams
// (production leaves them empty/nil). The parent keeps the broker; the child
// is untrusted. SandboxPolicy is the startup sandbox policy (D1/D2); the zero
// value is the secure default (require).
type Host struct {
	Path string
	Args []string
	Env  []string
	// Stderr is a test seam: when non-nil, child diagnostics are copied there
	// instead of the bounded tail buffer. Production leaves it nil.
	Stderr        io.Writer
	MemoryLimitMB int
	SandboxPolicy SandboxPolicy
	// SandboxRoot is a test seam for the Linux namespaces sandbox: when set,
	// it is the exact per-invocation chroot root and it is left in place after
	// the child exits (the test owns cleanup). Production leaves it empty and
	// each invocation gets a fresh root under
	// AGENT_HANDLER_SANDBOX_ROOT_BASE (default os.TempDir()).
	SandboxRoot string
	Logf        func(format string, args ...any)

	invSeq atomic.Int64
}

// sandboxPolicy returns the effective policy (zero value = require).
func (h *Host) sandboxPolicy() SandboxPolicy {
	return h.SandboxPolicy.normalized()
}

func (h *Host) logf(format string, args ...any) {
	if h.Logf != nil {
		h.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (h *Host) memoryLimitBytes() int64 {
	mb := h.MemoryLimitMB
	if mb <= 0 {
		mb = DefaultMemoryLimitMB
	}
	return int64(mb) << 20
}

func (h *Host) nextID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, h.invSeq.Add(1))
}

// Run executes one handler/bundle-engine invocation in the child host behind
// the reviewed ABI: handshake, invoke, capability proxy, result. Any failure
// is fail-closed: the lease is released and no journal advance happens.
func (h *Host) Run(ctx context.Context, inv wasmrun.Invocation) (out wasmrun.Outcome, err error) {
	metrics.Inc("relando_agent_wasm_invocations_total")
	defer func() {
		if err != nil {
			metrics.Inc("relando_agent_wasm_failures_total")
		}
	}()

	if inv.Broker == nil {
		return out, fmt.Errorf("handler host: capability broker required for subprocess invocations (fail-closed)")
	}
	if len(inv.Code) < 4 || string(inv.Code[:4]) != "\x00asm" {
		return out, fmt.Errorf("wasm executor %s@%d: missing wasm magic (fail-closed)", inv.ExecID, inv.ExecRev)
	}
	if len(inv.Code) > maxModuleBytes {
		return out, fmt.Errorf("wasm executor %s@%d: module %d bytes exceeds cap %d (fail-closed)", inv.ExecID, inv.ExecRev, len(inv.Code), maxModuleBytes)
	}
	if len(inv.Params) > maxParamsBytes {
		return out, fmt.Errorf("wasm executor %s@%d: params JSON %d bytes exceeds cap %d (fail-closed)", inv.ExecID, inv.ExecRev, len(inv.Params), maxParamsBytes)
	}
	timeout, err := wasmrun.ResolveTimeout(inv.Timeout)
	if err != nil {
		return out, fmt.Errorf("wasm executor %s@%d: %w", inv.ExecID, inv.ExecRev, err)
	}
	if _, err := importNames(inv.Imports); err != nil {
		return out, fmt.Errorf("wasm executor %s@%d: %w (fail-closed)", inv.ExecID, inv.ExecRev, err)
	}

	entrypoint := inv.Entrypoint
	if entrypoint == "" {
		entrypoint = wasmrun.DefaultEntrypoint
	}
	invID := h.nextID("inv")

	s, err := h.start(timeout, inv.RequireOSLimits)
	if err != nil {
		return out, fmt.Errorf("wasm executor %s@%d: %w", inv.ExecID, inv.ExecRev, err)
	}
	defer s.close()
	s.entrypoint = entrypoint

	if err := s.handshake(); err != nil {
		return out, fmt.Errorf("wasm executor %s@%d: %w", inv.ExecID, inv.ExecRev, err)
	}

	names, _ := importNames(inv.Imports)
	msg := InvokeMsg{
		Type:             "invoke",
		ID:               invID,
		ExecID:           inv.ExecID,
		ExecRev:          inv.ExecRev,
		Entrypoint:       entrypoint,
		ModuleBytes:      len(inv.Code),
		ModuleHash:       sha256Hex(inv.Code),
		ModuleStream:     StreamModule,
		ParamsBytes:      len(inv.Params),
		ParamsStream:     StreamParams,
		Imports:          names,
		TimeoutMs:        timeout.Milliseconds(),
		MemoryLimitBytes: s.memoryLimitBytes,
	}
	s.inv = inv
	s.invID = invID
	s.invStart = time.Now()
	s.timeout = timeout

	// The session deadline bounds the whole exchange: a child that stalls
	// (for example by never reading its stdin) cannot block the Agent.
	runCtx, cancel := context.WithDeadline(ctx, time.Now().Add(timeout+sessionMargin))
	defer cancel()
	if err := s.sendInvoke(runCtx, msg, inv.Code, inv.Params); err != nil {
		s.kill()
		if runCtx.Err() != nil && ctx.Err() == nil {
			return out, fmt.Errorf("handler host %s: wasm executor %s@%d timeout after %s (fail-closed)", invID, inv.ExecID, inv.ExecRev, timeout)
		}
		return out, fmt.Errorf("wasm executor %s@%d: handler host invoke stream: %w", inv.ExecID, inv.ExecRev, err)
	}

	out, err = s.dispatch(runCtx)
	return out, err
}

// PreflightModule compiles, contract-checks, and instantiates the module in a
// short-lived child without running it; the Agent process never compiles
// untrusted modules when isolation is active (review §5/§6).
//
// A child that exits 0 before sending a result is a transient startup failure
// (observed rarely with the AppContainer launcher); it has no host side effect,
// so preflight retries once. Any other failure stays fail-closed with no retry.
func (h *Host) PreflightModule(ctx context.Context, code []byte, moduleHash, entrypoint string, imports []packmanifest.Capability, requireOSLimits bool) error {
	err := h.preflightModuleOnce(ctx, code, moduleHash, entrypoint, imports, requireOSLimits)
	if err != nil && strings.Contains(err.Error(), "exited (exit code 0) before result") {
		metrics.Inc("relando_agent_handler_host_preflight_retries_total")
		log.Printf("handler host preflight: transient child exit; retrying once: %v", err)
		return h.preflightModuleOnce(ctx, code, moduleHash, entrypoint, imports, requireOSLimits)
	}
	return err
}

func (h *Host) preflightModuleOnce(ctx context.Context, code []byte, moduleHash, entrypoint string, imports []packmanifest.Capability, requireOSLimits bool) error {
	metrics.Inc("relando_agent_handler_host_preflights_total")
	if len(code) < 4 || string(code[:4]) != "\x00asm" {
		return fmt.Errorf("handler host preflight: missing wasm magic (fail-closed)")
	}
	if len(code) > maxModuleBytes {
		return fmt.Errorf("handler host preflight: module %d bytes exceeds cap %d (fail-closed)", len(code), maxModuleBytes)
	}
	if entrypoint == "" {
		entrypoint = DefaultEntrypoint
	}
	if moduleHash == "" {
		moduleHash = sha256Hex(code)
	}
	names, err := importNames(imports)
	if err != nil {
		return fmt.Errorf("handler host preflight: %w (fail-closed)", err)
	}
	timeout, err := wasmrun.ResolveTimeout(0)
	if err != nil {
		return fmt.Errorf("handler host preflight: %w", err)
	}
	id := h.nextID("pf")

	s, err := h.start(timeout, requireOSLimits)
	if err != nil {
		return fmt.Errorf("handler host preflight: %w", err)
	}
	defer s.close()

	if err := s.handshake(); err != nil {
		return fmt.Errorf("handler host preflight: %w", err)
	}
	msg := PreflightMsg{
		Type:         "preflight",
		ID:           id,
		Entrypoint:   entrypoint,
		ModuleBytes:  len(code),
		ModuleHash:   moduleHash,
		ModuleStream: StreamModule,
		Imports:      names,
		TimeoutMs:    timeout.Milliseconds(),
	}
	runCtx, cancel := context.WithDeadline(ctx, time.Now().Add(timeout+sessionMargin))
	defer cancel()
	if err := s.writeCtx(runCtx, func() error { return s.writer.writeJSON(FramePreflight, msg) }); err != nil {
		s.kill()
		return fmt.Errorf("handler host preflight: %w", err)
	}
	if err := s.writeCtx(runCtx, func() error { return s.writer.writeChunks(StreamModule, code) }); err != nil {
		s.kill()
		return fmt.Errorf("handler host preflight: %w", err)
	}

	for {
		select {
		case <-runCtx.Done():
			s.timeoutKill()
			return fmt.Errorf("handler host preflight timeout after %s (fail-closed)", timeout)
		case <-s.exitDone:
			return fmt.Errorf("handler host preflight: %s", s.exitMessage())
		case err := <-s.readErr:
			if errors.Is(err, io.EOF) {
				select {
				case <-s.exitDone:
					return fmt.Errorf("handler host preflight: %s", s.exitMessage())
				case <-time.After(2 * time.Second):
				}
			}
			s.kill()
			return fmt.Errorf("handler host preflight protocol error: %v (fail-closed)", err)
		case f := <-s.frames:
			switch f.t {
			case FramePreflightResult:
				var res PreflightResultMsg
				if err := decodeStrict(f.body, &res); err != nil {
					s.kill()
					return fmt.Errorf("handler host preflight: malformed result: %w (fail-closed)", err)
				}
				if res.ID != id {
					s.kill()
					return fmt.Errorf("handler host preflight: result id %q does not match %q (fail-closed)", res.ID, id)
				}
				if res.Status != 0 {
					s.kill()
					return fmt.Errorf("handler host preflight failed status=%d (fail-closed)", res.Status)
				}
				return nil
			case FrameError:
				var emsg ErrorMsg
				if err := decodeStrict(f.body, &emsg); err != nil {
					s.kill()
					return fmt.Errorf("handler host preflight: malformed error frame: %w (fail-closed)", err)
				}
				if len(emsg.Message) > maxErrorBytes {
					emsg.Message = emsg.Message[:maxErrorBytes]
				}
				s.kill()
				return fmt.Errorf("handler host preflight: %s", emsg.Message)
			default:
				s.kill()
				return fmt.Errorf("handler host preflight: unexpected frame 0x%02x (fail-closed)", byte(f.t))
			}
		}
	}
}

// importNames validates and converts a capability list for the wire.
func importNames(imports []packmanifest.Capability) ([]string, error) {
	names := make([]string, 0, len(imports))
	for _, c := range imports {
		if _, ok := packmanifest.ParseCapability(string(c)); !ok {
			return nil, fmt.Errorf("unknown import capability %q", c)
		}
		if _, ok := capability.ImportExports(c); !ok {
			return nil, fmt.Errorf("unsupported import capability %q", c)
		}
		names = append(names, string(c))
	}
	return names, nil
}

// --- session ---

type frame struct {
	t    FrameType
	body []byte
}

// session is one child process lifecycle: spawn, handshake, invoke, proxy,
// result, reap. All parent-side state (broker, redaction, quotas) lives here.
type session struct {
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	stdout   io.ReadCloser
	stderrIO io.ReadCloser
	writer   *frameWriter
	reader   *frameReader
	stderr   *tailBuffer

	frames     chan frame
	readErr    chan error
	readerDone chan struct{}
	stderrDone chan struct{}
	exitDone   chan struct{}
	exitErr    error

	done chan struct{}

	limits           *platformLimits
	sandbox          string
	sandboxFallback  string
	memoryLimitBytes int64

	logf       func(format string, args ...any)
	entrypoint string
	inv        wasmrun.Invocation
	invID      string
	invStart   time.Time
	timeout    time.Duration

	killed    atomic.Bool
	out       wasmrun.Outcome
	succeeded bool
	peak      int64
	wg        sync.WaitGroup
}

func (h *Host) start(timeout time.Duration, requireOSLimits bool) (*session, error) {
	path := strings.TrimSpace(h.Path)
	if path == "" {
		return nil, fmt.Errorf("handler host: child binary not configured (fail-closed)")
	}
	limits, err := prepareLimits(h.memoryLimitBytes(), timeout, requireOSLimits, h.sandboxPolicy(), h.SandboxRoot, h.logf)
	if err != nil {
		recordSandboxSetupFailure(err)
		return nil, err
	}

	cmd := exec.Command(path, h.Args...)
	cmd.Dir = os.TempDir()
	// configureCmd runs before childEnv: the platform hook decides the active
	// sandbox (and may fall back), and the child environment must match it
	// (for example the Linux seccomp marker).
	if err := limits.configureCmd(cmd); err != nil {
		limits.release()
		recordSandboxSetupFailure(err)
		return nil, fmt.Errorf("handler host: configure sandbox %s: %w (fail-closed)", limits.SandboxMode(), err)
	}
	cmd.Env = childEnv(h.Env, limits)

	// startChild owns the launch: the default path uses os/exec, the Windows
	// AppContainer path creates low-label stdio pipes and calls CreateProcessW
	// with the AppContainer security capabilities, and the Linux full-sandbox
	// path may rebuild the command for an auto-policy launch fallback (it
	// returns the command that actually started).
	started, stdio, err := limits.startChild(cmd, cmd.Env)
	if err != nil {
		limits.release()
		if isSandboxSetupError(err) {
			recordSandboxSetupFailure(err)
		}
		return nil, fmt.Errorf("handler host: start %s: %w", path, err)
	}
	sandbox := limits.SandboxMode()
	metrics.SetLabel(labelHandlerSandbox, sandbox)
	metrics.Inc("relando_agent_handler_host_spawns_total")
	h.logf("handler host: sandbox=%s memoryLimitBytes=%d requireOSLimits=%t", sandbox, h.memoryLimitBytes(), requireOSLimits)
	if err := limits.attach(started); err != nil {
		limits.kill(started)
		_ = started.Wait()
		stdio.close()
		limits.release()
		return nil, fmt.Errorf("handler host: %w", err)
	}

	s := &session{
		cmd:              started,
		stdin:            stdio.stdin,
		stdout:           stdio.stdout,
		stderrIO:         stdio.stderr,
		writer:           newFrameWriter(stdio.stdin),
		reader:           newFrameReader(stdio.stdout),
		stderr:           newTailBuffer(maxStderrTailBytes),
		frames:           make(chan frame, 16),
		readErr:          make(chan error, 1),
		readerDone:       make(chan struct{}),
		stderrDone:       make(chan struct{}),
		exitDone:         make(chan struct{}),
		done:             make(chan struct{}),
		limits:           limits,
		sandbox:          sandbox,
		sandboxFallback:  limits.fallbackFrom,
		memoryLimitBytes: h.memoryLimitBytes(),
		logf:             h.logf,
	}
	s.wg.Add(3)
	go func() {
		defer s.wg.Done()
		defer close(s.readerDone)
		for {
			t, body, err := s.reader.read()
			if err != nil {
				select {
				case s.readErr <- err:
				default:
				}
				return
			}
			select {
			case s.frames <- frame{t: t, body: body}:
			case <-s.done:
				return
			}
		}
	}()
	go func() {
		defer s.wg.Done()
		defer close(s.stderrDone)
		// The Stderr seam is a parent-side copy: AppContainer children run at
		// low integrity and cannot write a medium-integrity host file.
		sink := io.Writer(s.stderr)
		if h.Stderr != nil {
			sink = h.Stderr
		}
		buf := make([]byte, 4096)
		for {
			n, err := stdio.stderr.Read(buf)
			if n > 0 {
				_, _ = sink.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer s.wg.Done()
		s.exitErr = started.Wait()
		close(s.exitDone)
	}()
	return s, nil
}

// childStdio is the parent side of the child's three stdio streams.
type childStdio struct {
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser
}

// close releases the parent-side stdio handles. The os/exec path already
// closes its pipes in cmd.Wait; closing again is a harmless no-op.
func (c childStdio) close() {
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	if c.stdout != nil {
		_ = c.stdout.Close()
	}
	if c.stderr != nil {
		_ = c.stderr.Close()
	}
}

// startStdio starts cmd with the normal os/exec path and returns the parent
// side of its three stdio pipes.
func startStdio(cmd *exec.Cmd) (childStdio, error) {
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return childStdio{}, fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return childStdio{}, fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return childStdio{}, fmt.Errorf("stderr pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		_ = stderr.Close()
		return childStdio{}, fmt.Errorf("start: %w", err)
	}
	return childStdio{stdin: stdin, stdout: stdout, stderr: stderr}, nil
}

func (s *session) handshake() error {
	t, body, err := s.readFrame(handshakeTimeout)
	if err != nil {
		metrics.Inc("relando_agent_handler_host_handshake_failures_total")
		s.kill()
		return fmt.Errorf("handler host: handshake: %w (fail-closed)", err)
	}
	if t != FrameHello {
		metrics.Inc("relando_agent_handler_host_handshake_failures_total")
		s.kill()
		return fmt.Errorf("handler host: expected hello, got frame 0x%02x (fail-closed)", byte(t))
	}
	var hello HelloMsg
	if err := decodeStrict(body, &hello); err != nil {
		metrics.Inc("relando_agent_handler_host_handshake_failures_total")
		s.kill()
		return fmt.Errorf("handler host: hello: %w (fail-closed)", err)
	}
	if hello.Protocol != ProtocolVersion || hello.AgentAPI != AgentAPI || hello.GuestABI != GuestABI || !buildMatches(hello.Build) {
		metrics.Inc("relando_agent_handler_host_handshake_failures_total")
		s.kill()
		return fmt.Errorf("handler host: handshake mismatch (protocol %d agentApi %d guestAbi %d build %q does not match protocol %d agentApi %d guestAbi %d build %q; fail-closed)",
			hello.Protocol, hello.AgentAPI, hello.GuestABI, hello.Build,
			ProtocolVersion, AgentAPI, GuestABI, BuildID())
	}
	ack := HelloMsg{
		Type:     "hello_ok",
		Protocol: ProtocolVersion,
		AgentAPI: AgentAPI,
		GuestABI: GuestABI,
		Build:    BuildID(),
	}
	if err := s.writer.writeJSON(FrameHelloOK, ack); err != nil {
		s.kill()
		return fmt.Errorf("handler host: hello_ok: %w (fail-closed)", err)
	}
	return nil
}

// sendInvoke writes the invoke frame and payload chunks under the session
// deadline, so a child that never reads its stdin cannot stall the Agent.
func (s *session) sendInvoke(ctx context.Context, msg InvokeMsg, code, params []byte) error {
	if err := s.writeCtx(ctx, func() error { return s.writer.writeJSON(FrameInvoke, msg) }); err != nil {
		return err
	}
	if err := s.writeCtx(ctx, func() error { return s.writer.writeChunks(StreamModule, code) }); err != nil {
		return err
	}
	return s.writeCtx(ctx, func() error { return s.writer.writeChunks(StreamParams, params) })
}

// writeCtx bounds one write against an unresponsive child: the write runs in
// its own goroutine, and on deadline the child is killed, closing the pipe and
// unblocking the writer.
func (s *session) writeCtx(ctx context.Context, fn func() error) error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		s.kill()
		return fmt.Errorf("write canceled (%v; fail-closed)", ctx.Err())
	}
}

// takeFrame returns a queued frame without blocking.
func (s *session) takeFrame() (frame, bool) {
	select {
	case f := <-s.frames:
		return f, true
	default:
		return frame{}, false
	}
}

// awaitReader gives the stdout reader a bounded moment to drain the pipe after
// the child exits. The child may write its final frame and exit immediately;
// the reader must be allowed to deliver that frame before the parent declares
// a premature exit (fail-closed, but no false negatives).
func (s *session) awaitReader() {
	select {
	case <-s.readerDone:
	case <-time.After(2 * time.Second):
	}
}

// readFrame reads one decoded frame, failing after d.
func (s *session) readFrame(d time.Duration) (FrameType, []byte, error) {
	var timeoutCh <-chan time.Time
	if d > 0 {
		timer := time.NewTimer(d)
		defer timer.Stop()
		timeoutCh = timer.C
	}
	// Prefer an already queued frame: the reader may have delivered it just
	// before the child exited.
	if f, ok := s.takeFrame(); ok {
		return f.t, f.body, nil
	}
	select {
	case f := <-s.frames:
		return f.t, f.body, nil
	case err := <-s.readErr:
		if f, ok := s.takeFrame(); ok {
			return f.t, f.body, nil
		}
		return 0, nil, err
	case <-s.exitDone:
		s.awaitReader()
		if f, ok := s.takeFrame(); ok {
			return f.t, f.body, nil
		}
		return 0, nil, fmt.Errorf("child exited before sending data (fail-closed)")
	case <-timeoutCh:
		return 0, nil, fmt.Errorf("read timeout after %s", d)
	case <-s.done:
		return 0, nil, fmt.Errorf("session closed")
	}
}

// dispatch runs the frame loop after the invoke payloads are sent: capability
// proxy, log capture, result capture, and failure classification. ctx carries
// the session deadline (guest timeout plus cancel/reap margin).
func (s *session) dispatch(runCtx context.Context) (wasmrun.Outcome, error) {
	var out wasmrun.Outcome
	inv := s.inv
	fail := func(format string, args ...any) (wasmrun.Outcome, error) {
		return out, fmt.Errorf(format, args...)
	}

	capCalls := 0
	var capBytes int64
	logLines := 0
	var queue []frame

	// drain moves every frame already delivered by the stdout reader into the
	// local queue.
	drain := func() {
		for {
			select {
			case f := <-s.frames:
				queue = append(queue, f)
			default:
				return
			}
		}
	}

	for {
		var f frame
		if len(queue) > 0 {
			f = queue[0]
			queue = queue[1:]
		} else {
			select {
			case <-runCtx.Done():
				s.timeoutKill()
				if runCtx.Err() == context.Canceled {
					return fail("handler host %s: wasm executor %s@%d canceled (%v)", s.invID, inv.ExecID, inv.ExecRev, runCtx.Err())
				}
				return fail("handler host %s: wasm executor %s@%d timeout after %s (fail-closed)", s.invID, inv.ExecID, inv.ExecRev, s.timeout)
			case <-s.exitDone:
				// A child may write its final frame and exit immediately.
				// Let the reader drain the pipe, then process any queued
				// frames before declaring a premature exit.
				s.awaitReader()
				drain()
				if len(queue) == 0 {
					metrics.Inc("relando_agent_handler_host_exits_total")
					return fail("handler host %s: wasm executor %s@%d %s", s.invID, inv.ExecID, inv.ExecRev, s.exitMessage())
				}
				continue
			case err := <-s.readErr:
				if errors.Is(err, io.EOF) {
					s.awaitReader()
					drain()
					if len(queue) == 0 {
						select {
						case <-s.exitDone:
							metrics.Inc("relando_agent_handler_host_exits_total")
							return fail("handler host %s: wasm executor %s@%d %s", s.invID, inv.ExecID, inv.ExecRev, s.exitMessage())
						case <-time.After(2 * time.Second):
							return fail("handler host %s: wasm executor %s@%d protocol stream closed before result (fail-closed)", s.invID, inv.ExecID, inv.ExecRev)
						}
					}
					continue
				}
				metrics.Inc("relando_agent_handler_host_protocol_errors_total")
				s.kill()
				return fail("handler host %s: wasm executor %s@%d protocol error: %v (fail-closed)", s.invID, inv.ExecID, inv.ExecRev, err)
			case f = <-s.frames:
			}
		}

		switch f.t {
		case FrameCap:
			var msg CapMsg
			if err := decodeStrict(f.body, &msg); err != nil {
				return s.protocolFailure("malformed cap frame: %v", err)
			}
			if msg.Type != "cap" {
				return s.protocolFailure("cap frame has type %q", msg.Type)
			}
			data, err := s.collectData(msg.DataStream, msg.DataBytes, runCtx)
			if err != nil {
				return s.protocolFailure("cap data stream: %v", err)
			}
			capCalls++
			capBytes += int64(len(data))
			if capCalls > maxCapCallsPerInvocation {
				metrics.Inc("relando_agent_handler_host_quota_exceeded_total")
				s.kill()
				return fail("handler host %s: capability calls exceed quota %d (fail-closed)", s.invID, maxCapCallsPerInvocation)
			}
			if capBytes > maxCapBytesPerInvocation {
				metrics.Inc("relando_agent_handler_host_quota_exceeded_total")
				s.kill()
				return fail("handler host %s: capability payload bytes exceed quota %d (fail-closed)", s.invID, maxCapBytesPerInvocation)
			}
			metrics.Inc("relando_agent_handler_host_cap_calls_total")
			metrics.Add("relando_agent_handler_host_cap_bytes_total", int64(len(data)))
			// Bound one capability call by the guest timeout measured from
			// invocation start. A blocking host handler (tool, store, HTTP,
			// TCP) must not hold the Agent past the guest budget even if it
			// ignores context cancellation; the RPC runs in its own goroutine
			// so the session can still cancel and kill the child tree. If a
			// handler ignores its context, that goroutine may outlive the
			// session; each handler also has its own tool/store/HTTP/TCP
			// timeout.
			capCtx, capCancel := context.WithDeadline(runCtx, s.invStart.Add(s.timeout))
			resCh := make(chan capability.RPCResult, 1)
			go func() { resCh <- s.broker().DispatchRPC(capCtx, msg.RPCCall, data) }()
			var res capability.RPCResult
			select {
			case res = <-resCh:
				// The handler may return exactly at the deadline; the
				// deadline still wins so a slow call is not reported as a
				// successful guest result.
				if capCtx.Err() != nil {
					capCancel()
					s.timeoutKill()
					if runCtx.Err() == context.Canceled {
						return fail("handler host %s: wasm executor %s@%d canceled during capability call %q (%v)", s.invID, inv.ExecID, inv.ExecRev, msg.Call, runCtx.Err())
					}
					return fail("handler host %s: wasm executor %s@%d timeout after %s during capability call %q (fail-closed)", s.invID, inv.ExecID, inv.ExecRev, s.timeout, msg.Call)
				}
				capCancel()
			case <-capCtx.Done():
				capCancel()
				s.timeoutKill()
				if runCtx.Err() == context.Canceled {
					return fail("handler host %s: wasm executor %s@%d canceled during capability call %q (%v)", s.invID, inv.ExecID, inv.ExecRev, msg.Call, runCtx.Err())
				}
				return fail("handler host %s: wasm executor %s@%d timeout after %s during capability call %q (fail-closed)", s.invID, inv.ExecID, inv.ExecRev, s.timeout, msg.Call)
			}
			reply := CapResultMsg{Type: "cap_result", ID: msg.ID, Status: res.Status, Handle: res.Handle}
			reply.DataBytes = len(res.Data)
			if reply.DataBytes > 0 {
				reply.DataStream = StreamChildData
			}
			if err := s.writeCtx(runCtx, func() error { return s.writer.writeJSON(FrameCapResult, reply) }); err != nil {
				s.kill()
				return fail("handler host %s: cap_result write: %v (fail-closed)", s.invID, err)
			}
			if reply.DataBytes > 0 {
				if err := s.writeCtx(runCtx, func() error { return s.writer.writeChunks(StreamChildData, res.Data) }); err != nil {
					s.kill()
					return fail("handler host %s: cap_result stream: %v (fail-closed)", s.invID, err)
				}
			}
		case FrameLog:
			var msg LogMsg
			if err := decodeStrict(f.body, &msg); err != nil {
				return s.protocolFailure("malformed log frame: %v", err)
			}
			logLines++
			if logLines > maxLogLinesPerInvocation {
				metrics.Inc("relando_agent_handler_host_quota_exceeded_total")
				s.kill()
				return fail("handler host %s: log lines exceed quota %d (fail-closed)", s.invID, maxLogLinesPerInvocation)
			}
			s.broker().AppendLog(msg.Line)
		case FrameResult:
			var msg ResultMsg
			if err := decodeStrict(f.body, &msg); err != nil {
				return s.protocolFailure("malformed result frame: %v", err)
			}
			if msg.ID != s.invID {
				return s.protocolFailure("result id %q does not match invocation %q", msg.ID, s.invID)
			}
			if msg.ResultBytes < 0 || msg.ResultBytes > capability.MaxResultBytes {
				return s.protocolFailure("result payload declares %d bytes (cap %d)", msg.ResultBytes, capability.MaxResultBytes)
			}
			data, err := s.collectData(msg.ResultStream, msg.ResultBytes, runCtx)
			if err != nil {
				return s.protocolFailure("result stream: %v", err)
			}
			if msg.Fail != "" {
				s.broker().SetFail(msg.Fail)
			}
			if len(data) > 0 {
				if status := s.broker().SetResult(data); status != capability.StatusOK {
					return s.protocolFailure("result payload rejected status=%d", status)
				}
			}
			capture := s.broker().Capture()
			out = wasmrun.Outcome{Status: msg.Status, Result: capture.Result, Logs: capture.Logs, Fail: capture.Fail}
			if msg.Status != 0 {
				if out.Fail != "" {
					return out, fmt.Errorf("wasm executor %s@%d %s failed status=%d: %s", inv.ExecID, inv.ExecRev, s.entrypoint, msg.Status, out.Fail)
				}
				return out, fmt.Errorf("wasm executor %s@%d %s failed status=%d (no env.fail message)", inv.ExecID, inv.ExecRev, s.entrypoint, msg.Status)
			}
			s.out = out
			s.succeeded = true
			return out, nil
		case FrameError:
			var msg ErrorMsg
			if err := decodeStrict(f.body, &msg); err != nil {
				return s.protocolFailure("malformed error frame: %v", err)
			}
			// Redact before truncating: truncating first could cut a secret
			// in half and leave an unredactable prefix.
			msg.Message = s.broker().Redact(msg.Message)
			if len(msg.Message) > maxErrorBytes {
				msg.Message = msg.Message[:maxErrorBytes]
			}
			s.kill()
			return fail("handler host %s: wasm executor %s@%d %s: %s", s.invID, inv.ExecID, inv.ExecRev, s.entrypoint, msg.Message)
		default:
			return s.protocolFailure("unexpected frame 0x%02x", byte(f.t))
		}
	}
}

func (s *session) broker() *capability.Broker { return s.inv.Broker }

func (s *session) protocolFailure(format string, args ...any) (wasmrun.Outcome, error) {
	metrics.Inc("relando_agent_handler_host_protocol_errors_total")
	s.kill()
	return wasmrun.Outcome{}, fmt.Errorf("handler host %s: wasm executor %s@%d "+format+" (fail-closed)", append([]any{s.invID, s.inv.ExecID, s.inv.ExecRev}, args...)...)
}

// collectData reads chunk frames until total bytes arrive on stream. It shares
// the assembler with the child side so chunk, stream-id, empty-chunk, and
// declared-size rules are identical on both ends.
func (s *session) collectData(stream uint32, total int, ctx context.Context) ([]byte, error) {
	return readStreamFrom(func() (FrameType, []byte, error) {
		return s.readFrameCtx(ctx)
	}, stream, total, capability.MaxCapDataBytes)
}

func (s *session) readFrameCtx(ctx context.Context) (FrameType, []byte, error) {
	if f, ok := s.takeFrame(); ok {
		return f.t, f.body, nil
	}
	select {
	case f := <-s.frames:
		return f.t, f.body, nil
	case err := <-s.readErr:
		if f, ok := s.takeFrame(); ok {
			return f.t, f.body, nil
		}
		return 0, nil, err
	case <-s.exitDone:
		s.awaitReader()
		if f, ok := s.takeFrame(); ok {
			return f.t, f.body, nil
		}
		return 0, nil, fmt.Errorf("child exited before completing data (fail-closed)")
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}

// timeoutKill sends a best-effort cancel, waits the grace, then kills the
// child tree. A killed child maps to a timeout failure upstream.
func (s *session) timeoutKill() {
	metrics.Inc("relando_agent_handler_host_timeouts_total")
	go func() {
		_ = s.writer.write(FrameCancel, nil)
		_ = s.stdin.Close()
	}()
	select {
	case <-s.exitDone:
		return
	case <-time.After(cancelGrace):
	}
	s.kill()
	select {
	case <-s.exitDone:
	case <-time.After(killGrace):
	}
}

func (s *session) kill() {
	if !s.killed.CompareAndSwap(false, true) {
		return
	}
	metrics.Inc("relando_agent_handler_host_kills_total")
	s.limits.kill(s.cmd)
}

// exitMessage renders a fail-closed child-exit error with the redacted stderr
// tail for diagnosis.
func (s *session) exitMessage() string {
	// Let the stderr reader finish so the crash tail is complete before it is
	// redacted and surfaced.
	select {
	case <-s.stderrDone:
	case <-time.After(200 * time.Millisecond):
	}
	code := -1
	if s.exitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(s.exitErr, &exitErr) {
			code = exitErr.ExitCode()
		}
	} else {
		code = 0
	}
	tail := strings.TrimSpace(s.broker().Redact(string(s.stderr.Tail())))
	msg := fmt.Sprintf("handler host exited (exit code %d) before result (fail-closed)", code)
	if tail != "" {
		if len(tail) > 512 {
			tail = tail[len(tail)-512:]
		}
		msg += " stderr: " + strings.ReplaceAll(tail, "\n", " | ")
	}
	return msg
}

// audit logs one redacted invocation record (review §5): mode, sandbox, ids,
// capability traffic, duration, exit code, kill/timeout flags. A
// policy-permitted fallback adds sandboxFallback=<from-mode>, the mode that
// could not be used; the field is absent when the strongest available mode
// launched.
func (s *session) audit(out wasmrun.Outcome) {
	fallback := ""
	if s.sandboxFallback != "" {
		fallback = " sandboxFallback=" + s.sandboxFallback
	}
	s.logf("handler host: id=%s mode=subprocess sandbox=%s%s exec=%s@%d entry=%s status=%d logs=%d resultBytes=%d peakMemoryBytes=%d killed=%t",
		s.invID, s.sandbox, fallback, s.inv.ExecID, s.inv.ExecRev, s.entrypoint, out.Status, len(out.Logs), len(out.Result), s.peakMemoryBytes(), s.killed.Load())
}

// close shuts the session down: EOF stdin, bounded exit wait, kill tree on
// timeout, reap, and release OS handles. It is idempotent for the wait paths.
func (s *session) close() {
	if s.stdin != nil {
		_ = s.stdin.Close()
	}
	select {
	case <-s.exitDone:
	case <-time.After(killGrace):
		s.kill()
		select {
		case <-s.exitDone:
		case <-time.After(killGrace):
		}
	}
	close(s.done)
	// The os/exec path closes its pipes in cmd.Wait; the AppContainer path
	// owns the parent-side handles, so close them here to unblock the readers
	// (a double close is a harmless no-op).
	if s.stdout != nil {
		_ = s.stdout.Close()
	}
	if s.stderrIO != nil {
		_ = s.stderrIO.Close()
	}
	s.wg.Wait()
	if s.invID != "" {
		peak := s.peakMemoryBytes()
		metrics.SetGauge("relando_agent_handler_host_peak_memory_bytes", peak)
		if s.succeeded {
			s.audit(s.out)
		}
	}
	s.limits.release()
}

// peakMemoryBytes returns the child's peak resident memory for this invocation
// (Windows peak working set, Linux ru_maxrss). It is queried after the child
// exits and before the platform handles are released.
func (s *session) peakMemoryBytes() int64 {
	if s.peak > 0 {
		return s.peak
	}
	s.peak = peakMemoryBytes(s.cmd, s.limits)
	return s.peak
}

// --- helpers ---

// childEnv returns the minimal child environment (review §5): no AGENT_*, no
// ENGINE_*, no proxy variables, no secrets.
func childEnv(extra []string, limits *platformLimits) []string {
	env := []string{
		EnvChild + "=1",
		"GOMAXPROCS=1",
		"TZ=UTC",
	}
	env = append(env, limits.childEnvVars()...)
	env = append(env, extra...)
	return env
}

// tailBuffer keeps the last max bytes written to it (bounded stderr tail).
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func newTailBuffer(max int) *tailBuffer {
	return &tailBuffer{max: max}
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > t.max {
		t.buf = t.buf[len(t.buf)-t.max:]
	}
	return len(p), nil
}

func (t *tailBuffer) Tail() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]byte(nil), t.buf...)
}
