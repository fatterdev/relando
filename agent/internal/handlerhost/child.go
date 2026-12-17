package handlerhost

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// Main runs the handler host child process: framed protocol on stdin/stdout,
// diagnostics on stderr, exactly one request (invoke or preflight) per
// process after the handshake. The child never writes guest content to
// stderr: guest log lines travel as protocol frames so the parent can redact
// secrets before any host surface sees them.
func Main() {
	code, err := run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "relando-handler-host: %v\n", err)
	}
	os.Exit(code)
}

// childError classes failures so the parent can name the failure class in
// diagnosis and InstallJob telemetry.
type childError struct {
	class string
	code  int
	msg   string
}

func (e *childError) Error() string { return e.msg }

func classError(class string, format string, args ...any) *childError {
	return &childError{class: class, code: ExitInvokeFailed, msg: fmt.Sprintf(format, args...)}
}

func exitCodeFor(err error) int {
	if ce, ok := err.(*childError); ok {
		return ce.code
	}
	return ExitInvokeFailed
}

// child is one short-lived handler host process.
type child struct {
	reader *frameReader
	writer *frameWriter

	ctx    context.Context
	cancel context.CancelFunc
	fatal  error

	callSeq uint32
	fail    string
	result  []byte
}

func run() (int, error) {
	if err := applyChildLimits(); err != nil {
		return ExitHandshake, fmt.Errorf("handler host: %w", err)
	}
	reader := newFrameReader(os.Stdin)
	writer := newFrameWriter(os.Stdout)
	c := &child{reader: reader, writer: writer}
	if err := c.handshake(); err != nil {
		return ExitHandshake, err
	}
	t, body, err := reader.read()
	if err != nil {
		return ExitProtocol, fmt.Errorf("handler host: read request: %w (fail-closed)", err)
	}
	switch t {
	case FrameInvoke:
		var msg InvokeMsg
		if err := decodeStrict(body, &msg); err != nil {
			return ExitProtocol, fmt.Errorf("handler host: invoke frame: %w (fail-closed)", err)
		}
		if err := c.invoke(&msg); err != nil {
			c.bestEffortError(msg.ID, err)
			return exitCodeFor(err), err
		}
		return ExitOK, nil
	case FramePreflight:
		var msg PreflightMsg
		if err := decodeStrict(body, &msg); err != nil {
			return ExitProtocol, fmt.Errorf("handler host: preflight frame: %w (fail-closed)", err)
		}
		if err := c.preflight(&msg); err != nil {
			c.bestEffortError(msg.ID, err)
			return exitCodeFor(err), err
		}
		return ExitOK, nil
	default:
		return ExitProtocol, fmt.Errorf("handler host: unexpected frame 0x%02x after handshake (fail-closed)", byte(t))
	}
}

func (c *child) handshake() error {
	hello := HelloMsg{
		Type:     "hello",
		Protocol: ProtocolVersion,
		AgentAPI: AgentAPI,
		GuestABI: GuestABI,
		Build:    BuildID(),
		PID:      os.Getpid(),
	}
	if err := c.writer.writeJSON(FrameHello, hello); err != nil {
		return fmt.Errorf("handler host: write hello: %w", err)
	}
	t, body, err := c.reader.readWithTimeout(handshakeTimeout)
	if err != nil {
		return fmt.Errorf("handler host: handshake: %w", err)
	}
	if t != FrameHelloOK {
		return fmt.Errorf("handler host: expected hello_ok, got frame 0x%02x (fail-closed)", byte(t))
	}
	var ack HelloMsg
	if err := decodeStrict(body, &ack); err != nil {
		return fmt.Errorf("handler host: hello_ok: %w (fail-closed)", err)
	}
	if ack.Protocol != ProtocolVersion || ack.AgentAPI != AgentAPI || ack.GuestABI != GuestABI || !buildMatches(ack.Build) {
		return fmt.Errorf("handler host: parent handshake mismatch (protocol %d agentApi %d guestAbi %d build %q; fail-closed)",
			ack.Protocol, ack.AgentAPI, ack.GuestABI, ack.Build)
	}
	return nil
}

func (c *child) bestEffortError(id string, err error) {
	class := "invoke"
	if ce, ok := err.(*childError); ok {
		class = ce.class
	}
	_ = c.writer.writeJSON(FrameError, ErrorMsg{Type: "error", ID: id, Class: class, Message: err.Error()})
}

// abort records the first fatal and cancels the guest context so the wazero
// runtime closes at the next yield.
func (c *child) abort(err error) {
	if c.fatal == nil {
		c.fatal = err
	}
	if c.cancel != nil {
		c.cancel()
	}
}

func (c *child) invoke(msg *InvokeMsg) error {
	if msg.ID == "" || msg.ModuleHash == "" || msg.ModuleBytes <= 0 {
		return classError("protocol", "handler host: invoke frame missing id, hash, or module (fail-closed)")
	}
	if msg.ModuleBytes > maxModuleBytes {
		return classError("protocol", "handler host: module %d bytes exceeds cap %d (fail-closed)", msg.ModuleBytes, maxModuleBytes)
	}
	if msg.ParamsBytes < 0 || msg.ParamsBytes > maxParamsBytes {
		return classError("protocol", "handler host: params %d bytes exceeds cap %d (fail-closed)", msg.ParamsBytes, maxParamsBytes)
	}
	module, err := c.reader.readStream(msg.ModuleStream, msg.ModuleBytes)
	if err != nil {
		return classError("protocol", "handler host: module stream: %v (fail-closed)", err)
	}
	params, err := c.reader.readStream(msg.ParamsStream, msg.ParamsBytes)
	if err != nil {
		return classError("protocol", "handler host: params stream: %v (fail-closed)", err)
	}
	if got := sha256Hex(module); !strings.EqualFold(got, msg.ModuleHash) {
		return classError("protocol", "handler host: module hash %s disagrees with declared %s (fail-closed)", got, msg.ModuleHash)
	}
	caps, err := parseImportNames(msg.Imports)
	if err != nil {
		return classError("protocol", "handler host: %v", err)
	}
	if msg.TimeoutMs <= 0 {
		return classError("protocol", "handler host: invoke frame missing timeout (fail-closed)")
	}
	timeout := time.Duration(msg.TimeoutMs) * time.Millisecond

	entrypoint := msg.Entrypoint
	if entrypoint == "" {
		entrypoint = DefaultEntrypoint
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c.ctx, c.cancel = ctx, cancel

	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(wasmrun.MaxMemoryPages))
	defer func() { _ = rt.Close(context.Background()) }()

	cm, err := rt.CompileModule(ctx, module)
	if err != nil {
		return classError("compile", "compile: %v", err)
	}
	if err := wasmrun.CheckModuleExports(cm, entrypoint); err != nil {
		return classError("compile", "module contract: %v", err)
	}
	host, err := c.newEnvModule(ctx, rt, caps)
	if err != nil {
		return classError("instantiate", "host env: %v", err)
	}
	defer func() { _ = host.Close(context.Background()) }()

	guest, err := rt.InstantiateModule(ctx, cm, wazero.NewModuleConfig().WithStartFunctions())
	if err != nil {
		return classError("instantiate", "instantiate: %v", err)
	}
	defer func() { _ = guest.Close(context.Background()) }()

	mem := guest.Memory()
	if mem == nil {
		return classError("invoke", "missing required export memory (fail-closed)")
	}
	alloc := guest.ExportedFunction("alloc")
	if alloc == nil {
		return classError("invoke", "missing required export alloc (fail-closed)")
	}
	apply := guest.ExportedFunction(entrypoint)
	if apply == nil {
		return classError("invoke", "missing required export %s (fail-closed)", entrypoint)
	}

	res, err := alloc.Call(ctx, uint64(len(params)))
	if err != nil {
		return c.callError(entrypoint, "alloc", err)
	}
	if len(res) != 1 {
		return classError("invoke", "alloc returned %d results (fail-closed)", len(res))
	}
	ptr := uint32(res[0])
	if ptr == 0 {
		return classError("invoke", "alloc returned null (fail-closed)")
	}
	if uint64(ptr)+uint64(len(params)) > uint64(mem.Size()) {
		return classError("invoke", "alloc region out of bounds (fail-closed)")
	}
	if len(params) > 0 && !mem.Write(ptr, params) {
		return classError("invoke", "params write failed (fail-closed)")
	}

	callOut, err := apply.Call(ctx, uint64(ptr), uint64(len(params)))
	if err != nil {
		return c.callError(entrypoint, entrypoint, err)
	}
	if len(callOut) != 1 {
		return classError("invoke", "%s returned %d results (fail-closed)", entrypoint, len(callOut))
	}
	if c.fatal != nil {
		return classError("canceled", "canceled: %v", c.fatal)
	}
	status := int32(uint32(callOut[0]))

	result := ResultMsg{Type: "result", ID: msg.ID, Status: status, Fail: c.fail}
	if status == 0 && len(c.result) > 0 {
		result.ResultBytes = len(c.result)
		result.ResultStream = StreamChildData
	}
	if err := c.writer.writeJSON(FrameResult, result); err != nil {
		return classError("write", "result frame: %v", err)
	}
	if result.ResultBytes > 0 {
		if err := c.writer.writeChunks(StreamChildData, c.result); err != nil {
			return classError("write", "result stream: %v", err)
		}
	}
	return nil
}

// callError maps a guest call failure to the child error classes: parent
// cancellation, timeout, or a guest trap.
func (c *child) callError(entrypoint, stage string, err error) error {
	if c.fatal != nil {
		return classError("canceled", "%s canceled: %v", entrypoint, c.fatal)
	}
	if c.ctx != nil && c.ctx.Err() == context.DeadlineExceeded {
		return classError("timeout", "%s canceled (context deadline exceeded)", entrypoint)
	}
	return classError("trap", "%s trap: %v", stage, err)
}

func (c *child) preflight(msg *PreflightMsg) error {
	if msg.ID == "" || msg.ModuleHash == "" || msg.ModuleBytes <= 0 {
		return classError("protocol", "handler host: preflight frame missing id, hash, or module (fail-closed)")
	}
	if msg.ModuleBytes > maxModuleBytes {
		return classError("protocol", "handler host: module %d bytes exceeds cap %d (fail-closed)", msg.ModuleBytes, maxModuleBytes)
	}
	module, err := c.reader.readStream(msg.ModuleStream, msg.ModuleBytes)
	if err != nil {
		return classError("protocol", "handler host: module stream: %v (fail-closed)", err)
	}
	if got := sha256Hex(module); !strings.EqualFold(got, msg.ModuleHash) {
		return classError("protocol", "handler host: module hash %s disagrees with declared %s (fail-closed)", got, msg.ModuleHash)
	}
	caps, err := parseImportNames(msg.Imports)
	if err != nil {
		return classError("protocol", "handler host: %v", err)
	}
	entrypoint := msg.Entrypoint
	if entrypoint == "" {
		entrypoint = DefaultEntrypoint
	}

	timeout := 60 * time.Second
	if msg.TimeoutMs > 0 {
		timeout = time.Duration(msg.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(wasmrun.MaxMemoryPages))
	defer func() { _ = rt.Close(context.Background()) }()

	cm, err := rt.CompileModule(ctx, module)
	if err != nil {
		return classError("compile", "compile: %v", err)
	}
	if err := wasmrun.CheckModuleExports(cm, entrypoint); err != nil {
		return classError("compile", "module contract: %v", err)
	}
	host, err := c.newEnvModule(ctx, rt, caps)
	if err != nil {
		return classError("instantiate", "host env: %v", err)
	}
	defer func() { _ = host.Close(context.Background()) }()
	if _, err := rt.InstantiateModule(ctx, cm, wazero.NewModuleConfig().WithStartFunctions()); err != nil {
		return classError("instantiate", "instantiate: %v", err)
	}
	return c.writer.writeJSON(FramePreflightResult, PreflightResultMsg{Type: "preflight_result", ID: msg.ID, Status: 0})
}

// parseImportNames validates the parent-provided declared import list.
func parseImportNames(names []string) ([]packmanifest.Capability, error) {
	out := make([]packmanifest.Capability, 0, len(names))
	for _, name := range names {
		c, ok := packmanifest.ParseCapability(name)
		if !ok {
			return nil, fmt.Errorf("unknown declared import capability %q (fail-closed)", name)
		}
		out = append(out, c)
	}
	return out, nil
}

// rpc sends one capability call and reads the parent's answer. Any transport
// failure aborts the invocation (the guest context closes) and maps to the
// unavailable status; the parent fails the step closed.
func (c *child) rpc(call capability.RPCCall, data []byte) capability.RPCResult {
	unavailable := capability.RPCResult{Status: capability.StatusUnavailable}
	if c.fatal != nil {
		return unavailable
	}
	c.callSeq++
	id := c.callSeq
	if len(data) > 0 {
		call.DataBytes = len(data)
		call.DataStream = StreamChildData
	}
	if err := c.writer.writeJSON(FrameCap, CapMsg{Type: "cap", ID: id, RPCCall: call}); err != nil {
		c.abort(fmt.Errorf("handler host: cap frame: %w", err))
		return unavailable
	}
	if len(data) > 0 {
		if err := c.writer.writeChunks(StreamChildData, data); err != nil {
			c.abort(fmt.Errorf("handler host: cap data: %w", err))
			return unavailable
		}
	}
	t, body, err := c.reader.read()
	if err != nil {
		c.abort(fmt.Errorf("handler host: parent input closed: %w", err))
		return unavailable
	}
	if t == FrameCancel {
		c.abort(fmt.Errorf("handler host: canceled by parent"))
		return unavailable
	}
	if t != FrameCapResult {
		c.abort(fmt.Errorf("handler host: expected cap_result, got frame 0x%02x (fail-closed)", byte(t)))
		return unavailable
	}
	var res CapResultMsg
	if err := decodeStrict(body, &res); err != nil {
		c.abort(fmt.Errorf("handler host: cap_result: %w (fail-closed)", err))
		return unavailable
	}
	if res.ID != id {
		c.abort(fmt.Errorf("handler host: cap_result id %d does not match call %d (fail-closed)", res.ID, id))
		return unavailable
	}
	var payload []byte
	if res.DataBytes > 0 {
		if res.DataBytes > capability.MaxCapDataBytes {
			c.abort(fmt.Errorf("handler host: cap_result %d bytes exceeds cap %d (fail-closed)", res.DataBytes, capability.MaxCapDataBytes))
			return unavailable
		}
		payload, err = c.reader.readStream(res.DataStream, res.DataBytes)
		if err != nil {
			c.abort(fmt.Errorf("handler host: cap_result stream: %w (fail-closed)", err))
			return unavailable
		}
	}
	return capability.RPCResult{Status: res.Status, Data: payload, Handle: res.Handle}
}

// --- forwarding env module (the child-side capability surface) ---

func (c *child) newEnvModule(ctx context.Context, rt wazero.Runtime, caps []packmanifest.Capability) (api.Module, error) {
	builder := rt.NewHostModuleBuilder("env")
	builder = builder.NewFunctionBuilder().WithFunc(c.envLog).Export("log")
	builder = builder.NewFunctionBuilder().WithFunc(c.envFail).Export("fail")
	builder = builder.NewFunctionBuilder().WithFunc(c.envResult).Export("result")

	seen := make(map[string]struct{})
	for _, cap := range caps {
		exports, ok := capability.ImportExports(cap)
		if !ok {
			return nil, fmt.Errorf("unsupported capability %q (fail-closed)", cap)
		}
		for _, export := range exports {
			if _, dup := seen[export]; dup {
				continue
			}
			seen[export] = struct{}{}
			switch export {
			case capability.RPCCallFSRead:
				builder = builder.NewFunctionBuilder().WithFunc(c.envFSRead).Export(export)
			case capability.RPCCallFSWrite:
				builder = builder.NewFunctionBuilder().WithFunc(c.envFSWrite).Export(export)
			case capability.RPCCallToolRun:
				builder = builder.NewFunctionBuilder().WithFunc(c.envToolRun).Export(export)
			case capability.RPCCallSecretGet:
				builder = builder.NewFunctionBuilder().WithFunc(c.envSecretGet).Export(export)
			case capability.RPCCallEvidenceEmit:
				builder = builder.NewFunctionBuilder().WithFunc(c.envEvidenceEmit).Export(export)
			case capability.RPCCallStoreExec:
				builder = builder.NewFunctionBuilder().WithFunc(c.envStoreExec).Export(export)
			case capability.RPCCallHTTPRequest:
				builder = builder.NewFunctionBuilder().WithFunc(c.envHTTPRequest).Export(export)
			case capability.RPCCallTCPConnect:
				builder = builder.NewFunctionBuilder().WithFunc(c.envTCPConnect).Export(export)
			case capability.RPCCallTCPRead:
				builder = builder.NewFunctionBuilder().WithFunc(c.envTCPRead).Export(export)
			case capability.RPCCallTCPWrite:
				builder = builder.NewFunctionBuilder().WithFunc(c.envTCPWrite).Export(export)
			case capability.RPCCallTCPClose:
				builder = builder.NewFunctionBuilder().WithFunc(c.envTCPClose).Export(export)
			default:
				return nil, fmt.Errorf("unsupported env export %q (fail-closed)", export)
			}
		}
	}
	return builder.Instantiate(ctx)
}

func (c *child) envLog(_ context.Context, m api.Module, ptr, size uint32) {
	line := localReadString(m, ptr, size, capability.MaxLogBytes)
	if err := c.writer.writeJSON(FrameLog, LogMsg{Type: "log", Line: line}); err != nil {
		c.abort(fmt.Errorf("handler host: log frame: %w", err))
	}
}

func (c *child) envFail(_ context.Context, m api.Module, ptr, size uint32) {
	c.fail = localReadString(m, ptr, size, capability.MaxFailBytes)
}

func (c *child) envResult(_ context.Context, m api.Module, ptr, size uint32) int32 {
	if int64(size) > int64(capability.MaxResultBytes) {
		return capability.StatusLimitExceeded
	}
	raw, ok := localReadBytes(m, ptr, size)
	if !ok || len(raw) == 0 || !json.Valid(raw) {
		return capability.StatusInvalidArgument
	}
	c.result = append([]byte(nil), raw...)
	return capability.StatusOK
}

type childFSArgs struct {
	Root string `json:"root"`
	Path string `json:"path"`
}

type childToolArgs struct {
	Tool string `json:"tool"`
}

type childSecretArgs struct {
	Name string `json:"name"`
}

type childEvidenceArgs struct {
	Kind string `json:"kind"`
}

type childStoreArgs struct {
	Profile string `json:"profile"`
}

type childTCPConnectArgs struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	TLS  bool   `json:"tls"`
}

type childTCPHandleArgs struct {
	Handle int32 `json:"handle"`
}

type childTCPReadArgs struct {
	Handle   int32 `json:"handle"`
	MaxBytes int   `json:"maxBytes"`
}

func mustArgs(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		// String-only argument structs cannot fail to marshal.
		return json.RawMessage(`{}`)
	}
	return data
}

// payloadCall builds the RPC call for a payload-bearing import: argument
// flags mirror the in-process readGuestArg/readPayload ordering (invalid
// arguments first, then the per-call payload cap).
func payloadCall(call string, argsValid bool, args any, payloadStatus int32) capability.RPCCall {
	out := capability.RPCCall{Call: call}
	if !argsValid {
		out.InvalidArgs = true
	} else {
		out.Args = mustArgs(args)
	}
	switch payloadStatus {
	case capability.StatusLimitExceeded:
		out.Oversized = true
	case capability.StatusOK:
	default:
		out.InvalidArgs = true
	}
	return out
}

func (c *child) envFSRead(_ context.Context, m api.Module, rootPtr, rootLen, pathPtr, pathLen, bufPtr, bufLen uint32) int32 {
	root, rootOK := localReadArg(m, rootPtr, rootLen)
	path, pathOK := localReadArg(m, pathPtr, pathLen)
	call := payloadCall(capability.RPCCallFSRead, rootOK && pathOK, childFSArgs{Root: root, Path: path}, capability.StatusOK)
	res := c.rpc(call, nil)
	return localWriteBuffer(m, bufPtr, bufLen, res.Status, res.Data)
}

func (c *child) envFSWrite(_ context.Context, m api.Module, rootPtr, rootLen, pathPtr, pathLen, dataPtr, dataLen uint32) int32 {
	root, rootOK := localReadArg(m, rootPtr, rootLen)
	path, pathOK := localReadArg(m, pathPtr, pathLen)
	data, status := localReadPayload(m, dataPtr, dataLen, capability.MaxFSWriteBytes)
	call := payloadCall(capability.RPCCallFSWrite, rootOK && pathOK, childFSArgs{Root: root, Path: path}, status)
	if call.InvalidArgs || call.Oversized {
		return c.rpc(call, nil).Status
	}
	return c.rpc(call, data).Status
}

func (c *child) envToolRun(_ context.Context, m api.Module, toolPtr, toolLen, argsPtr, argsLen, outPtr, outLen uint32) int32 {
	tool, toolOK := localReadArg(m, toolPtr, toolLen)
	rawArgs, status := localReadPayload(m, argsPtr, argsLen, capability.MaxToolArgsBytes)
	call := payloadCall(capability.RPCCallToolRun, toolOK, childToolArgs{Tool: tool}, status)
	var res capability.RPCResult
	if call.InvalidArgs || call.Oversized {
		res = c.rpc(call, nil)
	} else {
		res = c.rpc(call, rawArgs)
	}
	return localWriteBuffer(m, outPtr, outLen, res.Status, res.Data)
}

func (c *child) envSecretGet(_ context.Context, m api.Module, namePtr, nameLen, bufPtr, bufLen uint32) int32 {
	name, nameOK := localReadArg(m, namePtr, nameLen)
	call := payloadCall(capability.RPCCallSecretGet, nameOK, childSecretArgs{Name: name}, capability.StatusOK)
	res := c.rpc(call, nil)
	return localWriteBuffer(m, bufPtr, bufLen, res.Status, res.Data)
}

func (c *child) envEvidenceEmit(_ context.Context, m api.Module, kindPtr, kindLen, dataPtr, dataLen uint32) int32 {
	kind, kindOK := localReadArg(m, kindPtr, kindLen)
	data, status := localReadPayload(m, dataPtr, dataLen, capability.MaxEvidenceBytes)
	call := payloadCall(capability.RPCCallEvidenceEmit, kindOK, childEvidenceArgs{Kind: kind}, status)
	if call.InvalidArgs || call.Oversized {
		return c.rpc(call, nil).Status
	}
	return c.rpc(call, data).Status
}

func (c *child) envStoreExec(_ context.Context, m api.Module, profilePtr, profileLen, reqPtr, reqLen, respPtr, respLen uint32) int32 {
	profile, profileOK := localReadArg(m, profilePtr, profileLen)
	rawReq, status := localReadPayload(m, reqPtr, reqLen, capability.MaxStoreRequestBytes)
	call := payloadCall(capability.RPCCallStoreExec, profileOK, childStoreArgs{Profile: profile}, status)
	var res capability.RPCResult
	if call.InvalidArgs || call.Oversized {
		res = c.rpc(call, nil)
	} else {
		res = c.rpc(call, rawReq)
	}
	return localWriteBuffer(m, respPtr, respLen, res.Status, res.Data)
}

func (c *child) envHTTPRequest(_ context.Context, m api.Module, reqPtr, reqLen, respPtr, respLen uint32) int32 {
	rawReq, status := localReadPayload(m, reqPtr, reqLen, capability.MaxHTTPRequestBytes)
	call := payloadCall(capability.RPCCallHTTPRequest, true, struct{}{}, status)
	var res capability.RPCResult
	if call.InvalidArgs || call.Oversized {
		res = c.rpc(call, nil)
	} else {
		res = c.rpc(call, rawReq)
	}
	return localWriteBuffer(m, respPtr, respLen, res.Status, res.Data)
}

func (c *child) envTCPConnect(_ context.Context, m api.Module, hostPtr, hostLen, port, tls, handlePtr uint32) int32 {
	host, hostOK := localReadArg(m, hostPtr, hostLen)
	call := payloadCall(capability.RPCCallTCPConnect, hostOK, childTCPConnectArgs{Host: host, Port: int(port), TLS: tls != 0}, capability.StatusOK)
	res := c.rpc(call, nil)
	if res.Status != capability.StatusOK {
		return res.Status
	}
	mem := m.Memory()
	if mem == nil || !mem.WriteUint32Le(handlePtr, uint32(res.Handle)) {
		c.rpc(capability.RPCCall{Call: capability.RPCCallTCPClose, Args: mustArgs(childTCPHandleArgs{Handle: res.Handle})}, nil)
		return capability.StatusInvalidArgument
	}
	return capability.StatusOK
}

func (c *child) envTCPRead(_ context.Context, m api.Module, handle, bufPtr, bufLen uint32) int32 {
	call := payloadCall(capability.RPCCallTCPRead, true, childTCPReadArgs{Handle: int32(handle), MaxBytes: int(bufLen)}, capability.StatusOK)
	res := c.rpc(call, nil)
	if res.Status < 0 {
		return res.Status
	}
	if len(res.Data) > 0 {
		mem := m.Memory()
		if mem == nil || !mem.Write(bufPtr, res.Data) {
			return capability.StatusInvalidArgument
		}
	}
	return res.Status
}

func (c *child) envTCPWrite(_ context.Context, m api.Module, handle, dataPtr, dataLen uint32) int32 {
	data, status := localReadPayload(m, dataPtr, dataLen, capability.MaxCapDataBytes)
	call := payloadCall(capability.RPCCallTCPWrite, true, childTCPHandleArgs{Handle: int32(handle)}, status)
	if call.InvalidArgs || call.Oversized {
		return c.rpc(call, nil).Status
	}
	return c.rpc(call, data).Status
}

func (c *child) envTCPClose(_ context.Context, _ api.Module, handle uint32) int32 {
	call := payloadCall(capability.RPCCallTCPClose, true, childTCPHandleArgs{Handle: int32(handle)}, capability.StatusOK)
	return c.rpc(call, nil).Status
}

// --- guest memory helpers (mirror the broker semantics) ---

func localReadString(m api.Module, ptr, size uint32, limit int) string {
	if m == nil || m.Memory() == nil || size == 0 {
		return ""
	}
	if limit > 0 && int(size) > limit {
		size = uint32(limit)
	}
	raw, ok := m.Memory().Read(ptr, size)
	if !ok {
		return ""
	}
	return string(raw)
}

func localReadArg(m api.Module, ptr, size uint32) (string, bool) {
	raw, ok := localReadBytesLimit(m, ptr, size, capability.MaxImportStringBytes)
	if !ok {
		return "", false
	}
	return string(raw), true
}

func localReadBytes(m api.Module, ptr, size uint32) ([]byte, bool) {
	return localReadBytesLimit(m, ptr, size, 0)
}

func localReadBytesLimit(m api.Module, ptr, size, limit uint32) ([]byte, bool) {
	if size == 0 {
		return nil, true
	}
	if m == nil || m.Memory() == nil {
		return nil, false
	}
	if limit > 0 && size > limit {
		return nil, false
	}
	raw, ok := m.Memory().Read(ptr, size)
	if !ok {
		return nil, false
	}
	return raw, true
}

func localReadPayload(m api.Module, ptr, size, limit uint32) ([]byte, int32) {
	if limit > 0 && size > limit {
		return nil, capability.StatusLimitExceeded
	}
	raw, ok := localReadBytesLimit(m, ptr, size, limit)
	if !ok {
		return nil, capability.StatusInvalidArgument
	}
	return raw, capability.StatusOK
}

func localWriteBuffer(m api.Module, ptr, size uint32, status int32, data []byte) int32 {
	if status < 0 {
		return status
	}
	if ptr == 0 && size == 0 {
		return int32(len(data))
	}
	if uint64(size) < uint64(len(data)) {
		return capability.StatusBufferTooSmall
	}
	if len(data) == 0 {
		return capability.StatusOK
	}
	if ptr == 0 || m == nil || m.Memory() == nil {
		return capability.StatusInvalidArgument
	}
	if !m.Memory().Write(ptr, data) {
		return capability.StatusInvalidArgument
	}
	return int32(len(data))
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
