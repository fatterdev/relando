// Subprocess handler host RPC surface: decoded capability calls shared by the
// in-process wazero host functions and the out-of-process dispatcher
// (ADR-0010 isolation review §5). The parent stays authoritative: every call
// re-checks the entry ∩ host grant, payload caps, and policy, then executes
// through the same core helpers the in-process path uses.
package capability

import (
	"context"
	"encoding/json"

	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// Capability RPC call names: the guest ABI import names used as the wire call
// identifiers between the handler host and the parent dispatcher.
const (
	RPCCallFSRead       = "fs_read"
	RPCCallFSWrite      = "fs_write"
	RPCCallToolRun      = "tool_run"
	RPCCallSecretGet    = "secret_get"
	RPCCallEvidenceEmit = "evidence_emit"
	RPCCallStoreExec    = "store_exec"
	RPCCallHTTPRequest  = "http_request"
	RPCCallTCPConnect   = "tcp_connect"
	RPCCallTCPRead      = "tcp_read"
	RPCCallTCPWrite     = "tcp_write"
	RPCCallTCPClose     = "tcp_close"
)

// RPCCall is one decoded capability request from the subprocess handler host.
// InvalidArgs marks unreadable guest arguments and Oversized marks a guest
// payload above the per-call cap; both keep the parent's status mapping
// identical to the in-process import order (grant check first).
type RPCCall struct {
	Call        string          `json:"call"`
	Args        json.RawMessage `json:"args,omitempty"`
	InvalidArgs bool            `json:"invalidArgs,omitempty"`
	Oversized   bool            `json:"oversized,omitempty"`
	DataBytes   int             `json:"dataBytes,omitempty"`
	DataStream  uint32          `json:"dataStream,omitempty"`
}

// RPCResult is the parent's answer to one capability call. Status is the
// guest-visible return value: a status code for most calls, the byte count for
// tcp_read/tcp_write. Data is the payload for the guest-buffer protocol;
// Handle is set for tcp_connect.
type RPCResult struct {
	Status int32  `json:"status"`
	Data   []byte `json:"-"`
	Handle int32  `json:"handle,omitempty"`
}

// ImportExports maps one declared capability to its env export names, in the
// order the broker provides them. Unknown capabilities fail closed.
func ImportExports(c packmanifest.Capability) ([]string, bool) {
	switch c {
	case packmanifest.CapFSRead:
		return []string{RPCCallFSRead}, true
	case packmanifest.CapFSWriteScoped:
		return []string{RPCCallFSWrite}, true
	case packmanifest.CapToolRun:
		return []string{RPCCallToolRun}, true
	case packmanifest.CapResolveSecret:
		return []string{RPCCallSecretGet}, true
	case packmanifest.CapEmitEvidence:
		return []string{RPCCallEvidenceEmit}, true
	case packmanifest.CapStoreExec:
		return []string{RPCCallStoreExec}, true
	case packmanifest.CapNetHTTP:
		return []string{RPCCallHTTPRequest}, true
	case packmanifest.CapNetTCP:
		return []string{RPCCallTCPConnect, RPCCallTCPRead, RPCCallTCPWrite, RPCCallTCPClose}, true
	default:
		return nil, false
	}
}

// DispatchRPC executes one capability call from the subprocess handler host.
// The parent binds the invocation context; the child cannot change the entry,
// grant set, secret scope, or policy. Unknown calls fail closed.
func (b *Broker) DispatchRPC(ctx context.Context, call RPCCall, data []byte) RPCResult {
	switch call.Call {
	case RPCCallFSRead:
		if !b.allowed(packmanifest.CapFSRead) {
			return RPCResult{Status: StatusDenied}
		}
		var args rpcFSArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		payload, status := b.doFSRead(args.Root, args.Path)
		return RPCResult{Status: status, Data: payload}
	case RPCCallFSWrite:
		if !b.allowed(packmanifest.CapFSWriteScoped) {
			return RPCResult{Status: StatusDenied}
		}
		var args rpcFSArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		if len(data) > MaxFSWriteBytes {
			return RPCResult{Status: StatusLimitExceeded}
		}
		return RPCResult{Status: b.doFSWrite(args.Root, args.Path, data)}
	case RPCCallToolRun:
		if !b.allowed(packmanifest.CapToolRun) {
			return RPCResult{Status: StatusDenied}
		}
		var args rpcToolArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		if len(data) > MaxToolArgsBytes {
			return RPCResult{Status: StatusLimitExceeded}
		}
		payload, status := b.doToolRun(ctx, args.Tool, data)
		return RPCResult{Status: status, Data: payload}
	case RPCCallSecretGet:
		if !b.allowed(packmanifest.CapResolveSecret) {
			return RPCResult{Status: StatusDenied}
		}
		var args rpcSecretArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		payload, status := b.doSecretGet(args.Name)
		return RPCResult{Status: status, Data: payload}
	case RPCCallEvidenceEmit:
		if !b.allowed(packmanifest.CapEmitEvidence) {
			return RPCResult{Status: StatusDenied}
		}
		var args rpcEvidenceArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		if len(data) > b.maxEvidenceBytes {
			return RPCResult{Status: StatusLimitExceeded}
		}
		return RPCResult{Status: b.doEvidenceEmit(args.Kind, data)}
	case RPCCallStoreExec:
		if !b.allowed(packmanifest.CapStoreExec) {
			return RPCResult{Status: StatusDenied}
		}
		metrics.Inc("relando_agent_store_exec_total")
		var args rpcStoreArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		policy, status := b.storePolicyFor(args.Profile)
		if status != StatusOK {
			return RPCResult{Status: status}
		}
		if len(data) > MaxStoreRequestBytes {
			return RPCResult{Status: StatusLimitExceeded}
		}
		payload, status := b.doStoreExec(ctx, args.Profile, policy, data)
		return RPCResult{Status: status, Data: payload}
	case RPCCallHTTPRequest:
		if !b.allowed(packmanifest.CapNetHTTP) {
			return RPCResult{Status: StatusDenied}
		}
		metrics.Inc("relando_agent_http_requests_total")
		if len(data) > MaxHTTPRequestBytes {
			return RPCResult{Status: StatusLimitExceeded}
		}
		payload, status := b.doHTTPRequest(ctx, data)
		return RPCResult{Status: status, Data: payload}
	case RPCCallTCPConnect:
		if !b.allowed(packmanifest.CapNetTCP) {
			return RPCResult{Status: StatusDenied}
		}
		metrics.Inc("relando_agent_tcp_connects_total")
		var args rpcTCPConnectArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		if args.Port < 1 || args.Port > 65535 {
			return RPCResult{Status: StatusInvalidArgument}
		}
		handle, status := b.doTCPConnect(ctx, args.Host, args.Port, args.TLS)
		return RPCResult{Status: status, Handle: handle}
	case RPCCallTCPRead:
		if !b.allowed(packmanifest.CapNetTCP) {
			return RPCResult{Status: StatusDenied}
		}
		var args rpcTCPReadArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		if args.MaxBytes < 0 {
			return RPCResult{Status: StatusInvalidArgument}
		}
		if args.MaxBytes == 0 {
			return RPCResult{Status: StatusOK}
		}
		payload, status := b.doTCPRead(ctx, args.Handle, args.MaxBytes)
		return RPCResult{Status: status, Data: payload}
	case RPCCallTCPWrite:
		if !b.allowed(packmanifest.CapNetTCP) {
			return RPCResult{Status: StatusDenied}
		}
		var args rpcTCPHandleArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		if len(data) > MaxCapDataBytes {
			return RPCResult{Status: StatusLimitExceeded}
		}
		return RPCResult{Status: b.doTCPWrite(ctx, args.Handle, data)}
	case RPCCallTCPClose:
		if !b.allowed(packmanifest.CapNetTCP) {
			return RPCResult{Status: StatusDenied}
		}
		var args rpcTCPHandleArgs
		if status := b.decodeRPCArgs(call, &args); status != StatusOK {
			return RPCResult{Status: status}
		}
		return RPCResult{Status: b.doTCPClose(args.Handle)}
	default:
		b.logf("wasm broker %s: unknown capability RPC call %q (fail-closed)", b.label(), call.Call)
		metrics.Inc("relando_agent_broker_denials_total")
		return RPCResult{Status: StatusDenied}
	}
}

// decodeRPCArgs enforces the request-level flags and decodes strictly typed
// arguments with the same string caps as readGuestArg.
func (b *Broker) decodeRPCArgs(call RPCCall, v any) int32 {
	if call.InvalidArgs {
		return StatusInvalidArgument
	}
	if call.Oversized {
		return StatusLimitExceeded
	}
	if len(call.Args) > 0 {
		if err := decodeStrict(call.Args, v); err != nil {
			return StatusInvalidArgument
		}
	}
	for _, s := range rpcArgStrings(v) {
		if s != "" && len(s) > MaxImportStringBytes {
			return StatusInvalidArgument
		}
	}
	return StatusOK
}

// rpcArgStrings returns the string fields of a decoded RPC argument struct so
// decodeRPCArgs can enforce the import-string cap without reflection.
func rpcArgStrings(v any) []string {
	switch args := v.(type) {
	case *rpcFSArgs:
		return []string{args.Root, args.Path}
	case *rpcToolArgs:
		return []string{args.Tool}
	case *rpcSecretArgs:
		return []string{args.Name}
	case *rpcEvidenceArgs:
		return []string{args.Kind}
	case *rpcStoreArgs:
		return []string{args.Profile}
	case *rpcTCPConnectArgs:
		return []string{args.Host}
	default:
		return nil
	}
}

type rpcFSArgs struct {
	Root string `json:"root"`
	Path string `json:"path"`
}

type rpcToolArgs struct {
	Tool string `json:"tool"`
}

type rpcSecretArgs struct {
	Name string `json:"name"`
}

type rpcEvidenceArgs struct {
	Kind string `json:"kind"`
}

type rpcStoreArgs struct {
	Profile string `json:"profile"`
}

type rpcTCPConnectArgs struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	TLS  bool   `json:"tls"`
}

type rpcTCPHandleArgs struct {
	Handle int32 `json:"handle"`
}

type rpcTCPReadArgs struct {
	Handle   int32 `json:"handle"`
	MaxBytes int   `json:"maxBytes"`
}

// MaxCapDataBytes caps one RPC data payload at the session layer before the
// per-call policy caps apply (defense against a compromised child).
const MaxCapDataBytes = 16 << 20

// maxCaptureInputBytes bounds a child-reported log/fail string before
// redaction. It is larger than the 4 KiB capture cap so a secret that straddles
// the final cap is still fully present (and redacted) in the input, while a
// compromised child cannot force unbounded redaction work.
const maxCaptureInputBytes = 16 << 10

// --- shared policy cores (in-process host functions and RPC dispatcher) ---

func (b *Broker) doFSRead(root, rel string) ([]byte, int32) {
	data, err := b.FSRead(root, rel)
	if err != nil {
		b.logError("fs_read denied", err)
		return nil, StatusForError(err)
	}
	return data, StatusOK
}

func (b *Broker) doFSWrite(root, rel string, data []byte) int32 {
	if err := b.FSWrite(root, rel, data); err != nil {
		b.logError("fs_write denied", err)
		return StatusForError(err)
	}
	return StatusOK
}

func (b *Broker) doToolRun(ctx context.Context, tool string, rawArgs []byte) ([]byte, int32) {
	var args []string
	if len(rawArgs) > 0 {
		if err := decodeStrict(rawArgs, &args); err != nil {
			return nil, StatusInvalidArgument
		}
	}
	stdout, err := b.RunTool(ctx, tool, args)
	if err != nil {
		b.logError("tool_run denied", err)
		return nil, StatusForError(err)
	}
	return stdout, StatusOK
}

func (b *Broker) doSecretGet(name string) ([]byte, int32) {
	value, err := b.Secret(name)
	if err != nil {
		b.logError("secret_get denied", err)
		return nil, StatusForError(err)
	}
	return []byte(value), StatusOK
}

func (b *Broker) doEvidenceEmit(kind string, data []byte) int32 {
	if _, err := b.EmitEvidence(kind, data); err != nil {
		b.logError("evidence_emit denied", err)
		return StatusForError(err)
	}
	return StatusOK
}

// storePolicyFor resolves one store profile for the current pack.
func (b *Broker) storePolicyFor(profileName string) (StorePolicy, int32) {
	policy, ok := b.storePolicies()[profileName]
	if !ok {
		b.logf("wasm broker %s: store_exec profile %q not configured for pack %q", b.label(), profileName, b.packID())
		return StorePolicy{}, StatusDenied
	}
	return policy, StatusOK
}

func (b *Broker) doStoreExec(ctx context.Context, profileName string, policy StorePolicy, rawReq []byte) ([]byte, int32) {
	var req StoreRequest
	if err := decodeStrict(rawReq, &req); err != nil {
		return nil, StatusInvalidArgument
	}
	handler := b.resolveStoreHandler()
	if handler == nil {
		b.logf("wasm broker %s: store_exec handler not registered (unavailable)", b.label())
		return nil, StatusUnavailable
	}
	dsn, ok := b.lookupSecret(policy.DSNSecret)
	if !ok || dsn == "" {
		b.logf("wasm broker %s: store profile %q DSN secret %q not found (fail-closed)", b.label(), profileName, policy.DSNSecret)
		return nil, StatusNotFound
	}
	result, err := handler.Exec(ctx, profileName, policy, dsn, req)
	if err != nil {
		b.logError("store_exec failed", err)
		return nil, StatusForError(err)
	}
	resp, err := json.Marshal(result)
	if err != nil {
		return nil, StatusIOError
	}
	return resp, StatusOK
}

func (b *Broker) doHTTPRequest(ctx context.Context, rawReq []byte) ([]byte, int32) {
	var req HTTPRequest
	if err := decodeStrict(rawReq, &req); err != nil {
		return nil, StatusInvalidArgument
	}
	handler := b.resolveHTTPHandler()
	if handler == nil {
		b.logf("wasm broker %s: http_request handler not registered (unavailable)", b.label())
		return nil, StatusUnavailable
	}
	resp, err := handler.Do(ctx, b.httpPolicy(), req)
	if err != nil {
		b.logError("http_request failed", err)
		return nil, StatusForError(err)
	}
	rawResp, err := json.Marshal(resp)
	if err != nil {
		return nil, StatusIOError
	}
	return rawResp, StatusOK
}

func (b *Broker) doTCPConnect(ctx context.Context, host string, port int, useTLS bool) (int32, int32) {
	policy := b.tcpPolicy()
	if !tcpAllowed(policy, host, port, useTLS) {
		b.logf("wasm broker %s: tcp_connect %s:%d tls=%t not allowlisted", b.label(), host, port, useTLS)
		return 0, StatusDenied
	}
	handler := b.resolveTCPHandler()
	if handler == nil {
		b.logf("wasm broker %s: tcp handler not registered (unavailable)", b.label())
		return 0, StatusUnavailable
	}

	b.mu.Lock()
	if len(b.tcpConns) >= policy.MaxConns {
		b.mu.Unlock()
		return 0, StatusLimitExceeded
	}
	b.mu.Unlock()

	conn, err := handler.Connect(ctx, policy, host, port, useTLS)
	if err != nil {
		b.logError("tcp_connect failed", err)
		return 0, StatusForError(err)
	}
	b.mu.Lock()
	handle := b.nextHandle
	b.nextHandle++
	b.tcpConns[handle] = conn
	b.mu.Unlock()
	return handle, StatusOK
}

func (b *Broker) doTCPRead(ctx context.Context, handle int32, maxBytes int) ([]byte, int32) {
	policy := b.tcpPolicy()
	b.mu.Lock()
	conn, ok := b.tcpConns[handle]
	remaining := policy.MaxBytes - b.tcpBytes
	b.mu.Unlock()
	if !ok {
		return nil, StatusInvalidArgument
	}
	if remaining <= 0 {
		return nil, StatusLimitExceeded
	}
	if maxBytes > remaining {
		maxBytes = remaining
	}
	buf := make([]byte, maxBytes)
	n, err := conn.Read(ctx, buf)
	if err != nil {
		b.logError("tcp_read failed", err)
		return nil, StatusForError(err)
	}
	if n < 0 || n > len(buf) {
		return nil, StatusIOError
	}
	b.mu.Lock()
	b.tcpBytes += n
	b.mu.Unlock()
	return buf[:n], int32(n)
}

func (b *Broker) doTCPWrite(ctx context.Context, handle int32, data []byte) int32 {
	policy := b.tcpPolicy()
	b.mu.Lock()
	conn, ok := b.tcpConns[handle]
	remaining := policy.MaxBytes - b.tcpBytes
	b.mu.Unlock()
	if !ok {
		return StatusInvalidArgument
	}
	if len(data) > remaining {
		return StatusLimitExceeded
	}
	n, err := conn.Write(ctx, data)
	if err != nil {
		b.logError("tcp_write failed", err)
		return StatusForError(err)
	}
	b.mu.Lock()
	b.tcpBytes += n
	b.mu.Unlock()
	return int32(n)
}

func (b *Broker) doTCPClose(handle int32) int32 {
	b.mu.Lock()
	conn, ok := b.tcpConns[handle]
	delete(b.tcpConns, handle)
	b.mu.Unlock()
	if !ok {
		return StatusInvalidArgument
	}
	if err := conn.Close(); err != nil {
		return StatusIOError
	}
	return StatusOK
}

// --- parent-side capture (subprocess handler host) ---

// AppendLog captures one child-reported guest log line with the same 4 KiB
// truncation and secret redaction as the in-process env.log import. Redaction
// runs before truncation so a cap cannot split a secret into an unredactable
// prefix.
func (b *Broker) AppendLog(line string) {
	line = truncateString(b.redact(truncateString(line, maxCaptureInputBytes)), b.maxLogBytes)
	b.mu.Lock()
	b.logs = append(b.logs, line)
	b.mu.Unlock()
	b.logf("wasm broker %s: %s", b.label(), line)
}

// SetFail captures a child-reported env.fail message (redacted, 4 KiB cap).
// Redaction runs before truncation for the same reason as AppendLog.
func (b *Broker) SetFail(msg string) {
	captured := truncateString(b.redact(truncateString(msg, maxCaptureInputBytes)), b.maxFailBytes)
	b.mu.Lock()
	b.fail = captured
	b.mu.Unlock()
}

// SetResult validates and captures a child-reported env.result payload with
// the same 64 KiB cap and JSON validation as the in-process import.
func (b *Broker) SetResult(raw []byte) int32 {
	if int64(len(raw)) > int64(b.maxResultBytes) {
		return StatusLimitExceeded
	}
	if len(raw) == 0 || !json.Valid(raw) {
		return StatusInvalidArgument
	}
	b.mu.Lock()
	b.result = b.redactBytes(raw)
	b.mu.Unlock()
	return StatusOK
}

// Redact replaces in-scope secret values in s; host-side diagnostics (such as
// the subprocess stderr tail) use it before they reach any log surface. A nil
// broker (preflight sessions) is a no-op.
func (b *Broker) Redact(s string) string {
	if b == nil {
		return s
	}
	return b.redact(s)
}

func truncateString(s string, limit int) string {
	if limit > 0 && len(s) > limit {
		return s[:limit]
	}
	return s
}
