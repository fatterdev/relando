package capability

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"sort"
	"strings"
	"sync"

	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// Guest ABI v1 status codes (ADR-0010 §4, design §5.2).
const (
	StatusOK              int32 = 0
	StatusInvalidArgument int32 = -1
	StatusBufferTooSmall  int32 = -2
	StatusDenied          int32 = -3
	StatusNotFound        int32 = -4
	StatusIOError         int32 = -5
	StatusLimitExceeded   int32 = -6
	StatusUnavailable     int32 = -7
)

// Broker policy errors map to guest status codes through StatusForError.
var (
	ErrInvalid     = errors.New("invalid argument")
	ErrDenied      = errors.New("denied by policy")
	ErrNotFound    = errors.New("not found")
	ErrIO          = errors.New("i/o error")
	ErrLimit       = errors.New("limit exceeded")
	ErrUnavailable = errors.New("unavailable")
)

// Import payload and capture caps (ADR-0010 §4/§7).
const (
	// MaxResultBytes caps captured env.result JSON (64 KiB).
	MaxResultBytes = 64 << 10
	// MaxLogBytes caps one captured env.log payload (4 KiB).
	MaxLogBytes = 4 << 10
	// MaxFailBytes caps the captured env.fail payload (4 KiB).
	MaxFailBytes = 4 << 10
	// MaxFSWriteBytes caps one env.fs_write payload.
	MaxFSWriteBytes = 16 << 20
	// MaxToolArgsBytes caps the env.tool_run args JSON payload.
	MaxToolArgsBytes = 64 << 10
	// MaxStoreRequestBytes caps one env.store_exec request JSON payload.
	MaxStoreRequestBytes = 4 << 20
	// MaxHTTPRequestBytes caps one env.http_request request JSON payload.
	MaxHTTPRequestBytes = 4 << 20
	// MaxImportStringBytes caps names, paths, hosts, and other import strings.
	MaxImportStringBytes = 4 << 10
)

// Entry is the current handler/op/executor being invoked. Per-call capability
// checks intersect these capabilities with the host profile grants. Secrets is
// the handler's declared secret list and Params is the merged handler payload
// with secretRef placeholders still unresolved (ADR-0010 §6).
type Entry struct {
	ID           string
	Op           string
	PackRef      string
	Capabilities []packmanifest.Capability
	Secrets      []string
	Params       map[string]any
}

// Capture is the redacted output of one guest invocation.
type Capture struct {
	Logs     []string
	Fail     string
	Result   []byte
	Evidence []EvidenceRef
}

// BrokerOptions builds an invocation-scoped Broker.
type BrokerOptions struct {
	Profile  *Profile
	Entry    Entry
	Secrets  map[string]string
	Evidence *EvidenceStore
	// ToolRunner is injectable for tests; nil uses ExecToolRunner.
	ToolRunner ToolRunner
	// StoreHandler, HTTPHandler, and TCPHandler are installed by Tasks 5/6.
	// Nil falls back to the process-wide registration hooks below.
	StoreHandler StoreHandler
	HTTPHandler  HTTPHandler
	TCPHandler   TCPHandler
	// Logf receives redacted host-side diagnostics; nil uses log.Printf.
	Logf func(format string, args ...any)
	// Caps are test overrides; zero means the package defaults.
	MaxResultBytes   int
	MaxLogBytes      int
	MaxFailBytes     int
	MaxEvidenceBytes int
}

// Broker is the capability broker for one guest invocation: it exposes the
// declared imports, enforces per-call entry ∩ host checks, captures redacted
// output, and owns the invocation's TCP handles. Call Close at teardown.
type Broker struct {
	profile *Profile
	entry   Entry

	secrets  map[string]string
	evidence *EvidenceStore

	toolRunner   ToolRunner
	storeHandler StoreHandler
	httpHandler  HTTPHandler
	tcpHandler   TCPHandler
	logf         func(format string, args ...any)

	maxResultBytes   int
	maxLogBytes      int
	maxFailBytes     int
	maxEvidenceBytes int

	mu           sync.Mutex
	logs         []string
	fail         string
	result       []byte
	evidenceRefs []EvidenceRef
	redactions   []string
	tcpConns     map[int32]TCPConn
	tcpBytes     int
	nextHandle   int32
}

// NewBroker builds an invocation-scoped broker. A nil profile is default deny.
func NewBroker(opts BrokerOptions) *Broker {
	profile := opts.Profile
	if profile == nil {
		profile = &Profile{}
	}
	b := &Broker{
		profile:          profile,
		entry:            opts.Entry,
		secrets:          cloneStringMap(opts.Secrets),
		evidence:         opts.Evidence,
		toolRunner:       opts.ToolRunner,
		storeHandler:     opts.StoreHandler,
		httpHandler:      opts.HTTPHandler,
		tcpHandler:       opts.TCPHandler,
		logf:             opts.Logf,
		maxResultBytes:   opts.MaxResultBytes,
		maxLogBytes:      opts.MaxLogBytes,
		maxFailBytes:     opts.MaxFailBytes,
		maxEvidenceBytes: opts.MaxEvidenceBytes,
		tcpConns:         make(map[int32]TCPConn),
		nextHandle:       1,
	}
	if b.logf == nil {
		b.logf = log.Printf
	}
	if b.maxResultBytes <= 0 {
		b.maxResultBytes = MaxResultBytes
	}
	if b.maxLogBytes <= 0 {
		b.maxLogBytes = MaxLogBytes
	}
	if b.maxFailBytes <= 0 {
		b.maxFailBytes = MaxFailBytes
	}
	if b.maxEvidenceBytes <= 0 {
		b.maxEvidenceBytes = MaxEvidenceBytes
	}
	b.redactions = b.inScopeSecretValues()
	// Longest first so overlapping secret values redact completely.
	sort.Slice(b.redactions, func(i, j int) bool { return len(b.redactions[i]) > len(b.redactions[j]) })
	return b
}

// Profile returns the host profile attached to this broker.
func (b *Broker) Profile() *Profile { return b.profile }

// Capture returns a copy of the redacted invocation output.
func (b *Broker) Capture() Capture {
	b.mu.Lock()
	defer b.mu.Unlock()
	return Capture{
		Logs:     append([]string(nil), b.logs...),
		Fail:     b.fail,
		Result:   append([]byte(nil), b.result...),
		Evidence: append([]EvidenceRef(nil), b.evidenceRefs...),
	}
}

// Close closes every open TCP handle. The broker is invocation-scoped.
func (b *Broker) Close() {
	b.mu.Lock()
	conns := b.tcpConns
	b.tcpConns = make(map[int32]TCPConn)
	b.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// allowed applies the per-call check: the current entry must declare the
// capability and the host profile must grant it to the entry's pack
// (ADR-0010 §4/§5). Legacy profiles without per-pack policy stay host-wide.
func (b *Broker) allowed(c packmanifest.Capability) bool {
	if !b.granted(c) {
		metrics.Inc("relando_agent_broker_denials_total")
		return false
	}
	for _, entryCap := range b.entry.Capabilities {
		if entryCap == c {
			return true
		}
	}
	metrics.Inc("relando_agent_broker_denials_total")
	return false
}

// granted resolves the host grant for the current entry. Native host
// operations (empty PackRef, e.g. invoke_tool) use the host-wide grant; guest
// entries use their pack scope when per-pack policy is configured.
func (b *Broker) granted(c packmanifest.Capability) bool {
	if b.profile == nil {
		return false
	}
	if b.packID() == "" {
		return b.profile.Grants(c)
	}
	return b.profile.GrantsForPack(b.packID(), c)
}

func (b *Broker) fsRoots() map[string]string {
	if b.profile == nil {
		return nil
	}
	if b.packID() == "" {
		return b.profile.FS.Roots
	}
	return b.profile.FSRootsForPack(b.packID())
}

func (b *Broker) toolPolicies() map[string]ToolPolicy {
	if b.profile == nil {
		return nil
	}
	if b.packID() == "" {
		return b.profile.Tools
	}
	return b.profile.ToolsForPack(b.packID())
}

func (b *Broker) storePolicies() map[string]StorePolicy {
	if b.profile == nil {
		return nil
	}
	if b.packID() == "" {
		return b.profile.Stores
	}
	return b.profile.StoresForPack(b.packID())
}

func (b *Broker) httpPolicy() HTTPPolicy {
	if b.profile == nil {
		return HTTPPolicy{}
	}
	if b.packID() == "" {
		return b.profile.Net.HTTP
	}
	return b.profile.HTTPForPack(b.packID())
}

func (b *Broker) tcpPolicy() TCPPolicy {
	if b.profile == nil {
		return TCPPolicy{}
	}
	if b.packID() == "" {
		return b.profile.Net.TCP
	}
	return b.profile.TCPForPack(b.packID())
}

// packID returns the pack id from Entry.PackRef ("ext.pack@rev"), or "" for
// native host operations such as invoke_tool.
func (b *Broker) packID() string {
	ref := strings.TrimSpace(b.entry.PackRef)
	if at := strings.LastIndex(ref, "@"); at > 0 {
		return ref[:at]
	}
	return ref
}

func (b *Broker) label() string {
	if b.entry.ID != "" {
		return b.entry.ID
	}
	if b.entry.Op != "" {
		return b.entry.Op
	}
	return "entry"
}

// redact replaces in-scope secret values with Redacted.
func (b *Broker) redact(s string) string {
	for _, value := range b.redactions {
		if value != "" {
			s = strings.ReplaceAll(s, value, Redacted)
		}
	}
	return s
}

func (b *Broker) redactBytes(raw []byte) []byte {
	return []byte(b.redact(string(raw)))
}

// logError logs a redacted host-side diagnostic for a failed import call.
func (b *Broker) logError(op string, err error) {
	b.logf("wasm broker %s: %s: %s", b.label(), op, b.redact(err.Error()))
}

// NewHostModule instantiates the env host module for one guest. Mandatory
// imports (log/fail/result) are always provided; each declared capability is
// provided even when ungranted (a deny stub returning -3). An import that is
// not declared here is absent, so instantiation fails closed.
func (b *Broker) NewHostModule(ctx context.Context, rt wazero.Runtime, declared []packmanifest.Capability) (api.Module, error) {
	if rt == nil {
		return nil, fmt.Errorf("capability broker: nil wazero runtime (fail-closed)")
	}
	builder := rt.NewHostModuleBuilder("env")
	builder = builder.NewFunctionBuilder().WithFunc(b.hostLog).Export("log")
	builder = builder.NewFunctionBuilder().WithFunc(b.hostFail).Export("fail")
	builder = builder.NewFunctionBuilder().WithFunc(b.hostResult).Export("result")

	seen := make(map[packmanifest.Capability]struct{}, len(declared))
	for _, capability := range declared {
		if _, ok := packmanifest.ParseCapability(string(capability)); !ok {
			return nil, fmt.Errorf("capability broker: unknown import capability %q (fail-closed)", capability)
		}
		if _, dup := seen[capability]; dup {
			continue
		}
		seen[capability] = struct{}{}
		switch capability {
		case packmanifest.CapFSRead:
			builder = builder.NewFunctionBuilder().WithFunc(b.hostFSRead).Export("fs_read")
		case packmanifest.CapFSWriteScoped:
			builder = builder.NewFunctionBuilder().WithFunc(b.hostFSWrite).Export("fs_write")
		case packmanifest.CapToolRun:
			builder = builder.NewFunctionBuilder().WithFunc(b.hostToolRun).Export("tool_run")
		case packmanifest.CapResolveSecret:
			builder = builder.NewFunctionBuilder().WithFunc(b.hostSecretGet).Export("secret_get")
		case packmanifest.CapEmitEvidence:
			builder = builder.NewFunctionBuilder().WithFunc(b.hostEvidenceEmit).Export("evidence_emit")
		case packmanifest.CapStoreExec:
			builder = builder.NewFunctionBuilder().WithFunc(b.hostStoreExec).Export("store_exec")
		case packmanifest.CapNetHTTP:
			builder = builder.NewFunctionBuilder().WithFunc(b.hostHTTPRequest).Export("http_request")
		case packmanifest.CapNetTCP:
			builder = builder.NewFunctionBuilder().WithFunc(b.hostTCPConnect).Export("tcp_connect")
			builder = builder.NewFunctionBuilder().WithFunc(b.hostTCPRead).Export("tcp_read")
			builder = builder.NewFunctionBuilder().WithFunc(b.hostTCPWrite).Export("tcp_write")
			builder = builder.NewFunctionBuilder().WithFunc(b.hostTCPClose).Export("tcp_close")
		default:
			return nil, fmt.Errorf("capability broker: unsupported import capability %q (fail-closed)", capability)
		}
	}
	mod, err := builder.Instantiate(ctx)
	if err != nil {
		return nil, fmt.Errorf("capability broker: host env: %w", err)
	}
	return mod, nil
}

// StatusForError maps a broker error to a guest ABI status code.
func StatusForError(err error) int32 {
	switch {
	case err == nil:
		return StatusOK
	case errors.Is(err, ErrDenied):
		return StatusDenied
	case errors.Is(err, ErrNotFound):
		return StatusNotFound
	case errors.Is(err, ErrLimit):
		return StatusLimitExceeded
	case errors.Is(err, ErrUnavailable):
		return StatusUnavailable
	case errors.Is(err, ErrInvalid):
		return StatusInvalidArgument
	default:
		return StatusIOError
	}
}

// --- mandatory imports ---

func (b *Broker) hostLog(_ context.Context, m api.Module, ptr, size uint32) {
	line := b.redact(readGuestString(m, ptr, size, b.maxLogBytes))
	b.mu.Lock()
	b.logs = append(b.logs, line)
	b.mu.Unlock()
	b.logf("wasm broker %s: %s", b.label(), line)
}

func (b *Broker) hostFail(_ context.Context, m api.Module, ptr, size uint32) {
	line := b.redact(readGuestString(m, ptr, size, b.maxFailBytes))
	b.mu.Lock()
	b.fail = line
	b.mu.Unlock()
}

func (b *Broker) hostResult(_ context.Context, m api.Module, ptr, size uint32) int32 {
	if int64(size) > int64(b.maxResultBytes) {
		b.logf("wasm broker %s: env.result %d bytes exceeds cap %d", b.label(), size, b.maxResultBytes)
		return StatusLimitExceeded
	}
	raw, ok := readGuestBytes(m, ptr, size, uint32(b.maxResultBytes))
	if !ok || len(raw) == 0 || !json.Valid(raw) {
		return StatusInvalidArgument
	}
	return b.SetResult(raw)
}

// --- fs imports ---

func (b *Broker) hostFSRead(_ context.Context, m api.Module, rootPtr, rootLen, pathPtr, pathLen, bufPtr, bufLen uint32) int32 {
	if !b.allowed(packmanifest.CapFSRead) {
		return StatusDenied
	}
	root, ok := readGuestArg(m, rootPtr, rootLen)
	if !ok {
		return StatusInvalidArgument
	}
	rel, ok := readGuestArg(m, pathPtr, pathLen)
	if !ok {
		return StatusInvalidArgument
	}
	data, status := b.doFSRead(root, rel)
	if status != StatusOK {
		return status
	}
	return writeGuestBuffer(m, bufPtr, bufLen, data)
}

func (b *Broker) hostFSWrite(_ context.Context, m api.Module, rootPtr, rootLen, pathPtr, pathLen, dataPtr, dataLen uint32) int32 {
	if !b.allowed(packmanifest.CapFSWriteScoped) {
		return StatusDenied
	}
	root, ok := readGuestArg(m, rootPtr, rootLen)
	if !ok {
		return StatusInvalidArgument
	}
	rel, ok := readGuestArg(m, pathPtr, pathLen)
	if !ok {
		return StatusInvalidArgument
	}
	data, status := readPayload(m, dataPtr, dataLen, MaxFSWriteBytes)
	if status != StatusOK {
		return status
	}
	return b.doFSWrite(root, rel, data)
}

// --- tool import ---

func (b *Broker) hostToolRun(ctx context.Context, m api.Module, toolPtr, toolLen, argsPtr, argsLen, outPtr, outLen uint32) int32 {
	if !b.allowed(packmanifest.CapToolRun) {
		return StatusDenied
	}
	tool, ok := readGuestArg(m, toolPtr, toolLen)
	if !ok {
		return StatusInvalidArgument
	}
	rawArgs, status := readPayload(m, argsPtr, argsLen, MaxToolArgsBytes)
	if status != StatusOK {
		return status
	}
	stdout, status := b.doToolRun(ctx, tool, rawArgs)
	if status != StatusOK {
		return status
	}
	return writeGuestBuffer(m, outPtr, outLen, stdout)
}

// --- secret import ---

func (b *Broker) hostSecretGet(_ context.Context, m api.Module, namePtr, nameLen, bufPtr, bufLen uint32) int32 {
	if !b.allowed(packmanifest.CapResolveSecret) {
		return StatusDenied
	}
	name, ok := readGuestArg(m, namePtr, nameLen)
	if !ok {
		return StatusInvalidArgument
	}
	value, status := b.doSecretGet(name)
	if status != StatusOK {
		return status
	}
	return writeGuestBuffer(m, bufPtr, bufLen, value)
}

// --- evidence import ---

func (b *Broker) hostEvidenceEmit(_ context.Context, m api.Module, kindPtr, kindLen, dataPtr, dataLen uint32) int32 {
	if !b.allowed(packmanifest.CapEmitEvidence) {
		return StatusDenied
	}
	kind, ok := readGuestArg(m, kindPtr, kindLen)
	if !ok {
		return StatusInvalidArgument
	}
	data, status := readPayload(m, dataPtr, dataLen, uint32(b.maxEvidenceBytes))
	if status != StatusOK {
		return status
	}
	return b.doEvidenceEmit(kind, data)
}

// --- store import (implementation registered by Task 5) ---

// StoreStatement is one parameterized statement in an env.store_exec request.
type StoreStatement struct {
	SQL    string `json:"sql"`
	Params []any  `json:"params,omitempty"`
}

// StoreRequest is the env.store_exec request JSON (ADR-0010 §4).
type StoreRequest struct {
	Statements []StoreStatement `json:"statements"`
	Tx         bool             `json:"tx,omitempty"`
}

// StoreResult is the env.store_exec response JSON (ADR-0010 §4).
type StoreResult struct {
	RowsAffected int64    `json:"rowsAffected"`
	Columns      []string `json:"columns,omitempty"`
	Rows         [][]any  `json:"rows,omitempty"`
}

// StoreHandler executes store requests under a named host store policy. Task 5
// implements it (capability/store) and installs it through BrokerOptions or
// RegisterStoreHandler. The broker resolves policy.DSNSecret from the host
// secret store and passes the DSN; the guest never sees it.
type StoreHandler interface {
	Exec(ctx context.Context, profile string, policy StorePolicy, dsn string, req StoreRequest) (StoreResult, error)
}

func (b *Broker) hostStoreExec(ctx context.Context, m api.Module, profilePtr, profileLen, reqPtr, reqLen, respPtr, respLen uint32) int32 {
	if !b.allowed(packmanifest.CapStoreExec) {
		return StatusDenied
	}
	metrics.Inc("relando_agent_store_exec_total")
	profileName, ok := readGuestArg(m, profilePtr, profileLen)
	if !ok {
		return StatusInvalidArgument
	}
	policy, status := b.storePolicyFor(profileName)
	if status != StatusOK {
		return status
	}
	rawReq, status := readPayload(m, reqPtr, reqLen, MaxStoreRequestBytes)
	if status != StatusOK {
		return status
	}
	resp, status := b.doStoreExec(ctx, profileName, policy, rawReq)
	if status != StatusOK {
		return status
	}
	return writeGuestBuffer(m, respPtr, respLen, resp)
}

// --- HTTP import (implementation registered by Task 5) ---

// HTTPRequest is the env.http_request request JSON (ADR-0010 §4).
type HTTPRequest struct {
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyBase64 string            `json:"bodyBase64,omitempty"`
}

// HTTPResponse is the env.http_request response JSON (ADR-0010 §4).
type HTTPResponse struct {
	Status     int               `json:"status"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyBase64 string            `json:"bodyBase64,omitempty"`
}

// HTTPHandler performs policy-checked HTTP requests. Task 5 implements it
// (capability/net) and installs it through BrokerOptions or
// RegisterHTTPHandler.
type HTTPHandler interface {
	Do(ctx context.Context, policy HTTPPolicy, req HTTPRequest) (HTTPResponse, error)
}

func (b *Broker) hostHTTPRequest(ctx context.Context, m api.Module, reqPtr, reqLen, respPtr, respLen uint32) int32 {
	if !b.allowed(packmanifest.CapNetHTTP) {
		return StatusDenied
	}
	metrics.Inc("relando_agent_http_requests_total")
	rawReq, status := readPayload(m, reqPtr, reqLen, MaxHTTPRequestBytes)
	if status != StatusOK {
		return status
	}
	resp, status := b.doHTTPRequest(ctx, rawReq)
	if status != StatusOK {
		return status
	}
	return writeGuestBuffer(m, respPtr, respLen, resp)
}

// --- raw TCP imports (implementation registered by Task 6) ---

// TCPConn is one policy-checked raw TCP connection.
type TCPConn interface {
	Read(ctx context.Context, buf []byte) (int, error)
	Write(ctx context.Context, data []byte) (int, error)
	Close() error
}

// TCPHandler dials allowlisted host:port destinations. Task 6 implements it
// (capability/net) and installs it through BrokerOptions or
// RegisterTCPHandler.
type TCPHandler interface {
	Connect(ctx context.Context, policy TCPPolicy, host string, port int, tls bool) (TCPConn, error)
}

func (b *Broker) hostTCPConnect(ctx context.Context, m api.Module, hostPtr, hostLen, port, tls, handlePtr uint32) int32 {
	if !b.allowed(packmanifest.CapNetTCP) {
		return StatusDenied
	}
	metrics.Inc("relando_agent_tcp_connects_total")
	host, ok := readGuestArg(m, hostPtr, hostLen)
	if !ok {
		return StatusInvalidArgument
	}
	if port < 1 || port > 65535 {
		return StatusInvalidArgument
	}
	handle, status := b.doTCPConnect(ctx, host, int(port), tls != 0)
	if status != StatusOK {
		return status
	}
	mem := m.Memory()
	if mem == nil || !mem.WriteUint32Le(handlePtr, uint32(handle)) {
		b.mu.Lock()
		conn, ok := b.tcpConns[handle]
		delete(b.tcpConns, handle)
		b.mu.Unlock()
		if ok {
			_ = conn.Close()
		}
		return StatusInvalidArgument
	}
	return StatusOK
}

func (b *Broker) hostTCPRead(ctx context.Context, m api.Module, handle, bufPtr, bufLen uint32) int32 {
	if !b.allowed(packmanifest.CapNetTCP) {
		return StatusDenied
	}
	if bufLen == 0 {
		return 0
	}
	data, status := b.doTCPRead(ctx, int32(handle), int(bufLen))
	if status < 0 {
		return status
	}
	if len(data) > 0 {
		mem := m.Memory()
		if mem == nil || !mem.Write(bufPtr, data) {
			return StatusInvalidArgument
		}
	}
	return status
}

func (b *Broker) hostTCPWrite(ctx context.Context, m api.Module, handle, dataPtr, dataLen uint32) int32 {
	if !b.allowed(packmanifest.CapNetTCP) {
		return StatusDenied
	}
	data, status := readPayload(m, dataPtr, dataLen, uint32(b.tcpPolicy().MaxBytes))
	if status != StatusOK {
		return status
	}
	return b.doTCPWrite(ctx, int32(handle), data)
}

func (b *Broker) hostTCPClose(_ context.Context, _ api.Module, handle uint32) int32 {
	if !b.allowed(packmanifest.CapNetTCP) {
		return StatusDenied
	}
	return b.doTCPClose(int32(handle))
}

func tcpAllowed(policy TCPPolicy, host string, port int, tls bool) bool {
	for _, entry := range policy.Allow {
		if strings.EqualFold(entry.Host, host) && entry.Port == port && entry.TLS == tls {
			return true
		}
	}
	return false
}

// --- handler registration hooks (Tasks 5/6) ---

var (
	hookMu              sync.RWMutex
	defaultStoreHandler StoreHandler
	defaultHTTPHandler  HTTPHandler
	defaultTCPHandler   TCPHandler
)

// RegisterStoreHandler installs the process-wide store implementation used by
// brokers that do not set BrokerOptions.StoreHandler (Task 5).
func RegisterStoreHandler(handler StoreHandler) {
	hookMu.Lock()
	defer hookMu.Unlock()
	defaultStoreHandler = handler
}

// RegisterHTTPHandler installs the process-wide net_http implementation used
// by brokers that do not set BrokerOptions.HTTPHandler (Task 5).
func RegisterHTTPHandler(handler HTTPHandler) {
	hookMu.Lock()
	defer hookMu.Unlock()
	defaultHTTPHandler = handler
}

// RegisterTCPHandler installs the process-wide net_tcp implementation used by
// brokers that do not set BrokerOptions.TCPHandler (Task 6).
func RegisterTCPHandler(handler TCPHandler) {
	hookMu.Lock()
	defer hookMu.Unlock()
	defaultTCPHandler = handler
}

func (b *Broker) resolveStoreHandler() StoreHandler {
	if b.storeHandler != nil {
		return b.storeHandler
	}
	hookMu.RLock()
	defer hookMu.RUnlock()
	return defaultStoreHandler
}

func (b *Broker) resolveHTTPHandler() HTTPHandler {
	if b.httpHandler != nil {
		return b.httpHandler
	}
	hookMu.RLock()
	defer hookMu.RUnlock()
	return defaultHTTPHandler
}

func (b *Broker) resolveTCPHandler() TCPHandler {
	if b.tcpHandler != nil {
		return b.tcpHandler
	}
	hookMu.RLock()
	defer hookMu.RUnlock()
	return defaultTCPHandler
}

// --- guest memory helpers ---

// readGuestString reads at most limit bytes and truncates longer payloads.
func readGuestString(m api.Module, ptr, size uint32, limit int) string {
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

// readGuestArg reads a bounded import string; oversized or unreadable values
// fail closed instead of being truncated.
func readGuestArg(m api.Module, ptr, size uint32) (string, bool) {
	raw, ok := readGuestBytes(m, ptr, size, MaxImportStringBytes)
	if !ok {
		return "", false
	}
	return string(raw), true
}

// readGuestBytes reads an exact payload with a hard cap.
func readGuestBytes(m api.Module, ptr, size, limit uint32) ([]byte, bool) {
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

// readPayload distinguishes an oversized payload (-6) from an unreadable
// pointer (-1) so guests get actionable status codes.
func readPayload(m api.Module, ptr, size, limit uint32) ([]byte, int32) {
	if limit > 0 && size > limit {
		return nil, StatusLimitExceeded
	}
	raw, ok := readGuestBytes(m, ptr, size, limit)
	if !ok {
		return nil, StatusInvalidArgument
	}
	return raw, StatusOK
}

// writeGuestBuffer implements the two-call protocol: buf=0,len=0 returns the
// required size; a too-small buffer returns -2; otherwise the payload is
// written and its length returned.
func writeGuestBuffer(m api.Module, ptr, size uint32, data []byte) int32 {
	if ptr == 0 && size == 0 {
		return int32(len(data))
	}
	if uint64(size) < uint64(len(data)) {
		return StatusBufferTooSmall
	}
	if len(data) == 0 {
		return StatusOK
	}
	if ptr == 0 || m == nil || m.Memory() == nil {
		return StatusInvalidArgument
	}
	if !m.Memory().Write(ptr, data) {
		return StatusInvalidArgument
	}
	return int32(len(data))
}

func decodeStrict(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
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

func cloneStringMap(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
