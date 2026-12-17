// Package wasmrun is the in-process WASM executor runtime (ADR-0007
// Runtime v1, ADR-0010 pack handlers). Guests honor ABI v1: exported memory,
// alloc(size) ptr, and a named entrypoint (default apply) with the
// (params_ptr, params_len) -> status signature (0 = ok).
//
// Legacy whole-executor WASM exposes only the mandatory env.log and env.fail
// imports and receives the merged three-level JSON params. Handler and bundle
// engine invocations use Invoke with a capability.Broker, which provides the
// module's declared imports plus the mandatory env.log/env.fail/env.result
// surface.
package wasmrun

import (
	"context"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// EnvTimeout bounds one guest apply call; empty means DefaultTimeout and an
// invalid value fails closed.
const EnvTimeout = "AGENT_EXECUTOR_WASM_TIMEOUT"

// EnvCompileCache enables the process-wide in-memory compilation cache
// (AGENT_WASM_COMPILE_CACHE=1). The cache shares compiled code only; every
// invocation still gets a fresh runtime and module instance.
const EnvCompileCache = "AGENT_WASM_COMPILE_CACHE"

var (
	compileCacheMu sync.Mutex
	compileCache   wazero.CompilationCache
)

// DefaultTimeout bounds a guest apply call when EnvTimeout is unset.
const DefaultTimeout = 10 * time.Minute

// MaxParamsBytes caps the merged params JSON handed to a guest (fail-closed).
const MaxParamsBytes = 1 << 20

// MaxMemoryPages caps linear memory per guest runtime to 256 pages (16 MiB).
const MaxMemoryPages = 256

// DefaultEntrypoint is the guest export invoked when Invocation.Entrypoint is
// empty.
const DefaultEntrypoint = "apply"

// maxMessageBytes caps a single env.log/env.fail payload read from guest memory.
const maxMessageBytes = 4 << 10

// Invocation describes one handler or bundle engine invocation.
type Invocation struct {
	ExecID     string
	ExecRev    int
	Entrypoint string                    // manifest export; default "apply"
	Code       []byte                    // wasm module bytes
	Params     []byte                    // ABI v1 payload envelope JSON
	Imports    []packmanifest.Capability // declared module capability imports
	Broker     *capability.Broker        // nil means legacy mandatory-only imports
	Timeout    time.Duration             // 0 means EnvTimeout/default
	// RequireOSLimits fails the subprocess route closed when the platform
	// cannot apply the full high-risk sandbox (Linux user/mount/net namespaces
	// + minimal chroot + seccomp + cgroup v2; Windows AppContainer + job
	// object). The in-process runner ignores it.
	RequireOSLimits bool
}

// Outcome is the captured, redacted result of one invocation. Status is the
// guest entrypoint status (negative values are ABI error codes).
type Outcome struct {
	Status int32
	Result []byte
	Logs   []string
	Fail   string
}

// Runner abstracts how one handler or bundle-engine invocation executes. The
// default is InProcess (fresh wazero runtime in the Agent process); the
// subprocess handler host implements the same contract out of process
// (ADR-0010 isolation review §5).
type Runner interface {
	Run(ctx context.Context, inv Invocation) (Outcome, error)
}

// InProcess runs invocations in the Agent process: the pre-isolation default.
type InProcess struct{}

// Run implements Runner.
func (InProcess) Run(ctx context.Context, inv Invocation) (Outcome, error) {
	return Invoke(ctx, inv)
}

// CheckModuleExports validates the guest ABI v1 contract of a compiled
// module: exported memory, alloc(i32)->i32, and the entrypoint(i32,i32)->i32.
// It is shared by the in-process preflight and the subprocess child preflight.
func CheckModuleExports(compiled wazero.CompiledModule, entry string) error {
	if _, ok := compiled.ExportedMemories()["memory"]; !ok {
		return fmt.Errorf("missing required export memory (fail-closed)")
	}
	functions := compiled.ExportedFunctions()
	alloc, ok := functions["alloc"]
	if !ok {
		return fmt.Errorf("missing required export alloc (fail-closed)")
	}
	if err := checkSignature("alloc", alloc, 1, 1); err != nil {
		return err
	}
	apply, ok := functions[entry]
	if !ok {
		return fmt.Errorf("missing required export %q (fail-closed)", entry)
	}
	return checkSignature(entry, apply, 2, 1)
}

func checkSignature(name string, function api.FunctionDefinition, params, results int) error {
	if len(function.ParamTypes()) != params || len(function.ResultTypes()) != results {
		return fmt.Errorf("export %q signature mismatch: want %d param(s)/%d result(s) (fail-closed)", name, params, results)
	}
	for _, valueType := range function.ParamTypes() {
		if valueType != api.ValueTypeI32 {
			return fmt.Errorf("export %q signature mismatch: params must be i32 (fail-closed)", name)
		}
	}
	for _, valueType := range function.ResultTypes() {
		if valueType != api.ValueTypeI32 {
			return fmt.Errorf("export %q signature mismatch: results must be i32 (fail-closed)", name)
		}
	}
	return nil
}

// HandlerExecutionEnabled reports whether AGENT_PACK_HANDLERS=1 is set.
func HandlerExecutionEnabled() bool {
	return os.Getenv(capability.EnvPackHandlers) == "1"
}

// RequireHandlerExecution fails closed unless handler execution is enabled.
func RequireHandlerExecution() error {
	if !HandlerExecutionEnabled() {
		return fmt.Errorf("pack handler execution disabled (set %s=1 to opt in; fail-closed)", capability.EnvPackHandlers)
	}
	return nil
}

// CompileCacheEnabled reports whether AGENT_WASM_COMPILE_CACHE=1 is set.
func CompileCacheEnabled() bool {
	return os.Getenv(EnvCompileCache) == "1"
}

// sharedCompilationCache returns the process-wide in-memory compilation cache,
// creating it lazily. The cache is safe for concurrent runtimes and stores
// only compiled code, never linear memory or module instances.
func sharedCompilationCache() wazero.CompilationCache {
	compileCacheMu.Lock()
	defer compileCacheMu.Unlock()
	if compileCache == nil {
		compileCache = wazero.NewCompilationCache()
	}
	return compileCache
}

// CloseCompilationCache closes and clears the shared cache. Call it at Agent
// shutdown after all invocations have finished. It is idempotent.
func CloseCompilationCache(ctx context.Context) error {
	compileCacheMu.Lock()
	cache := compileCache
	compileCache = nil
	compileCacheMu.Unlock()
	if cache == nil {
		return nil
	}
	return cache.Close(ctx)
}

// NewRuntimeConfig returns the runtime configuration used for guest
// invocations. The compilation cache is opt-in and in-memory only; the fresh
// runtime/instance boundary is unchanged.
func NewRuntimeConfig() wazero.RuntimeConfig {
	cfg := wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(MaxMemoryPages)
	if CompileCacheEnabled() {
		cfg = cfg.WithCompilationCache(sharedCompilationCache())
	}
	return cfg
}

// Run applies a legacy whole-executor wasm asset honoring ABI v1. A fresh
// isolated runtime and module instance serve every call with bounded linear
// memory; completion, cancellation, or timeout closes the runtime cleanly
// (deterministic runs, fail-closed errors). The AGENT_EXECUTOR_WASM gate is
// enforced by the caller's asset validation, not here.
func Run(ctx context.Context, execID string, execRev int, code, params []byte) error {
	_, err := Invoke(ctx, Invocation{
		ExecID:  execID,
		ExecRev: execRev,
		Code:    code,
		Params:  params,
	})
	return err
}

// InvokeHandler invokes a pack handler entrypoint behind the
// AGENT_PACK_HANDLERS feature gate.
func InvokeHandler(ctx context.Context, inv Invocation) (Outcome, error) {
	if err := RequireHandlerExecution(); err != nil {
		metrics.Inc("relando_agent_wasm_failures_total")
		return Outcome{}, err
	}
	return Invoke(ctx, inv)
}

// InvokeEngine invokes a bundle engine entrypoint behind the
// AGENT_PACK_HANDLERS feature gate. Legacy standalone wasm executors keep
// using Run and the AGENT_EXECUTOR_WASM gate.
func InvokeEngine(ctx context.Context, inv Invocation) (Outcome, error) {
	if err := RequireHandlerExecution(); err != nil {
		metrics.Inc("relando_agent_wasm_failures_total")
		return Outcome{}, err
	}
	return Invoke(ctx, inv)
}

// Invoke runs one wasm module and returns its captured outcome. It does not
// check the feature gate; callers use InvokeHandler/InvokeEngine for pack
// execution. Host panics are recovered and turned into fail-closed errors.
func Invoke(ctx context.Context, inv Invocation) (out Outcome, err error) {
	metrics.Inc("relando_agent_wasm_invocations_total")
	if CompileCacheEnabled() {
		metrics.SetGauge("relando_agent_compile_cache_enabled", 1)
	} else {
		metrics.SetGauge("relando_agent_compile_cache_enabled", 0)
	}
	defer func() {
		if r := recover(); r != nil {
			out = Outcome{}
			err = fmt.Errorf("wasm executor %s@%d: host panic: %v (fail-closed)", inv.ExecID, inv.ExecRev, r)
		}
		if err != nil {
			metrics.Inc("relando_agent_wasm_failures_total")
		}
	}()

	if len(inv.Code) < 4 || string(inv.Code[:4]) != "\x00asm" {
		return out, fmt.Errorf("wasm executor %s@%d: missing wasm magic (fail-closed)", inv.ExecID, inv.ExecRev)
	}
	if len(inv.Params) > MaxParamsBytes {
		return out, fmt.Errorf("wasm executor %s@%d: params JSON %d bytes exceeds cap %d (fail-closed)", inv.ExecID, inv.ExecRev, len(inv.Params), MaxParamsBytes)
	}
	if inv.Broker == nil && len(inv.Imports) > 0 {
		return out, fmt.Errorf("wasm executor %s@%d: capability imports require a broker (fail-closed)", inv.ExecID, inv.ExecRev)
	}
	timeout, err := ResolveTimeout(inv.Timeout)
	if err != nil {
		return out, fmt.Errorf("wasm executor %s@%d: %w", inv.ExecID, inv.ExecRev, err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rt := wazero.NewRuntimeWithConfig(ctx, NewRuntimeConfig())
	defer func() { _ = rt.Close(context.Background()) }()

	cm, err := rt.CompileModule(ctx, inv.Code)
	if err != nil {
		return out, fmt.Errorf("wasm executor %s@%d compile: %w", inv.ExecID, inv.ExecRev, err)
	}

	state := &runState{}
	var host api.Module
	if inv.Broker != nil {
		host, err = inv.Broker.NewHostModule(ctx, rt, inv.Imports)
	} else {
		host, err = newLegacyHostModule(ctx, rt, inv.ExecID, inv.ExecRev, state)
	}
	if err != nil {
		return out, fmt.Errorf("wasm executor %s@%d host env: %w", inv.ExecID, inv.ExecRev, err)
	}
	defer func() { _ = host.Close(context.Background()) }()
	if inv.Broker != nil {
		defer inv.Broker.Close()
	}

	guest, err := rt.InstantiateModule(ctx, cm, wazero.NewModuleConfig().WithStartFunctions())
	if err != nil {
		return out, fmt.Errorf("wasm executor %s@%d instantiate: %w", inv.ExecID, inv.ExecRev, err)
	}
	defer func() { _ = guest.Close(context.Background()) }()

	mem := guest.Memory()
	if mem == nil {
		return out, fmt.Errorf("wasm executor %s@%d: missing required export memory (fail-closed)", inv.ExecID, inv.ExecRev)
	}
	alloc := guest.ExportedFunction("alloc")
	if alloc == nil {
		return out, fmt.Errorf("wasm executor %s@%d: missing required export alloc (fail-closed)", inv.ExecID, inv.ExecRev)
	}
	entrypoint := inv.Entrypoint
	if entrypoint == "" {
		entrypoint = DefaultEntrypoint
	}
	apply := guest.ExportedFunction(entrypoint)
	if apply == nil {
		return out, fmt.Errorf("wasm executor %s@%d: missing required export %s (fail-closed)", inv.ExecID, inv.ExecRev, entrypoint)
	}

	res, err := alloc.Call(ctx, uint64(len(inv.Params)))
	if err != nil {
		return out, fmt.Errorf("wasm executor %s@%d alloc: %w", inv.ExecID, inv.ExecRev, err)
	}
	if len(res) != 1 {
		return out, fmt.Errorf("wasm executor %s@%d: alloc returned %d results (fail-closed)", inv.ExecID, inv.ExecRev, len(res))
	}
	ptr := uint32(res[0])
	if ptr == 0 {
		return out, fmt.Errorf("wasm executor %s@%d: alloc returned null (fail-closed)", inv.ExecID, inv.ExecRev)
	}
	if uint64(ptr)+uint64(len(inv.Params)) > uint64(mem.Size()) {
		return out, fmt.Errorf("wasm executor %s@%d: alloc region out of bounds (fail-closed)", inv.ExecID, inv.ExecRev)
	}
	if len(inv.Params) > 0 && !mem.Write(ptr, inv.Params) {
		return out, fmt.Errorf("wasm executor %s@%d: params write failed (fail-closed)", inv.ExecID, inv.ExecRev)
	}

	callOut, err := apply.Call(ctx, uint64(ptr), uint64(len(inv.Params)))
	if inv.Broker != nil {
		capture := inv.Broker.Capture()
		out.Result = capture.Result
		out.Logs = capture.Logs
		out.Fail = capture.Fail
	} else {
		out.Fail = state.fail
	}
	if err != nil {
		if ctx.Err() != nil {
			return out, fmt.Errorf("wasm executor %s@%d: %s canceled (%v)", inv.ExecID, inv.ExecRev, entrypoint, ctx.Err())
		}
		return out, fmt.Errorf("wasm executor %s@%d %s trap: %w", inv.ExecID, inv.ExecRev, entrypoint, err)
	}
	if len(callOut) != 1 {
		return out, fmt.Errorf("wasm executor %s@%d: %s returned %d results (fail-closed)", inv.ExecID, inv.ExecRev, entrypoint, len(callOut))
	}
	out.Status = int32(uint32(callOut[0]))
	if out.Status != 0 {
		if out.Fail != "" {
			return out, fmt.Errorf("wasm executor %s@%d %s failed status=%d: %s", inv.ExecID, inv.ExecRev, entrypoint, out.Status, out.Fail)
		}
		return out, fmt.Errorf("wasm executor %s@%d %s failed status=%d (no env.fail message)", inv.ExecID, inv.ExecRev, entrypoint, out.Status)
	}
	return out, nil
}

// ResolveTimeout resolves the guest timeout: an explicit override, then
// EnvTimeout, then DefaultTimeout. An invalid EnvTimeout fails closed.
func ResolveTimeout(override time.Duration) (time.Duration, error) {
	if override > 0 {
		return override, nil
	}
	raw := os.Getenv(EnvTimeout)
	if raw == "" {
		return DefaultTimeout, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid %s %q (fail-closed)", EnvTimeout, raw)
	}
	return d, nil
}

// newLegacyHostModule keeps the legacy whole-executor import surface
// byte-compatible: env.log and env.fail only.
func newLegacyHostModule(ctx context.Context, rt wazero.Runtime, execID string, execRev int, state *runState) (api.Module, error) {
	return rt.NewHostModuleBuilder("env").
		NewFunctionBuilder().
		WithFunc(func(_ context.Context, m api.Module, ptr, size uint32) {
			log.Printf("wasm executor %s@%d: %s", execID, execRev, readGuestString(m, ptr, size))
		}).Export("log").
		NewFunctionBuilder().
		WithFunc(func(_ context.Context, m api.Module, ptr, size uint32) {
			state.fail = readGuestString(m, ptr, size)
		}).Export("fail").
		Instantiate(ctx)
}

type runState struct{ fail string }

func readGuestString(m api.Module, ptr, size uint32) string {
	if size == 0 {
		return ""
	}
	if size > maxMessageBytes {
		size = maxMessageBytes
	}
	raw, ok := m.Memory().Read(ptr, size)
	if !ok {
		return ""
	}
	return string(raw)
}
