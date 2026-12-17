package packruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/opcatalog"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/tetratelabs/wazero"
)

// BundleLoader resolves a pinned pack bundle for preflight.
type BundleLoader interface {
	Load(ctx context.Context, id string, rev int) (*packmanifest.Bundle, error)
}

// ModulePreflight compiles and contract-checks one module outside the Agent
// process (subprocess handler host). When ChildPreflight routes a handler to
// it, the Agent keeps structural checks only (magic, size, manifest, hash)
// and does not compile untrusted modules itself (isolation review §5).
type ModulePreflight interface {
	PreflightModule(ctx context.Context, code []byte, moduleHash, entrypoint string, imports []packmanifest.Capability, requireOSLimits bool) error
}

// PreflightOptions carries the binding context for a program preflight.
type PreflightOptions struct {
	BaseParams map[string]any // step-level params merged below statement params
	Index      *Index
	Checker    GrantChecker
	Loader     BundleLoader
	// ChildPreflight returns the out-of-process preflight for one handler, or
	// nil to compile in the Agent process. A non-nil error fails the
	// preflight closed.
	ChildPreflight func(handler HandlerRef, imports []packmanifest.Capability) (ModulePreflight, error)
}

// PreflightProgram resolves every handler-backed/ext statement and verifies
// every required bundle module before statement 0 (ADR-0010 §7): modules are
// loaded, hashes verified, compiled with wazero, and their exports, imports,
// and per-entry capability subsets checked. Any failure aborts the program
// with no side effects, regardless of prog.StopOnError.
func PreflightProgram(ctx context.Context, prog execasset.Program, opts PreflightOptions) error {
	var rt wazero.Runtime
	defer func() {
		if rt != nil {
			_ = rt.Close(context.Background())
		}
	}()

	compiled := make(map[string]wazero.CompiledModule)
	verified := make(map[string]struct{})
	for i, statement := range prog.Statements {
		op := strings.TrimSpace(statement.Op)
		if op == "" {
			return fmt.Errorf("preflight statement[%d]: empty op (fail-closed)", i)
		}
		if !handlerOp(op) {
			continue
		}
		if opts.Index == nil {
			return fmt.Errorf("preflight statement[%d]: no handler index (fail-closed)", i)
		}
		if opts.Loader == nil {
			return fmt.Errorf("preflight statement[%d]: no bundle loader (fail-closed)", i)
		}
		merged := mergeParams(opts.BaseParams, statement.Params)
		handler, err := opts.Index.Resolve(op, merged, opts.Checker)
		if err != nil {
			return fmt.Errorf("preflight statement[%d]: %w", i, err)
		}
		key := handler.String()
		if _, done := verified[key]; done {
			continue
		}
		if rt == nil {
			rt = wazero.NewRuntimeWithConfig(ctx, wasmrun.NewRuntimeConfig())
		}
		if err := preflightHandler(ctx, rt, compiled, opts, handler); err != nil {
			return fmt.Errorf("preflight statement[%d] op %q handler %s: %w", i, op, handler, err)
		}
		verified[key] = struct{}{}
	}
	return nil
}

// highRiskCaps reports whether any capability list contains a high-risk
// capability. It mirrors the executor routing trigger without importing the
// handlerhost package.
func highRiskCaps(lists ...[]packmanifest.Capability) bool {
	for _, caps := range lists {
		for _, c := range caps {
			if packmanifest.IsHighRisk(c) {
				return true
			}
		}
	}
	return false
}

func handlerOp(op string) bool {
	if strings.HasPrefix(op, "ext.") {
		return true
	}
	core, ok := opcatalog.Lookup(op)
	return ok && core.Class == opcatalog.ClassHandlerBacked
}

func preflightHandler(ctx context.Context, rt wazero.Runtime, compiled map[string]wazero.CompiledModule, opts PreflightOptions, handler HandlerRef) error {
	loader := opts.Loader
	bundle, err := loader.Load(ctx, handler.PackID, handler.PackRev)
	if err != nil {
		return err
	}
	if handler.PackHash != "" && !strings.EqualFold(bundle.Hash, handler.PackHash) {
		return fmt.Errorf("bundle hash %s disagrees with provides pin %s (fail-closed)", bundle.Hash, handler.PackHash)
	}
	declared, ok := findHandler(bundle.Manifest, handler.HandlerID)
	if !ok {
		return fmt.Errorf("provides declares handler %s but the bundle manifest does not (fail-closed)", handler.HandlerID)
	}
	if declared.Op != handler.Op {
		return fmt.Errorf("provides op %q disagrees with manifest op %q (fail-closed)", handler.Op, declared.Op)
	}

	manifestCaps, err := parseCapabilities(bundle.Manifest.ID, declared.Capabilities)
	if err != nil {
		return err
	}
	if !sameCapabilitySet(manifestCaps, handler.Capabilities) {
		return fmt.Errorf("provides capabilities %v disagree with manifest capabilities %v (fail-closed)",
			capabilityNames(handler.Capabilities), capabilityNames(manifestCaps))
	}

	packCaps, err := parseCapabilities(bundle.Manifest.ID, bundle.Manifest.Capabilities)
	if err != nil {
		return err
	}
	packSet := capabilitySet(packCaps)
	for _, capability := range manifestCaps {
		if _, ok := packSet[capability]; !ok {
			return fmt.Errorf("capability %q is not declared at pack level (fail-closed)", capability)
		}
	}

	if strings.HasSuffix(declared.Module, ".json") {
		return fmt.Errorf("handler module %q must be wasm (fail-closed)", declared.Module)
	}
	imports, declaredModule, err := moduleImports(bundle.Manifest, declared.Module)
	if err != nil {
		return err
	}
	if declaredModule {
		for _, capability := range manifestCaps {
			if _, ok := imports[capability]; !ok {
				return fmt.Errorf("capability %q is not in module %q imports (fail-closed)", capability, declared.Module)
			}
		}
	}

	code, err := bundle.Module(declared.Module)
	if err != nil {
		return err
	}
	export := declared.Export
	if export == "" {
		export = packmanifest.DefaultExport
	}

	// Subprocess-routed handlers never compile in the Agent process: the
	// short-lived child performs compile, contract checks, and instantiation
	// (isolation review §5/§6). The routing trigger mirrors the invocation
	// route: entry capabilities union module imports.
	routingCaps := manifestCaps
	if declaredModule {
		routingCaps = sortedCapabilities(imports)
	}
	if opts.ChildPreflight != nil {
		child, err := opts.ChildPreflight(handler, routingCaps)
		if err != nil {
			return err
		}
		if child != nil {
			// The wire hash is the module SHA-256 (transport integrity for the
			// bytes the child receives), not the bundle content hash. The
			// bundle hash was already verified by the loader and the provides
			// pin above.
			sum := sha256.Sum256(code)
			requireOSLimits := highRiskCaps(handler.Capabilities, routingCaps) || !handler.PackSigned
			return child.PreflightModule(ctx, code, hex.EncodeToString(sum[:]), export, routingCaps, requireOSLimits)
		}
	}

	key := handler.PackRef() + "\x00" + declared.Module
	compiledModule := compiled[key]
	if compiledModule == nil {
		compiledModule, err = rt.CompileModule(ctx, code)
		if err != nil {
			return fmt.Errorf("compile module %q: %w", declared.Module, err)
		}
		compiled[key] = compiledModule
	}
	if err := wasmrun.CheckModuleExports(compiledModule, export); err != nil {
		return fmt.Errorf("module %q: %w", declared.Module, err)
	}
	return nil
}

// sortedCapabilities returns a capability set in stable order for
// deterministic routing decisions and wire messages.
func sortedCapabilities(set map[packmanifest.Capability]struct{}) []packmanifest.Capability {
	out := make([]packmanifest.Capability, 0, len(set))
	for capability := range set {
		out = append(out, capability)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func findHandler(manifest packmanifest.Manifest, id string) (packmanifest.Handler, bool) {
	for _, handler := range manifest.Handlers {
		if handler.ID == id {
			return handler, true
		}
	}
	return packmanifest.Handler{}, false
}

func moduleImports(manifest packmanifest.Manifest, modulePath string) (map[packmanifest.Capability]struct{}, bool, error) {
	for _, module := range manifest.Modules {
		if module.Path != modulePath {
			continue
		}
		imports, err := parseCapabilities(manifest.ID, module.Imports)
		if err != nil {
			return nil, true, err
		}
		return capabilitySet(imports), true, nil
	}
	return nil, false, nil
}

func sameCapabilitySet(a, b []packmanifest.Capability) bool {
	if len(a) != len(b) {
		return false
	}
	set := capabilitySet(a)
	for _, capability := range b {
		if _, ok := set[capability]; !ok {
			return false
		}
	}
	return true
}

func capabilitySet(capabilities []packmanifest.Capability) map[packmanifest.Capability]struct{} {
	set := make(map[packmanifest.Capability]struct{}, len(capabilities))
	for _, capability := range capabilities {
		set[capability] = struct{}{}
	}
	return set
}

func capabilityNames(capabilities []packmanifest.Capability) []string {
	out := make([]string, len(capabilities))
	for i, capability := range capabilities {
		out[i] = string(capability)
	}
	return out
}

func mergeParams(base, statement map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(statement))
	for key, value := range base {
		out[key] = value
	}
	for key, value := range statement {
		out[key] = value
	}
	return out
}
