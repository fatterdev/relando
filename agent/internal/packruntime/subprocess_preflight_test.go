package packruntime_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

type fakeModulePreflight struct {
	calls   int
	hash    string
	entry   string
	imports []packmanifest.Capability
	err     error
}

func (f *fakeModulePreflight) PreflightModule(_ context.Context, _ []byte, moduleHash, entrypoint string, imports []packmanifest.Capability, requireOSLimits bool) error {
	f.calls++
	f.hash = moduleHash
	f.entry = entrypoint
	f.imports = imports
	return f.err
}

// TestPreflightRoutesToChildHost proves subprocess routing: when
// ChildPreflight returns a preflight implementation, the Agent process never
// compiles the module (a module that fails in-process compilation is accepted
// by the child stub), and the child receives the structural context (hash,
// entrypoint, module imports).
func TestPreflightRoutesToChildHost(t *testing.T) {
	manifest := handlerManifest("apply")
	manifest.Modules = []packmanifest.Module{{Path: "handlers/bad.wasm", Imports: []string{"store_exec"}}}
	manifest.Handlers[0].Module = "handlers/bad.wasm"
	bad := append([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00},
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	bundleBytes, hash := buildBundle(t, manifest, map[string][]byte{"handlers/bad.wasm": bad})
	loader := newTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, "archive")
	bundle, err := loader.Load(context.Background(), "ext.demo.pack", 1)
	if err != nil {
		t.Fatal(err)
	}
	index := indexForBundle(t, bundle, hash)
	prog := execasset.Program{Statements: []execasset.Statement{{
		Op:     "store_publish",
		Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
	}}}

	child := &fakeModulePreflight{}
	opts := packruntime.PreflightOptions{
		Index:   index,
		Checker: allow(packmanifest.CapStoreExec),
		Loader:  loader,
		ChildPreflight: func(handler packruntime.HandlerRef, imports []packmanifest.Capability) (packruntime.ModulePreflight, error) {
			if !containsCapability(imports, packmanifest.CapStoreExec) {
				t.Fatalf("child routing must receive the module imports, got %v", imports)
			}
			return child, nil
		},
	}
	if err := packruntime.PreflightProgram(context.Background(), prog, opts); err != nil {
		t.Fatalf("child-routed preflight must not compile in the Agent process: %v", err)
	}
	if child.calls != 1 {
		t.Fatalf("child preflight calls = %d, want 1", child.calls)
	}
	wantModuleHash := sha256.Sum256(bad)
	if child.hash != hex.EncodeToString(wantModuleHash[:]) {
		t.Fatalf("child preflight hash = %q, want the module sha256 %q (not the bundle hash %q)",
			child.hash, hex.EncodeToString(wantModuleHash[:]), hash)
	}
	if child.entry != "apply" {
		t.Fatalf("child preflight entrypoint = %q, want apply", child.entry)
	}

	// Without the child route the same program fails in-process compilation.
	opts.ChildPreflight = nil
	if err := packruntime.PreflightProgram(context.Background(), prog, opts); err == nil || !strings.Contains(err.Error(), "compile") {
		t.Fatalf("expected in-process compile failure, got %v", err)
	}

	// A routing error fails closed before any compile.
	wantErr := fmt.Errorf("no handler host path (fail-closed)")
	opts.ChildPreflight = func(packruntime.HandlerRef, []packmanifest.Capability) (packruntime.ModulePreflight, error) {
		return nil, wantErr
	}
	if err := packruntime.PreflightProgram(context.Background(), prog, opts); err == nil || !strings.Contains(err.Error(), wantErr.Error()) {
		t.Fatalf("expected routing error, got %v", err)
	}

	// A child preflight failure propagates as a preflight failure.
	opts.ChildPreflight = func(packruntime.HandlerRef, []packmanifest.Capability) (packruntime.ModulePreflight, error) {
		return &fakeModulePreflight{err: fmt.Errorf("module contract: missing required export (fail-closed)")}, nil
	}
	if err := packruntime.PreflightProgram(context.Background(), prog, opts); err == nil || !strings.Contains(err.Error(), "module contract") {
		t.Fatalf("expected child preflight failure, got %v", err)
	}
}

func containsCapability(caps []packmanifest.Capability, want packmanifest.Capability) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}
