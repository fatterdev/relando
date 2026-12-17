package packruntime_test

import (
	"context"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

type fakeBundleLoader struct {
	bundle *packmanifest.Bundle
	err    error
	loads  int
}

func (f *fakeBundleLoader) Load(_ context.Context, _ string, _ int) (*packmanifest.Bundle, error) {
	f.loads++
	return f.bundle, f.err
}

func indexForBundle(t *testing.T, bundle *packmanifest.Bundle, hash string) *packruntime.Index {
	t.Helper()
	provides := packruntime.ProvidesFromManifest(bundle.Manifest)
	return mustIndex(t, []engineclient.EnabledPack{{
		ID:          bundle.Manifest.ID,
		Rev:         bundle.Manifest.Rev,
		ContentHash: hash,
		Provides:    &provides,
	}})
}

func TestPreflightSuccess(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	loader := newTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, "archive")
	bundle, err := loader.Load(context.Background(), "ext.demo.pack", 1)
	if err != nil {
		t.Fatal(err)
	}
	index := indexForBundle(t, bundle, hash)
	prog := execasset.Program{Statements: []execasset.Statement{
		{Op: "log", Params: map[string]any{"message": "before"}},
		{Op: "store_publish", Params: map[string]any{"package": "pkg"}},
	}}
	err = packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{
		BaseParams: map[string]any{"packageFormat": "declarative_model"},
		Index:      index,
		Checker:    allow(packmanifest.CapStoreExec),
		Loader:     loader,
	})
	if err != nil {
		t.Fatalf("preflight failed: %v", err)
	}
}

func TestPreflightNativeOnlyNeedsNoRuntime(t *testing.T) {
	prog := execasset.Program{Statements: []execasset.Statement{{Op: "log"}, {Op: "verify_digest"}}}
	if err := packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{}); err != nil {
		t.Fatalf("native-only preflight must be a no-op: %v", err)
	}
}

func TestPreflightMissingHandlerOnLaterStatementFailsClosed(t *testing.T) {
	index := mustIndex(t, nil)
	stop := false
	prog := execasset.Program{
		StopOnError: &stop,
		Statements: []execasset.Statement{
			{Op: "log"},
			{Op: "emit_evidence"},
			{Op: "store_publish", Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"}},
		},
	}
	err := packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{
		Index:   index,
		Checker: allow(),
		Loader:  &fakeBundleLoader{},
	})
	if err == nil {
		t.Fatal("expected preflight failure")
	}
	if !strings.Contains(err.Error(), "statement[2]") || !strings.Contains(err.Error(), "no handler registered") {
		t.Fatalf("preflight must fail on statement 2 regardless of stopOnError, got %v", err)
	}
}

func TestPreflightMissingExport(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "handle_missing")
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
	err = packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{
		Index:   index,
		Checker: allow(packmanifest.CapStoreExec),
		Loader:  loader,
	})
	if err == nil || !strings.Contains(err.Error(), `missing required export "handle_missing"`) {
		t.Fatalf("expected missing export failure, got %v", err)
	}
}

func TestPreflightCompileError(t *testing.T) {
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
	err = packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{
		Index:   index,
		Checker: allow(packmanifest.CapStoreExec),
		Loader:  loader,
	})
	if err == nil || !strings.Contains(err.Error(), "compile module") {
		t.Fatalf("expected compile failure, got %v", err)
	}
}

func TestPreflightCapabilitySubsetViolation(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           "ext.demo.pack",
		Rev:          1,
		Capabilities: []string{"store_exec"},
		Modules:      []packmanifest.Module{{Path: "handlers/h.wasm", Imports: []string{}}},
		Handlers: []packmanifest.Handler{{
			ID:           "h",
			Op:           "store_publish",
			Module:       "handlers/h.wasm",
			Capabilities: []string{"store_exec"},
		}},
	}
	bundle := &packmanifest.Bundle{
		Manifest: manifest,
		Files:    map[string][]byte{"handlers/h.wasm": wasmFixture(t, "apply_ok.wasm")},
	}
	index := indexForBundle(t, bundle, "")
	prog := execasset.Program{Statements: []execasset.Statement{{
		Op:     "store_publish",
		Params: map[string]any{"package": "pkg"},
	}}}
	err := packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{
		BaseParams: map[string]any{"packageFormat": "declarative_model"},
		Index:      index,
		Checker:    allow(packmanifest.CapStoreExec),
		Loader:     &fakeBundleLoader{bundle: bundle},
	})
	if err == nil || !strings.Contains(err.Error(), "is not in module") {
		t.Fatalf("expected capability subset failure, got %v", err)
	}
}

func TestPreflightProvidesCapabilitiesDisagree(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           "ext.demo.pack",
		Rev:          1,
		Capabilities: []string{"store_exec"},
		Handlers: []packmanifest.Handler{{
			ID:           "h",
			Op:           "store_publish",
			Module:       "handlers/h.wasm",
			Capabilities: []string{"store_exec"},
		}},
	}
	bundle := &packmanifest.Bundle{
		Manifest: manifest,
		Files:    map[string][]byte{"handlers/h.wasm": wasmFixture(t, "apply_ok.wasm")},
	}
	index := mustIndex(t, []engineclient.EnabledPack{{
		ID: "ext.demo.pack", Rev: 1,
		Provides: &engineclient.PackProvides{
			Handlers: []engineclient.HandlerDecl{{
				ID: "h", Op: "store_publish", Match: map[string]string{},
			}},
			Ops:       []engineclient.OpDecl{},
			Executors: []engineclient.ExecutorDecl{},
		},
	}})
	prog := execasset.Program{Statements: []execasset.Statement{{
		Op:     "store_publish",
		Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
	}}}
	err := packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{
		Index:   index,
		Checker: allow(),
		Loader:  &fakeBundleLoader{bundle: bundle},
	})
	if err == nil || !strings.Contains(err.Error(), "disagree with manifest capabilities") {
		t.Fatalf("expected provides/manifest capability disagreement, got %v", err)
	}
}

func TestPreflightExtensionOp(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           "ext.a.pack",
		Rev:          1,
		Capabilities: []string{"fs_read"},
		Modules:      []packmanifest.Module{{Path: "handlers/h.wasm", Imports: []string{"fs_read"}}},
		Ops: []packmanifest.OpEntry{{
			ID:           "ext.a.pack:lint",
			Module:       "handlers/h.wasm",
			Capabilities: []string{"fs_read"},
		}},
		Handlers: []packmanifest.Handler{{
			ID:           "lint",
			Op:           "ext.a.pack:lint",
			Module:       "handlers/h.wasm",
			Capabilities: []string{"fs_read"},
		}},
	}
	bundle := &packmanifest.Bundle{
		Manifest: manifest,
		Files:    map[string][]byte{"handlers/h.wasm": wasmFixture(t, "apply_ok.wasm")},
	}
	index := indexForBundle(t, bundle, "")
	prog := execasset.Program{Statements: []execasset.Statement{{Op: "ext.a.pack:lint"}}}
	if err := packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{
		Index:   index,
		Checker: allow(packmanifest.CapFSRead),
		Loader:  &fakeBundleLoader{bundle: bundle},
	}); err != nil {
		t.Fatalf("ext op preflight failed: %v", err)
	}

	err := packruntime.PreflightProgram(context.Background(), prog, packruntime.PreflightOptions{
		Index:   index,
		Checker: allow(),
		Loader:  &fakeBundleLoader{bundle: bundle},
	})
	if err == nil || !strings.Contains(err.Error(), `capability "fs_read"`) {
		t.Fatalf("expected ext op capability failure, got %v", err)
	}
}
