package packruntime_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

func TestLoaderCachesParsedBundleByHash(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	loader := newTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, "archive")
	first, err := loader.Load(context.Background(), "ext.demo.pack", 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := loader.Load(context.Background(), "ext.demo.pack", 1)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("expected parsed bundle to be cached by content hash")
	}
	if first.Hash != hash {
		t.Fatalf("bundle hash %s want %s", first.Hash, hash)
	}
}

func TestLoaderRejectsExecArchive(t *testing.T) {
	loader := packruntime.NewLoader(&execasset.Loader{})
	_, err := loader.Load(context.Background(), "exec.demo", 1)
	if err == nil || !strings.Contains(err.Error(), "exec.* archives are rejected") {
		t.Fatalf("expected exec.* archive rejection, got %v", err)
	}
}

func TestLoaderLegacyPackHasNoBundle(t *testing.T) {
	legacy := []byte(`{"format":"manifest","statements":[{"op":"log"}]}`)
	hash := hashHex(legacy)
	loader := newTestLoader(t, "ext.legacy.pack", 1, hash, legacy, "manifest")
	bundle, isBundle, err := loader.Resolve(context.Background(), "ext.legacy.pack", 1)
	if err != nil {
		t.Fatal(err)
	}
	if isBundle || bundle != nil {
		t.Fatalf("legacy pack must not parse as a bundle: %v", bundle)
	}
	_, err = loader.Load(context.Background(), "ext.legacy.pack", 1)
	if err == nil || !strings.Contains(err.Error(), "legacy manifest/wasm pack has no bundle") {
		t.Fatalf("expected legacy load rejection, got %v", err)
	}
}

func TestLoaderIdRevMismatch(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	loader := newTestLoader(t, "ext.other.pack", 1, hash, bundleBytes, "archive")
	_, err := loader.Load(context.Background(), "ext.other.pack", 1)
	if err == nil || !strings.Contains(err.Error(), "does not match registry id") {
		t.Fatalf("expected id mismatch rejection, got %v", err)
	}
}

func TestLoaderHashMismatch(t *testing.T) {
	bundleBytes, _ := handlerBundle(t, "")
	loader := newTestLoader(t, "ext.demo.pack", 1, "deadbeef", bundleBytes, "archive")
	_, err := loader.Load(context.Background(), "ext.demo.pack", 1)
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("expected hash mismatch rejection, got %v", err)
	}
}

func TestArchiveFormatDetectionAndCache(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	dir := t.TempDir()
	fetch := &fakeFetcher{
		meta: execasset.ExecutorMeta{ID: "ext.demo.pack", Rev: 1, ContentHash: hash, Format: ""},
		blob: bundleBytes,
	}
	first := &execasset.Loader{
		CacheDir:        dir,
		Fetch:           fetch,
		EnforcePackGate: true,
		EnabledPacks:    map[string]struct{}{"ext.demo.pack": {}},
	}
	asset, err := first.Resolve(context.Background(), "ext.demo.pack", 1)
	if err != nil {
		t.Fatal(err)
	}
	if asset.Format != "archive" {
		t.Fatalf("detectFormat must recognize ZIP magic, got %q", asset.Format)
	}

	cached := &execasset.Loader{CacheDir: dir}
	asset, err = cached.Resolve(context.Background(), "ext.demo.pack", 1)
	if err != nil {
		t.Fatal(err)
	}
	if asset.Source != "cache" || asset.Format != "archive" {
		t.Fatalf("cached bundle must reload as archive, got source=%s format=%s", asset.Source, asset.Format)
	}

	// A cache written by an older Agent may label a ZIP bundle as manifest.
	metaPath := filepath.Join(dir, "ext.demo.pack_r1.meta.json")
	stale := []byte(`{"contentHash":"` + hash + `","format":"manifest"}`)
	if err := os.WriteFile(metaPath, stale, 0o644); err != nil {
		t.Fatal(err)
	}
	asset, err = cached.Resolve(context.Background(), "ext.demo.pack", 1)
	if err != nil {
		t.Fatal(err)
	}
	if asset.Format != "archive" {
		t.Fatalf("stale cache label must not hide ZIP magic, got format=%s", asset.Format)
	}

	embedded := &execasset.Loader{}
	asset, err = embedded.Resolve(context.Background(), "exec.demo.wasm", 1)
	if err != nil || asset.Format != "wasm" {
		t.Fatalf("embedded wasm executor unchanged: %+v err=%v", asset, err)
	}
	asset, err = embedded.Resolve(context.Background(), "exec.statement_batch", 1)
	if err != nil || asset.Format != "manifest" {
		t.Fatalf("embedded statement_batch unchanged: %+v err=%v", asset, err)
	}
}

func engineManifest(module string) packmanifest.Manifest {
	entry := packmanifest.ExecutorEntry{ID: "ext.demo.pack:engine", Module: module}
	if !strings.HasSuffix(module, ".json") {
		entry.Capabilities = []string{"store_exec"}
	}
	return packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           "ext.demo.pack",
		Rev:          3,
		Capabilities: []string{"store_exec"},
		Executors:    []packmanifest.ExecutorEntry{entry},
	}
}

func TestResolveEngineAndEnvelope(t *testing.T) {
	files := map[string][]byte{"engines/engine.wasm": wasmFixture(t, "apply_ok.wasm")}
	bundleBytes, hash := buildBundle(t, engineManifest("engines/engine.wasm"), files)
	loader := newTestLoader(t, "ext.demo.pack", 3, hash, bundleBytes, "archive")
	bundle, err := loader.Load(context.Background(), "ext.demo.pack", 3)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := packruntime.ResolveEngine(bundle, "ext.demo.pack:engine")
	if err != nil {
		t.Fatal(err)
	}
	if engine.IsProgram || engine.Export != packmanifest.DefaultExport {
		t.Fatalf("unexpected engine: %+v", engine)
	}
	if len(engine.Capabilities) != 1 || engine.Capabilities[0] != packmanifest.CapStoreExec {
		t.Fatalf("engine capabilities: %v", engine.Capabilities)
	}

	payload, err := packruntime.BuildEngineEnvelope(bundle, engine,
		packruntime.EntryRef{ID: "app.db", Rev: 4, ContentHash: "entryhash"},
		map[string]any{"key": "value"},
		packruntime.HostInfo{OS: "windows", Arch: "amd64", AgentAPI: 1})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		ABI    int    `json:"abi"`
		Kind   string `json:"kind"`
		Engine struct {
			ID       string `json:"id"`
			PackID   string `json:"packId"`
			PackRev  int    `json:"packRev"`
			PackHash string `json:"packHash"`
		} `json:"engine"`
		Entry struct {
			ID          string `json:"id"`
			Rev         int    `json:"rev"`
			ContentHash string `json:"contentHash"`
		} `json:"entry"`
		Params map[string]any `json:"params"`
		Host   struct {
			OS       string `json:"os"`
			Arch     string `json:"arch"`
			AgentAPI int    `json:"agentApi"`
		} `json:"host"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.ABI != 1 || doc.Kind != "engine" {
		t.Fatalf("envelope header: %+v", doc)
	}
	if doc.Engine.ID != "ext.demo.pack:engine" || doc.Engine.PackID != "ext.demo.pack" ||
		doc.Engine.PackRev != 3 || doc.Engine.PackHash != hash {
		t.Fatalf("envelope engine: %+v", doc.Engine)
	}
	if doc.Entry.ID != "app.db" || doc.Entry.Rev != 4 || doc.Entry.ContentHash != "entryhash" {
		t.Fatalf("envelope entry: %+v", doc.Entry)
	}
	if doc.Params["key"] != "value" || doc.Host.OS != "windows" || doc.Host.Arch != "amd64" || doc.Host.AgentAPI != 1 {
		t.Fatalf("envelope params/host: %+v %+v", doc.Params, doc.Host)
	}

	if _, err := packruntime.ResolveEngine(bundle, "ext.demo.pack:missing"); err == nil ||
		!strings.Contains(err.Error(), "does not declare engine") {
		t.Fatalf("expected unknown engine rejection, got %v", err)
	}
}

func TestResolveEngineProgramHasNoWasmEnvelope(t *testing.T) {
	files := map[string][]byte{
		"engines/engine.json": []byte(`{"format":"manifest","statements":[{"op":"log"}]}`),
	}
	bundleBytes, hash := buildBundle(t, engineManifest("engines/engine.json"), files)
	loader := newTestLoader(t, "ext.demo.pack", 3, hash, bundleBytes, "archive")
	bundle, err := loader.Load(context.Background(), "ext.demo.pack", 3)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := packruntime.ResolveEngine(bundle, "ext.demo.pack:engine")
	if err != nil {
		t.Fatal(err)
	}
	if !engine.IsProgram {
		t.Fatal("expected statement_batch engine")
	}
	_, err = packruntime.BuildEngineEnvelope(bundle, engine, packruntime.EntryRef{}, nil, packruntime.HostInfo{})
	if err == nil || !strings.Contains(err.Error(), "do not use a wasm envelope") {
		t.Fatalf("expected program envelope rejection, got %v", err)
	}
}
