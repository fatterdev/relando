package packruntime_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

func wasmFixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "wasmrun", "testdata", name))
	if err != nil {
		t.Fatalf("read wasm fixture %s: %v", name, err)
	}
	return data
}

func hashHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildBundle(t testing.TB, manifest packmanifest.Manifest, files map[string][]byte) ([]byte, string) {
	t.Helper()
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name string, data []byte) {
		header := &zip.FileHeader{Name: name, Method: zip.Store}
		writer, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatalf("create zip entry %q: %v", name, err)
		}
		if _, err := writer.Write(data); err != nil {
			t.Fatalf("write zip entry %q: %v", name, err)
		}
	}
	write(packmanifest.ManifestPath, manifestBytes)
	for name, data := range files {
		write(name, data)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func handlerManifest(export string) packmanifest.Manifest {
	return packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           "ext.demo.pack",
		Rev:          1,
		Capabilities: []string{"store_exec"},
		Modules: []packmanifest.Module{
			{Path: "handlers/h.wasm", Imports: []string{"store_exec"}},
		},
		Handlers: []packmanifest.Handler{{
			ID:           "store-publish",
			Op:           "store_publish",
			Match:        map[string]string{"packageFormat": "declarative_model"},
			Module:       "handlers/h.wasm",
			Export:       export,
			Capabilities: []string{"store_exec"},
		}},
	}
}

func handlerBundle(t testing.TB, export string) ([]byte, string) {
	t.Helper()
	files := map[string][]byte{"handlers/h.wasm": wasmFixture(t, "apply_ok.wasm")}
	return buildBundle(t, handlerManifest(export), files)
}

type fakeFetcher struct {
	meta  execasset.ExecutorMeta
	blob  []byte
	calls int
}

func (f *fakeFetcher) GetExecutor(_ context.Context, _ string, _ int) (execasset.ExecutorMeta, error) {
	f.calls++
	return f.meta, nil
}

func (f *fakeFetcher) GetArtifactBytes(_ context.Context, _ string) ([]byte, error) {
	return f.blob, nil
}

func newTestLoader(t *testing.T, packID string, rev int, hash string, blob []byte, format string) *packruntime.Loader {
	t.Helper()
	fetch := &fakeFetcher{
		meta: execasset.ExecutorMeta{ID: packID, Rev: rev, ContentHash: hash, Format: format},
		blob: blob,
	}
	return packruntime.NewLoader(&execasset.Loader{
		CacheDir:        t.TempDir(),
		Fetch:           fetch,
		EnforcePackGate: true,
		EnabledPacks:    map[string]struct{}{packID: {}},
	})
}

type grantChecker struct {
	granted   map[packmanifest.Capability]bool
	overrides map[string]string
}

func (g grantChecker) Grants(capability packmanifest.Capability) bool {
	return g.granted[capability]
}

func (g grantChecker) Override(op string) string {
	return g.overrides[op]
}

func allow(capabilities ...packmanifest.Capability) grantChecker {
	granted := make(map[packmanifest.Capability]bool, len(capabilities))
	for _, capability := range capabilities {
		granted[capability] = true
	}
	return grantChecker{granted: granted}
}

func withOverride(op, ref string, checker grantChecker) grantChecker {
	if checker.overrides == nil {
		checker.overrides = map[string]string{}
	}
	checker.overrides[op] = ref
	return checker
}

func mustIndex(t *testing.T, packs []engineclient.EnabledPack) *packruntime.Index {
	t.Helper()
	index, err := packruntime.BuildIndex(context.Background(), packs, nil)
	if err != nil {
		t.Fatalf("build index: %v", err)
	}
	return index
}

func handlerDecl(id, op string, match map[string]string, capabilities ...string) engineclient.HandlerDecl {
	return engineclient.HandlerDecl{ID: id, Op: op, Match: match, Capabilities: capabilities}
}

func enabledPack(id string, rev int, handlers []engineclient.HandlerDecl, ops ...engineclient.OpDecl) engineclient.EnabledPack {
	return engineclient.EnabledPack{
		ID:  id,
		Rev: rev,
		Provides: &engineclient.PackProvides{
			Handlers:  handlers,
			Ops:       ops,
			Executors: []engineclient.ExecutorDecl{},
		},
	}
}

func opDecl(id string, capabilities ...string) engineclient.OpDecl {
	return engineclient.OpDecl{ID: id, Capabilities: capabilities}
}
