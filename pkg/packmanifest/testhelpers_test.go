package packmanifest

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"os"
	"testing"
)

func minimalWasm() []byte {
	return append([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}, make([]byte, 8)...)
}

func validManifest() *Manifest {
	return &Manifest{
		APIVersion:   APIVersion,
		ID:           "ext.acme.dbmodel",
		Rev:          3,
		Capabilities: []string{"fs_read", "store_exec", "resolve_secret"},
		Modules: []Module{
			{Path: "handlers/shared.wasm", Imports: []string{"fs_read", "store_exec", "resolve_secret"}},
		},
		Handlers: []Handler{
			{
				ID:           "store-publish-declarative-model",
				Op:           "store_publish",
				Match:        map[string]string{"packageFormat": "declarative_model"},
				Module:       "handlers/shared.wasm",
				Export:       "handle_store_publish",
				Capabilities: []string{"store_exec", "resolve_secret"},
				Secrets:      []string{"dbCred"},
			},
			{
				ID:           "lint-model",
				Op:           "ext.acme.dbmodel:lint_model",
				Module:       "handlers/shared.wasm",
				Export:       "handle_lint",
				Capabilities: []string{"fs_read"},
			},
		},
		Ops: []OpEntry{
			{
				ID:           "ext.acme.dbmodel:lint_model",
				Module:       "handlers/shared.wasm",
				Export:       "handle_lint",
				Capabilities: []string{"fs_read"},
			},
		},
		Executors: []ExecutorEntry{
			{ID: "ext.acme.dbmodel:engine", Module: "engines/engine.json"},
		},
	}
}

func cloneManifest(t *testing.T, m *Manifest) *Manifest {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	var out Manifest
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	return &out
}

type zipEntry struct {
	name string
	data []byte
	mode os.FileMode
}

func writeZip(t testing.TB, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Store}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		writer, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatalf("create zip entry %q: %v", entry.name, err)
		}
		if _, err := writer.Write(entry.data); err != nil {
			t.Fatalf("write zip entry %q: %v", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func validBundleEntries(t testing.TB) []zipEntry {
	t.Helper()
	raw, err := json.Marshal(validManifest())
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return []zipEntry{
		{name: ManifestPath, data: raw},
		{name: "handlers/shared.wasm", data: minimalWasm()},
		{name: "engines/engine.json", data: []byte(`{"format":"manifest","statements":[{"op":"log"}]}`)},
		{name: "README.md", data: []byte("inert")},
	}
}

func validBundle(t testing.TB) []byte {
	t.Helper()
	return writeZip(t, validBundleEntries(t))
}

// rawZipEntry describes one entry written with zip.Writer.CreateRaw so tests
// can declare a size that does not match the compressed bytes (zip bombs).
type rawZipEntry struct {
	name         string
	data         []byte // real bytes compressed into the entry
	declaredSize uint64 // uncompressed size written into the header
	method       uint16
	mode         os.FileMode
	// compressed overrides the generated stream. A non-deflate payload proves
	// the parser rejected the entry before attempting decompression.
	compressed []byte
}

func deflateTestData(t testing.TB, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.BestSpeed)
	if err != nil {
		t.Fatalf("flate writer: %v", err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatalf("flate write: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("flate close: %v", err)
	}
	return buf.Bytes()
}

// writeRawZip writes entries with CreateRaw/FileHeader. Each entry's declared
// uncompressed size is independent from the bytes actually written, which is
// exactly the zip-bomb shape ParseBundle must reject before reading.
func writeRawZip(t testing.TB, entries []rawZipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, entry := range entries {
		method := entry.method
		if method == 0 {
			method = zip.Deflate
		}
		compressed := entry.compressed
		if compressed == nil {
			compressed = deflateTestData(t, entry.data)
			if method == zip.Store {
				compressed = entry.data
			}
		}
		header := &zip.FileHeader{
			Name:               entry.name,
			Method:             method,
			CRC32:              crc32.ChecksumIEEE(entry.data),
			CompressedSize64:   uint64(len(compressed)),
			UncompressedSize64: entry.declaredSize,
		}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		writer, err := zw.CreateRaw(header)
		if err != nil {
			t.Fatalf("create raw zip entry %q: %v", entry.name, err)
		}
		if _, err := writer.Write(compressed); err != nil {
			t.Fatalf("write raw zip entry %q: %v", entry.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close raw zip: %v", err)
	}
	return buf.Bytes()
}

func rawManifestEntry(t testing.TB) rawZipEntry {
	t.Helper()
	raw, err := json.Marshal(validManifest())
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return rawZipEntry{name: ManifestPath, data: raw, declaredSize: uint64(len(raw))}
}

func sha256HexTest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
