package packmanifest

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// Bundle is a parsed and validated pack bundle.
type Bundle struct {
	Manifest Manifest
	Hash     string            // bundle content hash (sha256 hex)
	Files    map[string][]byte // manifest and referenced modules
	// SignatureKeyID is set by the Agent loader only after a verified
	// signature (AGENT_PACK_TRUST). It is provenance, not a trust decision.
	SignatureKeyID string
}

// ParseBundle parses a ZIP bundle, validates the manifest, and loads every
// referenced module. wantID/wantRev pin the manifest to the registry row when
// non-empty/non-zero. The returned Files map holds the manifest and referenced
// modules only; unreferenced entries are inert but still count toward limits.
func ParseBundle(data []byte, wantID string, wantRev int) (*Bundle, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("pack bundle: empty archive (fail-closed)")
	}
	if len(data) > MaxBundleBytes {
		return nil, fmt.Errorf("pack bundle: %d bytes exceeds cap %d (fail-closed)", len(data), MaxBundleBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("pack bundle: open zip: %w", err)
	}
	if len(zr.File) > MaxBundleEntries {
		return nil, fmt.Errorf("pack bundle: %d entries exceeds cap %d (fail-closed)", len(zr.File), MaxBundleEntries)
	}

	seen := make(map[string]struct{}, len(zr.File))
	byName := make(map[string]*zip.File, len(zr.File))
	var manifestFile *zip.File
	var declaredTotal uint64
	for _, f := range zr.File {
		name := f.Name
		isDir := strings.HasSuffix(name, "/")
		checkName := name
		if isDir {
			checkName = strings.TrimSuffix(name, "/")
		}
		if err := validateBundlePath(checkName); err != nil {
			return nil, fmt.Errorf("pack bundle entry %q: %w", name, err)
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("pack bundle: duplicate entry %q (fail-closed)", name)
		}
		seen[name] = struct{}{}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("pack bundle entry %q: symlink not permitted (fail-closed)", name)
		}
		if isDir {
			continue
		}
		if f.UncompressedSize64 > MaxBundleBytes {
			return nil, fmt.Errorf("pack bundle entry %q: declared size %d exceeds cap %d (fail-closed)", name, f.UncompressedSize64, MaxBundleBytes)
		}
		if declaredTotal > MaxBundleBytes-f.UncompressedSize64 {
			return nil, fmt.Errorf("pack bundle: declared uncompressed total exceeds %d bytes (fail-closed)", MaxBundleBytes)
		}
		declaredTotal += f.UncompressedSize64
		byName[name] = f
		if name == ManifestPath {
			if f.UncompressedSize64 > MaxManifestBytes {
				return nil, fmt.Errorf("pack bundle: manifest declared size %d exceeds cap %d (fail-closed)", f.UncompressedSize64, MaxManifestBytes)
			}
			manifestFile = f
		}
	}
	if manifestFile == nil {
		return nil, fmt.Errorf("pack bundle: missing %s at bundle root (fail-closed)", ManifestPath)
	}

	manifestBytes, err := readZipEntry(manifestFile, MaxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("pack bundle: manifest: %w", err)
	}
	manifest, err := DecodeManifest(manifestBytes)
	if err != nil {
		return nil, err
	}
	if err := Validate(manifest); err != nil {
		return nil, err
	}
	if wantID != "" && manifest.ID != wantID {
		return nil, fmt.Errorf("pack bundle: manifest id %q does not match registry id %q (fail-closed)", manifest.ID, wantID)
	}
	if wantRev > 0 && manifest.Rev != wantRev {
		return nil, fmt.Errorf("pack bundle: manifest rev %d does not match registry rev %d (fail-closed)", manifest.Rev, wantRev)
	}

	files := map[string][]byte{ManifestPath: manifestBytes}
	for _, modulePath := range referencedModules(manifest) {
		f := byName[modulePath]
		if f == nil {
			return nil, fmt.Errorf("pack bundle %s: referenced module %q not found (fail-closed)", manifest.ID, modulePath)
		}
		if f.UncompressedSize64 > MaxModuleBytes {
			return nil, fmt.Errorf("pack bundle %s: module %q declared size %d exceeds cap %d (fail-closed)", manifest.ID, modulePath, f.UncompressedSize64, MaxModuleBytes)
		}
		moduleBytes, err := readZipEntry(f, MaxModuleBytes)
		if err != nil {
			return nil, fmt.Errorf("pack bundle %s: module %q: %w", manifest.ID, modulePath, err)
		}
		if err := validateModuleBytes(modulePath, moduleBytes); err != nil {
			return nil, fmt.Errorf("pack bundle %s: module %q: %w", manifest.ID, modulePath, err)
		}
		files[modulePath] = moduleBytes
	}

	sum := sha256.Sum256(data)
	return &Bundle{
		Manifest: *manifest,
		Hash:     hex.EncodeToString(sum[:]),
		Files:    files,
	}, nil
}

// Module returns a defensive copy of a referenced module's bytes.
func (b *Bundle) Module(modulePath string) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("pack bundle: nil bundle (fail-closed)")
	}
	data, ok := b.Files[modulePath]
	if !ok {
		return nil, fmt.Errorf("pack bundle %s: module %q not found (fail-closed)", b.Manifest.ID, modulePath)
	}
	return append([]byte(nil), data...), nil
}

func referencedModules(m *Manifest) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(modulePath string) {
		if modulePath == "" {
			return
		}
		if _, ok := seen[modulePath]; ok {
			return
		}
		seen[modulePath] = struct{}{}
		out = append(out, modulePath)
	}
	for _, h := range m.Handlers {
		add(h.Module)
	}
	for _, entry := range m.Ops {
		add(entry.Module)
	}
	for _, entry := range m.Executors {
		add(entry.Module)
	}
	return out
}

func readZipEntry(f *zip.File, max int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%d bytes exceeds cap %d (fail-closed)", len(data), max)
	}
	if uint64(len(data)) != f.UncompressedSize64 {
		return nil, fmt.Errorf("declared size %d disagrees with actual %d (fail-closed)", f.UncompressedSize64, len(data))
	}
	return data, nil
}

func validateModuleBytes(modulePath string, data []byte) error {
	if strings.HasSuffix(modulePath, ".json") {
		return validateStatementBatch(data)
	}
	if len(data) < 16 {
		return fmt.Errorf("wasm module is %d bytes, minimum 16 (fail-closed)", len(data))
	}
	if string(data[:4]) != "\x00asm" {
		return fmt.Errorf("missing wasm magic (fail-closed)")
	}
	if len(data) > MaxModuleBytes {
		return fmt.Errorf("wasm module %d bytes exceeds cap %d (fail-closed)", len(data), MaxModuleBytes)
	}
	return nil
}

type statementBatchDoc struct {
	Format     string `json:"format"`
	Statements []struct {
		Op string `json:"op"`
	} `json:"statements"`
}

func validateStatementBatch(data []byte) error {
	var doc statementBatchDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("statement_batch: %w", err)
	}
	if doc.Format != "" && doc.Format != "manifest" {
		return fmt.Errorf("statement_batch: unsupported format %q (expected manifest)", doc.Format)
	}
	if len(doc.Statements) == 0 {
		return fmt.Errorf("statement_batch has no statements (fail-closed)")
	}
	for i, st := range doc.Statements {
		if strings.TrimSpace(st.Op) == "" {
			return fmt.Errorf("statement_batch statement[%d]: empty op (fail-closed)", i)
		}
	}
	return nil
}
