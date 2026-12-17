// Package execasset loads and interprets executor assets (ADR-0007).
package execasset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "embed"
)

//go:embed embed/statement_batch_v1.json
var embeddedStatementBatchV1 []byte

//go:embed embed/demo_wasm_v1.wasm
var embeddedDemoWasmV1 []byte

// Fetcher downloads executor metadata and content-addressed blobs from the Engine.
type Fetcher interface {
	GetExecutor(ctx context.Context, id string, rev int) (ExecutorMeta, error)
	GetArtifactBytes(ctx context.Context, contentHash string) ([]byte, error)
}

// ExecutorMeta is the control-plane registry row for an executor asset.
type ExecutorMeta struct {
	ID          string
	Rev         int
	ContentHash string
	Format      string
}

// Asset is resolved executor bytes ready for interpretation.
type Asset struct {
	ID          string
	Rev         int
	ContentHash string
	Format      string
	Bytes       []byte
	Source      string // embed | cache | fetch
}

// Loader resolves executorRef via embed → local cache → Engine fetch (hybrid load).
type Loader struct {
	CacheDir        string
	Fetch           Fetcher             // optional; required when asset is not embedded/cached
	EnforcePackGate bool                // when true, ext.* executor IDs require membership in EnabledPacks
	EnabledPacks    map[string]struct{} // enabled extension pack IDs
	ExpectedHashes  map[string]string   // optional authoritative hashes ("id@rev" or "id" -> sha256)
}

// Resolve loads executor id@rev, verifying content hash and extension pack gates.
func (l *Loader) Resolve(ctx context.Context, id string, rev int) (Asset, error) {
	if id == "" {
		return Asset{}, fmt.Errorf("executor id required")
	}
	if rev < 0 {
		return Asset{}, fmt.Errorf("executor rev must be >= 0")
	}
	if strings.HasPrefix(id, "ext.") && l.EnforcePackGate {
		packID := id
		if idx := strings.Index(packID, ":"); idx > 0 {
			packID = packID[:idx]
		}
		if l.EnabledPacks == nil {
			return Asset{}, fmt.Errorf("extension executor %s@%d blocked: no packs enabled (fail-closed)", id, rev)
		}
		if _, ok := l.EnabledPacks[packID]; !ok {
			return Asset{}, fmt.Errorf("extension executor %s@%d blocked: pack %q not enabled (fail-closed)", id, rev, packID)
		}
	}

	if a, ok := l.tryEmbed(id, rev); ok {
		return a, nil
	}

	var meta ExecutorMeta
	var haveMeta bool
	if a, ok := l.tryCache(id, rev); ok {
		if want := l.expectedHash(id, rev); want != "" {
			if strings.EqualFold(a.ContentHash, want) {
				return a, nil
			}
		} else if l.Fetch == nil {
			return a, nil
		} else {
			m, err := l.Fetch.GetExecutor(ctx, id, rev)
			if err == nil && m.ContentHash != "" {
				if strings.EqualFold(a.ContentHash, m.ContentHash) {
					return a, nil
				}
				meta = m
				haveMeta = true
			}
		}
	}

	if l.Fetch == nil {
		return Asset{}, fmt.Errorf("executor %s@%d not embedded/cached and no Engine fetcher configured", id, rev)
	}
	if !haveMeta {
		var err error
		meta, err = l.Fetch.GetExecutor(ctx, id, rev)
		if err != nil {
			return Asset{}, fmt.Errorf("executor registry %s@%d: %w", id, rev, err)
		}
	}
	if meta.ContentHash == "" {
		return Asset{}, fmt.Errorf("executor %s@%d missing contentHash", id, rev)
	}
	if want := l.expectedHash(id, rev); want != "" && !strings.EqualFold(meta.ContentHash, want) {
		return Asset{}, fmt.Errorf("executor %s@%d registry hash %s disagrees with pin hash %s (fail-closed)", id, rev, meta.ContentHash, want)
	}
	data, err := l.Fetch.GetArtifactBytes(ctx, meta.ContentHash)
	if err != nil {
		return Asset{}, fmt.Errorf("fetch executor blob %s: %w", meta.ContentHash, err)
	}
	got := sha256Hex(data)
	if !strings.EqualFold(got, meta.ContentHash) {
		return Asset{}, fmt.Errorf("executor hash mismatch: got %s want %s", got, meta.ContentHash)
	}
	format := meta.Format
	if format == "" {
		format = detectFormat(data)
	}
	_ = l.writeCache(id, rev, meta.ContentHash, data)
	return Asset{
		ID: id, Rev: rev, ContentHash: meta.ContentHash, Format: format,
		Bytes: data, Source: "fetch",
	}, nil
}

func (l *Loader) expectedHash(id string, rev int) string {
	if len(l.ExpectedHashes) == 0 {
		return ""
	}
	if h := l.ExpectedHashes[fmt.Sprintf("%s@%d", id, rev)]; h != "" {
		return h
	}
	return l.ExpectedHashes[id]
}

func (l *Loader) tryEmbed(id string, rev int) (Asset, bool) {
	if id == "exec.statement_batch" && rev == 1 {
		data := embeddedStatementBatchV1
		return Asset{
			ID: id, Rev: rev, ContentHash: sha256Hex(data), Format: "manifest",
			Bytes: append([]byte(nil), data...), Source: "embed",
		}, true
	}
	if id == "exec.demo.wasm" && rev == 1 {
		data := embeddedDemoWasmV1
		return Asset{
			ID: id, Rev: rev, ContentHash: sha256Hex(data), Format: "wasm",
			Bytes: append([]byte(nil), data...), Source: "embed",
		}, true
	}
	return Asset{}, false
}

func (l *Loader) tryCache(id string, rev int) (Asset, bool) {
	if l.CacheDir == "" {
		return Asset{}, false
	}
	metaPath := filepath.Join(l.CacheDir, cacheKey(id, rev)+".meta.json")
	binPath := filepath.Join(l.CacheDir, cacheKey(id, rev)+".bin")
	mb, err := os.ReadFile(metaPath)
	if err != nil {
		return Asset{}, false
	}
	var meta struct {
		ContentHash string `json:"contentHash"`
		Format      string `json:"format"`
	}
	if err := json.Unmarshal(mb, &meta); err != nil || meta.ContentHash == "" {
		return Asset{}, false
	}
	data, err := os.ReadFile(binPath)
	if err != nil {
		return Asset{}, false
	}
	got := sha256Hex(data)
	if !strings.EqualFold(got, meta.ContentHash) {
		return Asset{}, false
	}
	format := meta.Format
	if detected := detectFormat(data); detected == "archive" {
		// A ZIP bundle cached by an older Agent may carry a stale manifest
		// label; ZIP magic is authoritative for pack bundles.
		format = detected
	} else if format == "" {
		format = detected
	}
	return Asset{
		ID: id, Rev: rev, ContentHash: meta.ContentHash, Format: format,
		Bytes: data, Source: "cache",
	}, true
}

func (l *Loader) writeCache(id string, rev int, hash string, data []byte) error {
	if l.CacheDir == "" {
		return nil
	}
	if err := os.MkdirAll(l.CacheDir, 0o755); err != nil {
		return err
	}
	meta, _ := json.Marshal(map[string]string{"contentHash": hash, "format": detectFormat(data)})
	key := cacheKey(id, rev)
	if err := os.WriteFile(filepath.Join(l.CacheDir, key+".meta.json"), meta, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(l.CacheDir, key+".bin"), data, 0o644)
}

func cacheKey(id string, rev int) string {
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, id)
	return fmt.Sprintf("%s_r%d", safe, rev)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func detectFormat(data []byte) string {
	if len(data) >= 4 && string(data[:4]) == "\x00asm" {
		return "wasm"
	}
	// Pack bundles (ADR-0010 §1) are ZIP archives. Detect them explicitly so
	// cached bundles reload as archive instead of falling through to manifest.
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04 {
		return "archive"
	}
	var head struct {
		Format string `json:"format"`
	}
	if json.Unmarshal(data, &head) == nil && head.Format != "" {
		return head.Format
	}
	return "manifest"
}

// EmbeddedStatementBatchV1Hash returns the sha256 of the embedded default manifest.
func EmbeddedStatementBatchV1Hash() string {
	return sha256Hex(embeddedStatementBatchV1)
}
