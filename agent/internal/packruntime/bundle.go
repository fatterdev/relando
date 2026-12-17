// Package packruntime loads extension pack bundles and binds their declared
// handlers and engines to Relando ops (ADR-0010 §1, §3, §7). A bundle is a
// relando.ext/v1 ZIP stored as an ext.* executor asset with format: archive;
// the bundle content hash is the trust anchor.
package packruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"

	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/packsig"
)

// Loader resolves ext.* pack bundles through the executor asset loader and
// caches parsed manifests by bundle content hash (ADR-0010 §1, §8). Bytes,
// registry hash, and the pinned id/rev must agree before a bundle is used.
//
// When RequireSignature is set, archive bundles must also carry a signature
// registered from /due and verify against the host-local Trust store
// (ADR-0010 §10, F3). Legacy NewLoader behavior is unchanged.
type Loader struct {
	Assets *execasset.Loader
	// Trust is the host-local Ed25519 pack trust store (AGENT_PACK_TRUST).
	Trust packsig.TrustStore
	// RequireSignature makes archive bundles fail closed unless /due supplied a
	// signature for the pinned id/rev and it verifies against Trust.
	RequireSignature bool

	mu         sync.Mutex
	cache      map[string]*packmanifest.Bundle
	signatures map[string]packsig.Signature
}

// NewLoader wraps an executor asset loader. A nil Assets loader fails closed.
func NewLoader(assets *execasset.Loader) *Loader {
	return &Loader{
		Assets:     assets,
		cache:      map[string]*packmanifest.Bundle{},
		signatures: map[string]packsig.Signature{},
	}
}

// NewLoaderWithTrust wraps an executor asset loader with a host-local trust
// store. requireSignature makes archive bundles fail closed on a missing or
// invalid /due signature.
func NewLoaderWithTrust(assets *execasset.Loader, trust packsig.TrustStore, requireSignature bool) *Loader {
	loader := NewLoader(assets)
	loader.Trust = trust
	loader.RequireSignature = requireSignature
	return loader
}

// SetSignature registers the /due signature for one pinned pack rev. BuildIndex
// calls it for every enabled pack before any fallback inspection.
func (l *Loader) SetSignature(id string, rev int, sig packsig.Signature) {
	if l == nil {
		return
	}
	id = strings.TrimSpace(id)
	if rev <= 0 {
		rev = 1
	}
	l.mu.Lock()
	if l.signatures == nil {
		l.signatures = map[string]packsig.Signature{}
	}
	l.signatures[signatureKey(id, rev)] = sig
	l.mu.Unlock()
}

func (l *Loader) registeredSignature(id string, rev int) (packsig.Signature, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sig, ok := l.signatures[signatureKey(id, rev)]
	return sig, ok
}

func signatureKey(id string, rev int) string {
	return fmt.Sprintf("%s@%d", strings.TrimSpace(id), rev)
}

// Resolve fetches the pinned pack asset. Archive bundles return a parsed
// bundle; legacy manifest/wasm packs return (nil, false, nil) because they are
// whole executors and provide no handlers (ADR-0010 §1). Returned bundles are
// shared with the cache and must be treated as read-only.
func (l *Loader) Resolve(ctx context.Context, id string, rev int) (*packmanifest.Bundle, bool, error) {
	if l == nil || l.Assets == nil {
		return nil, false, fmt.Errorf("pack loader: no executor loader configured (fail-closed)")
	}
	id = strings.TrimSpace(id)
	if !strings.HasPrefix(id, "ext.") {
		return nil, false, fmt.Errorf("pack %s@%d: only ext.* pack bundles are supported; exec.* archives are rejected (fail-closed)", id, rev)
	}
	if rev <= 0 {
		rev = 1
	}
	// A signature-required host fails closed before fetching when /due did not
	// pin a signature. The cryptographic check happens after the bundle hash
	// check, so a signature never vouches for unverified bytes.
	var pinnedSig packsig.Signature
	if l.RequireSignature {
		metrics.Inc("relando_agent_pack_signature_checks_total")
		var ok bool
		pinnedSig, ok = l.registeredSignature(id, rev)
		if !ok {
			metrics.Inc("relando_agent_pack_signature_failures_total")
			return nil, false, fmt.Errorf("pack %s@%d: signature required by AGENT_PACK_TRUST but /due supplied none (fail-closed)", id, rev)
		}
	}
	asset, err := l.Assets.Resolve(ctx, id, rev)
	if err != nil {
		return nil, false, fmt.Errorf("pack %s@%d: %w", id, rev, err)
	}
	if asset.Format != "archive" {
		// Trust mode must not allow a control-plane downgrade: republishing an
		// ext.* pack as a legacy manifest/wasm asset has no signature surface.
		if l.RequireSignature {
			metrics.Inc("relando_agent_pack_signature_failures_total")
			return nil, false, fmt.Errorf("pack %s@%d: signature required by AGENT_PACK_TRUST but legacy format %q has no signature (fail-closed)", id, rev, asset.Format)
		}
		return nil, false, nil
	}
	if asset.ContentHash == "" {
		return nil, false, fmt.Errorf("pack %s@%d: missing content hash (fail-closed)", id, rev)
	}
	sum := sha256.Sum256(asset.Bytes)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, asset.ContentHash) {
		metrics.Inc("relando_agent_pack_bundle_failures_total")
		return nil, false, fmt.Errorf("pack %s@%d: bundle hash mismatch: got %s want %s (fail-closed)", id, rev, got, asset.ContentHash)
	}
	bundle, err := l.parse(id, rev, asset.ContentHash, asset.Bytes)
	if err != nil {
		return nil, false, err
	}
	if l.RequireSignature {
		if l.Trust == nil {
			return nil, false, fmt.Errorf("pack %s@%d: signature required but no pack trust store is configured (fail-closed)", id, rev)
		}
		if err := l.Trust.Verify(id, rev, bundle.Hash, pinnedSig); err != nil {
			metrics.Inc("relando_agent_pack_signature_failures_total")
			return nil, false, fmt.Errorf("pack %s@%d: %w", id, rev, err)
		}
		bundle.SignatureKeyID = pinnedSig.KeyID
	}
	metrics.Inc("relando_agent_pack_bundles_resolved_total")
	return bundle, true, nil
}

// Load resolves and requires an archive bundle. Legacy packs and non-ext
// assets fail closed.
func (l *Loader) Load(ctx context.Context, id string, rev int) (*packmanifest.Bundle, error) {
	if rev <= 0 {
		rev = 1
	}
	bundle, isBundle, err := l.Resolve(ctx, id, rev)
	if err != nil {
		return nil, err
	}
	if !isBundle {
		return nil, fmt.Errorf("pack %s@%d: legacy manifest/wasm pack has no bundle (fail-closed)", id, rev)
	}
	return bundle, nil
}

func (l *Loader) parse(id string, rev int, hash string, data []byte) (*packmanifest.Bundle, error) {
	l.mu.Lock()
	if l.cache == nil {
		l.cache = map[string]*packmanifest.Bundle{}
	}
	if cached := l.cache[hash]; cached != nil {
		l.mu.Unlock()
		if cached.Manifest.ID != id || cached.Manifest.Rev != rev {
			return nil, fmt.Errorf("pack %s@%d: bundle hash %s belongs to %s@%d (fail-closed)",
				id, rev, hash, cached.Manifest.ID, cached.Manifest.Rev)
		}
		return cached, nil
	}
	l.mu.Unlock()

	bundle, err := packmanifest.ParseBundle(data, id, rev)
	if err != nil {
		return nil, fmt.Errorf("pack %s@%d: %w", id, rev, err)
	}
	if !strings.EqualFold(bundle.Hash, hash) {
		return nil, fmt.Errorf("pack %s@%d: parsed bundle hash %s disagrees with registry hash %s (fail-closed)",
			id, rev, bundle.Hash, hash)
	}

	l.mu.Lock()
	if cached := l.cache[hash]; cached != nil {
		bundle = cached
	} else {
		l.cache[hash] = bundle
	}
	l.mu.Unlock()
	return bundle, nil
}

// EntryRef identifies the catalog entry an executor applies.
type EntryRef struct {
	ID          string `json:"id"`
	Rev         int    `json:"rev"`
	ContentHash string `json:"contentHash"`
}

// HostInfo is the Agent host descriptor carried in guest payloads.
type HostInfo struct {
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	AgentAPI int    `json:"agentApi"`
}

// CurrentHostInfo returns the local host descriptor for ADR-0010 §4 payloads.
func CurrentHostInfo() HostInfo {
	return HostInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, AgentAPI: packmanifest.SupportedAgentAPI}
}

// Engine is a bundle executor declaration with its module bytes.
type Engine struct {
	ID           string
	Module       string
	Export       string
	Capabilities []packmanifest.Capability
	IsProgram    bool // true for a .json statement_batch engine
	Bytes        []byte
}

// ResolveEngine finds a declared executor engine in the bundle and loads its
// module. Unknown engines fail closed.
func ResolveEngine(bundle *packmanifest.Bundle, engineID string) (Engine, error) {
	if bundle == nil {
		return Engine{}, fmt.Errorf("pack engine %q: nil bundle (fail-closed)", engineID)
	}
	for _, entry := range bundle.Manifest.Executors {
		if entry.ID != engineID {
			continue
		}
		data, err := bundle.Module(entry.Module)
		if err != nil {
			return Engine{}, err
		}
		caps, err := parseCapabilities(bundle.Manifest.ID, entry.Capabilities)
		if err != nil {
			return Engine{}, err
		}
		isProgram := strings.HasSuffix(entry.Module, ".json")
		export := entry.Export
		if !isProgram && export == "" {
			export = packmanifest.DefaultExport
		}
		return Engine{
			ID:           entry.ID,
			Module:       entry.Module,
			Export:       export,
			Capabilities: caps,
			IsProgram:    isProgram,
			Bytes:        data,
		}, nil
	}
	return Engine{}, fmt.Errorf("pack bundle %s@%d does not declare engine %q (fail-closed)",
		bundle.Manifest.ID, bundle.Manifest.Rev, engineID)
}

// EngineInfo identifies the pack engine in a guest payload.
type EngineInfo struct {
	ID       string `json:"id"`
	PackID   string `json:"packId"`
	PackRev  int    `json:"packRev"`
	PackHash string `json:"packHash"`
}

// EngineEnvelope is the ADR-0010 §4 payload for bundle wasm engines.
type EngineEnvelope struct {
	ABI    int            `json:"abi"`
	Kind   string         `json:"kind"`
	Engine EngineInfo     `json:"engine"`
	Entry  EntryRef       `json:"entry"`
	Params map[string]any `json:"params"`
	Host   HostInfo       `json:"host"`
}

// BuildEngineEnvelope renders the ADR-0010 §4 engine envelope for a bundle
// wasm engine. Statement_batch engines do not use a wasm envelope.
func BuildEngineEnvelope(bundle *packmanifest.Bundle, engine Engine, entry EntryRef, params map[string]any, host HostInfo) ([]byte, error) {
	if bundle == nil {
		return nil, fmt.Errorf("engine %s: nil bundle (fail-closed)", engine.ID)
	}
	if engine.IsProgram {
		return nil, fmt.Errorf("engine %s: statement_batch engines do not use a wasm envelope (fail-closed)", engine.ID)
	}
	if params == nil {
		params = map[string]any{}
	}
	if host.AgentAPI == 0 {
		host.AgentAPI = packmanifest.SupportedAgentAPI
	}
	envelope := EngineEnvelope{
		ABI:  packmanifest.SupportedGuestABI,
		Kind: "engine",
		Engine: EngineInfo{
			ID:       engine.ID,
			PackID:   bundle.Manifest.ID,
			PackRev:  bundle.Manifest.Rev,
			PackHash: bundle.Hash,
		},
		Entry:  entry,
		Params: params,
		Host:   host,
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("engine %s: marshal envelope: %w", engine.ID, err)
	}
	return data, nil
}
