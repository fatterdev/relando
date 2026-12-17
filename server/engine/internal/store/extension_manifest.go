package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/jackc/pgx/v5"
)

// HandlerDecl is the /due projection of one handler declared by a pack
// (ADR-0010 §8). Field names are part of the Agent contract.
type HandlerDecl struct {
	ID           string            `json:"id"`
	Op           string            `json:"op"`
	Match        map[string]string `json:"match"`
	Capabilities []string          `json:"capabilities"`
}

// OpDecl is the /due projection of one extension op declared by a pack.
type OpDecl struct {
	ID           string   `json:"id"`
	Capabilities []string `json:"capabilities"`
}

// ParameterDecl is the /due projection of one parameter edge declared by a
// pack (C3/C4).
type ParameterDecl struct {
	ID            string   `json:"id"`
	SchemaVersion int      `json:"schemaVersion"`
	EndpointKinds []string `json:"endpointKinds,omitempty"`
	Type          string   `json:"type,omitempty"`
	Optional      bool     `json:"optional,omitempty"`
}

// ProbeDecl is the /due projection of one declarative probe declaration.
type ProbeDecl struct {
	Parameter    string   `json:"parameter"`
	Kind         string   `json:"kind"`
	EndpointKind string   `json:"endpointKind,omitempty"`
	Platforms    []string `json:"platforms,omitempty"`
	Capabilities []string `json:"capabilities"`
	Placement    string   `json:"placement,omitempty"`
}

// ExecutorDecl is the /due projection of one executor engine declared by a
// pack.
type ExecutorDecl struct {
	ID           string          `json:"id"`
	Capabilities []string        `json:"capabilities"`
	Requires     []ParameterDecl `json:"requires,omitempty"`
	Produces     []ParameterDecl `json:"produces,omitempty"`
}

// PackProvides is what an enabled pack provides to the Agent binding index.
type PackProvides struct {
	Handlers  []HandlerDecl  `json:"handlers"`
	Ops       []OpDecl       `json:"ops"`
	Executors []ExecutorDecl `json:"executors"`
	Probes    []ProbeDecl    `json:"probes"`
}

// ExtensionManifestRow is one validated pack manifest index row
// (rm.extension_manifest).
type ExtensionManifestRow struct {
	PackID       string          `json:"packId"`
	Rev          int             `json:"rev"`
	ManifestHash string          `json:"manifestHash"`
	ManifestJSON json.RawMessage `json:"manifestJson"`
	ProvidesJSON json.RawMessage `json:"providesJson"`
	// Optional Ed25519 detached signature over the canonical bundle hash
	// (ADR-0010 §10, F3). Empty for unsigned rows.
	SignatureJSON json.RawMessage `json:"signatureJson,omitempty"`
	SigningKeyID  string          `json:"signingKeyId,omitempty"`
	SignedHash    string          `json:"signedHash,omitempty"`
}

// ProvidesFromManifest projects a validated manifest into the Agent-facing
// provides object. Empty lists are non-nil so JSON stays [] rather than null.
func ProvidesFromManifest(m packmanifest.Manifest) PackProvides {
	p := PackProvides{
		Handlers:  make([]HandlerDecl, 0, len(m.Handlers)),
		Ops:       make([]OpDecl, 0, len(m.Ops)),
		Executors: make([]ExecutorDecl, 0, len(m.Executors)),
		Probes:    make([]ProbeDecl, 0, len(m.Probes)),
	}
	for _, h := range m.Handlers {
		match := make(map[string]string, len(h.Match))
		for k, v := range h.Match {
			match[k] = v
		}
		p.Handlers = append(p.Handlers, HandlerDecl{
			ID:           h.ID,
			Op:           h.Op,
			Match:        match,
			Capabilities: copyStrings(h.Capabilities),
		})
	}
	for _, op := range m.Ops {
		p.Ops = append(p.Ops, OpDecl{ID: op.ID, Capabilities: copyStrings(op.Capabilities)})
	}
	requires := parameterDecls(m.Parameters, "requires")
	produces := parameterDecls(m.Parameters, "produces")
	for _, e := range m.Executors {
		p.Executors = append(p.Executors, ExecutorDecl{
			ID:           e.ID,
			Capabilities: copyStrings(e.Capabilities),
			Requires:     requires,
			Produces:     produces,
		})
	}
	for _, probe := range m.Probes {
		p.Probes = append(p.Probes, ProbeDecl{
			Parameter:    probe.Parameter,
			Kind:         probe.Kind,
			EndpointKind: probe.EndpointKind,
			Platforms:    copyStrings(probe.Platforms),
			Capabilities: copyStrings(probe.Capabilities),
			Placement:    probe.Placement,
		})
	}
	return p
}

// parameterProvidesFromManifest projects the pack's parameter provides edges
// from the stored manifest. The admission projection keys a provider edge by
// (id, schemaVersion, pack, rev) and a probe declaration carries no
// schemaVersion, so the provides contracts are the authoritative source. A
// malformed stored manifest fails closed: it was validated at publish, and a
// row that no longer decodes must not silently hide its edges.
func parameterProvidesFromManifest(raw []byte) ([]ParameterDecl, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	manifest, err := packmanifest.DecodeManifest(raw)
	if err != nil {
		return nil, fmt.Errorf("stored manifest is malformed: %w (fail-closed)", err)
	}
	return parameterDecls(manifest.Parameters, "provides"), nil
}

func parameterDecls(params *packmanifest.Parameters, kind string) []ParameterDecl {
	if params == nil {
		return nil
	}
	var in []packmanifest.ParameterContract
	switch kind {
	case "provides":
		in = params.Provides
	case "requires":
		in = params.Requires
	case "produces":
		in = params.Produces
	default:
		return nil
	}
	out := make([]ParameterDecl, 0, len(in))
	for _, ct := range in {
		out = append(out, ParameterDecl{
			ID: ct.ID, SchemaVersion: ct.SchemaVersion,
			EndpointKinds: copyStrings(ct.EndpointKinds), Type: ct.Type, Optional: ct.Optional,
		})
	}
	return out
}

// SynthesizedProvides is the compatibility projection for legacy ext.* packs
// (format manifest or wasm): the pack itself is a whole executor and declares
// no handlers, ops, or engines (ADR-0010 §8).
func SynthesizedProvides(packID string) PackProvides {
	return PackProvides{
		Handlers: []HandlerDecl{},
		Ops:      []OpDecl{},
		Executors: []ExecutorDecl{
			{ID: packID, Capabilities: []string{}},
		},
		Probes: []ProbeDecl{},
	}
}

// BuildExtensionManifest validates a parsed manifest against its registry row
// and renders the manifest/provides index payloads. manifest_hash is the
// SHA-256 of the normalized manifest_json that is stored.
func BuildExtensionManifest(packID string, rev int, m packmanifest.Manifest) (ExtensionManifestRow, error) {
	if strings.TrimSpace(packID) == "" {
		return ExtensionManifestRow{}, fmt.Errorf("pack id required")
	}
	if m.ID != packID || m.Rev != rev {
		return ExtensionManifestRow{}, fmt.Errorf("pack manifest id/rev %s@%d does not match registry %s@%d (fail-closed)",
			m.ID, m.Rev, packID, rev)
	}
	if err := packmanifest.Validate(&m); err != nil {
		return ExtensionManifestRow{}, err
	}
	manifestJSON, err := json.Marshal(m)
	if err != nil {
		return ExtensionManifestRow{}, fmt.Errorf("pack manifest %s@%d: marshal: %w", packID, rev, err)
	}
	providesJSON, err := json.Marshal(ProvidesFromManifest(m))
	if err != nil {
		return ExtensionManifestRow{}, fmt.Errorf("pack manifest %s@%d: marshal provides: %w", packID, rev, err)
	}
	sum := sha256.Sum256(manifestJSON)
	return ExtensionManifestRow{
		PackID:       packID,
		Rev:          rev,
		ManifestHash: hex.EncodeToString(sum[:]),
		ManifestJSON: manifestJSON,
		ProvidesJSON: providesJSON,
	}, nil
}

// GetExtensionManifest loads one validated pack manifest index row. Missing
// rows return pgx.ErrNoRows so callers can distinguish legacy packs.
func (db *DB) GetExtensionManifest(ctx context.Context, packID string, rev int) (ExtensionManifestRow, error) {
	var row ExtensionManifestRow
	var signatureJSON []byte
	err := db.Pool.QueryRow(ctx, `
		SELECT pack_id, rev, manifest_hash, manifest_json, provides_json,
		       signature_json, COALESCE(signing_key_id,''), COALESCE(signed_hash,'')
		FROM rm.extension_manifest
		WHERE pack_id=$1 AND rev=$2`, packID, rev).
		Scan(&row.PackID, &row.Rev, &row.ManifestHash, &row.ManifestJSON, &row.ProvidesJSON,
			&signatureJSON, &row.SigningKeyID, &row.SignedHash)
	if err != nil {
		return row, err
	}
	row.SignatureJSON = signatureJSON
	return row, nil
}

// ValidateExecutorRef enforces ADR-0010 §8 for control-plane writes:
//   - exec.* and other ids stay unchecked (core assets may be embedded).
//   - ext.<pack> is valid only for legacy manifest/wasm whole-executor packs.
//   - ext.<pack>:<engine> must resolve to an indexed manifest that declares
//     the engine at the referenced rev.
func (db *DB) ValidateExecutorRef(ctx context.Context, ref ExecutorRef) error {
	id := strings.TrimSpace(ref.ID)
	if id == "" || !strings.HasPrefix(id, "ext.") {
		return nil
	}
	if ref.Rev < 0 {
		return fmt.Errorf("executorRef %s: rev must be >= 0", id)
	}
	packID, engineID, hasEngine := strings.Cut(id, ":")
	if hasEngine {
		if packID == "" || engineID == "" || strings.Contains(engineID, ":") {
			return fmt.Errorf("executorRef %q is not a valid extension executor id (want ext.<pack>:<engine>)", id)
		}
		manifest, err := db.GetExtensionManifest(ctx, packID, ref.Rev)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("executorRef %s@%d: pack %s@%d is not indexed in the extension manifest (publish the pack bundle with format archive first)",
					id, ref.Rev, packID, ref.Rev)
			}
			return err
		}
		provides, err := decodeProvides(manifest.ProvidesJSON)
		if err != nil {
			return fmt.Errorf("executorRef %s@%d: %w", id, ref.Rev, err)
		}
		for _, engine := range provides.Executors {
			if engine.ID == id {
				return nil
			}
		}
		return fmt.Errorf("executorRef %s@%d: pack %s@%d does not declare that engine (fail-closed)",
			id, ref.Rev, packID, ref.Rev)
	}

	asset, err := db.GetExecutor(ctx, id, ref.Rev)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("executorRef %s@%d is not in the executor asset registry", id, ref.Rev)
		}
		return err
	}
	switch asset.Format {
	case "manifest", "wasm":
		return nil
	case "archive":
		return fmt.Errorf("executorRef %s@%d: bundle requires engine id (use %s:<engineId>)", id, ref.Rev, id)
	default:
		return fmt.Errorf("executorRef %s@%d: format %q is not a legacy whole-executor pack (fail-closed)",
			id, ref.Rev, asset.Format)
	}
}

func decodeProvides(raw []byte) (PackProvides, error) {
	var p PackProvides
	if len(raw) == 0 {
		return p, fmt.Errorf("empty provides index (fail-closed)")
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("provides index is malformed: %w", err)
	}
	if p.Handlers == nil {
		p.Handlers = []HandlerDecl{}
	}
	if p.Ops == nil {
		p.Ops = []OpDecl{}
	}
	if p.Executors == nil {
		p.Executors = []ExecutorDecl{}
	}
	if p.Probes == nil {
		p.Probes = []ProbeDecl{}
	}
	for i := range p.Handlers {
		if p.Handlers[i].Match == nil {
			p.Handlers[i].Match = map[string]string{}
		}
		if p.Handlers[i].Capabilities == nil {
			p.Handlers[i].Capabilities = []string{}
		}
	}
	for i := range p.Ops {
		if p.Ops[i].Capabilities == nil {
			p.Ops[i].Capabilities = []string{}
		}
	}
	for i := range p.Executors {
		if p.Executors[i].Capabilities == nil {
			p.Executors[i].Capabilities = []string{}
		}
	}
	return p, nil
}

func isLegacyPackFormat(format string) bool {
	switch format {
	case "", "manifest", "wasm":
		return true
	default:
		return false
	}
}

// manifestCapabilities reads the pack-level capability list from stored
// manifest_json. Missing bytes mean "no manifest row" (legacy packs).
func manifestCapabilities(raw []byte) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var doc struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("manifest capabilities: %w", err)
	}
	return doc.Capabilities, nil
}

// mergeCapabilities returns the stable union of the given capability lists:
// known capability surface order first, then any forward-compatible extras
// sorted alphabetically.
func mergeCapabilities(lists ...[]string) []string {
	seen := make(map[string]struct{})
	for _, list := range lists {
		for _, cap := range list {
			seen[cap] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for _, cap := range packmanifest.KnownCapabilities() {
		name := string(cap)
		if _, ok := seen[name]; ok {
			out = append(out, name)
			delete(seen, name)
		}
	}
	extras := make([]string, 0, len(seen))
	for name := range seen {
		extras = append(extras, name)
	}
	sort.Strings(extras)
	return append(out, extras...)
}

func copyStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}
