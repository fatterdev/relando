// Package packmanifest parses and validates Relando extension pack bundles
// (relando.ext/v1, ADR-0010 §1). A bundle is a ZIP archive stored as an
// ext.* executor asset with format: archive. The bundle content hash is the
// trust anchor; the manifest is validated by both the Server and the Agent,
// with the Agent's check authoritative.
package packmanifest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/opcatalog"
	"github.com/fatterdev/relando/pkg/paramcatalog"
)

const (
	// APIVersion is the v1 pack manifest API version (ADR-0010 §1).
	APIVersion = "relando.ext/v1"
	// APIVersionV2 adds the probe/parameter contract sections (C3/C4).
	APIVersionV2 = "relando.ext/v2"
	// ManifestPath is the manifest location at the bundle root.
	ManifestPath = "relando.pack.json"
	// SupportedGuestABI is the guest ABI version this runtime understands.
	SupportedGuestABI = 1
	// SupportedAgentAPI is the v1 Agent API version this runtime understands.
	SupportedAgentAPI = 1
	// SupportedAgentAPIV2 is the Agent API version required by v2 packs.
	SupportedAgentAPIV2 = 2
	// MaxManifestBytes caps relando.pack.json (256 KiB).
	MaxManifestBytes = 256 << 10
	// MaxBundleBytes caps the compressed bundle and its declared uncompressed
	// payload (64 MiB).
	MaxBundleBytes = 64 << 20
	// MaxBundleEntries caps ZIP entries (128).
	MaxBundleEntries = 128
	// MaxModuleBytes caps one referenced wasm or statement_batch module
	// (16 MiB).
	MaxModuleBytes = 16 << 20
	// MaxMatchKeys caps a handler match selector (8).
	MaxMatchKeys = 8
	// MaxSecrets caps handler secret declarations (16).
	MaxSecrets = 16
	// DefaultExport is the entrypoint used when a manifest omits export.
	DefaultExport = "apply"
)

// Manifest is the relando.pack.json document.
type Manifest struct {
	APIVersion   string          `json:"apiVersion"`
	ID           string          `json:"id"`
	Rev          int             `json:"rev"`
	MinAgentAPI  int             `json:"minAgentApi,omitempty"`
	GuestABI     int             `json:"guestAbi,omitempty"`
	Capabilities []string        `json:"capabilities,omitempty"`
	Modules      []Module        `json:"modules,omitempty"`
	Handlers     []Handler       `json:"handlers,omitempty"`
	Ops          []OpEntry       `json:"ops,omitempty"`
	Executors    []ExecutorEntry `json:"executors,omitempty"`
	// v2 contract sections (APIVersionV2).
	Kind       string      `json:"kind,omitempty"`
	Parameters *Parameters `json:"parameters,omitempty"`
	Probes     []Probe     `json:"probes,omitempty"`
}

// Parameters is the v2 parameter contract block. Provides is used by probe
// packs; Requires/Consumes/Produces are used by executor packs.
type Parameters struct {
	Provides []ParameterContract `json:"provides,omitempty"`
	Requires []ParameterContract `json:"requires,omitempty"`
	Consumes []ParameterContract `json:"consumes,omitempty"`
	Produces []ParameterContract `json:"produces,omitempty"`
}

// ParameterContract is one parameter edge declared by a pack. The semantic
// fields are the proposal shape (C5 M4 decision 2): they are optional on the
// wire and validated only for shape here; the Engine requires them for a
// new-parameter proposal, while an edge to an existing admitted contract may
// omit them because the catalog wins. The v2 fields (digestVersion,
// constraints, unit, conceptRefs, examples) are optional and validated by
// pkg/paramcatalog; a v2 semantic field requires digestVersion 2 (SR-D10).
type ParameterContract struct {
	ID             string                    `json:"id"`
	SchemaVersion  int                       `json:"schemaVersion"`
	EndpointKinds  []string                  `json:"endpointKinds,omitempty"`
	Type           string                    `json:"type,omitempty"`
	Optional       bool                      `json:"optional,omitempty"`
	Scope          string                    `json:"scope,omitempty"`
	Cardinality    string                    `json:"cardinality,omitempty"`
	Sensitivity    string                    `json:"sensitivity,omitempty"`
	Freshness      string                    `json:"freshness,omitempty"`
	Domain         string                    `json:"domain,omitempty"`
	WriteAuthority string                    `json:"writeAuthority,omitempty"`
	DigestVersion  int                       `json:"digestVersion,omitempty"`
	Constraints    *paramcatalog.Constraints `json:"constraints,omitempty"`
	Unit           string                    `json:"unit,omitempty"`
	ConceptRefs    []paramcatalog.ConceptRef `json:"conceptRefs,omitempty"`
	Examples       []any                     `json:"examples,omitempty"`
}

// Probe kinds admitted by the v1 declarative runtime (D12).
const (
	ProbeKindSQLQuery     = "sql_query"
	ProbeKindFileRead     = "file_read"
	ProbeKindRegistryRead = "registry_read"
	ProbeKindWMIQuery     = "wmi_query"
	ProbeKindCommand      = "command"
)

// Probe output selectors for non-tabular reads.
const (
	ProbeSelectorText    = "text"
	ProbeSelectorJSON    = "json"
	ProbeSelectorSHA256  = "sha256"
	ProbeSelectorVersion = "version"
)

// Probe is one declarative probe declaration (v2, probe kind). Kind-specific
// fields are flat; validation rejects fields that do not belong to the kind.
type Probe struct {
	Parameter    string       `json:"parameter"`
	Kind         string       `json:"kind"`
	EndpointKind string       `json:"endpointKind,omitempty"`
	Platforms    []string     `json:"platforms,omitempty"`
	Query        string       `json:"query,omitempty"`
	Namespace    string       `json:"namespace,omitempty"`
	Path         string       `json:"path,omitempty"`
	Hive         string       `json:"hive,omitempty"`
	Key          string       `json:"key,omitempty"`
	Value        string       `json:"value,omitempty"`
	View         string       `json:"view,omitempty"`
	Tool         string       `json:"tool,omitempty"`
	Args         []string     `json:"args,omitempty"`
	Output       *ProbeOutput `json:"output,omitempty"`
	Timeout      string       `json:"timeout,omitempty"`
	MaxBytes     int          `json:"maxBytes,omitempty"`
	MaxRows      int          `json:"maxRows,omitempty"`
	Capabilities []string     `json:"capabilities,omitempty"`
	Placement    string       `json:"placement,omitempty"`
}

// ProbeOutput maps one result column (sql_query, wmi_query) or a selector
// (file_read, command) to a parameter value.
type ProbeOutput struct {
	Column   int    `json:"column,omitempty"`
	Selector string `json:"selector,omitempty"`
	Pointer  string `json:"pointer,omitempty"`
	Type     string `json:"type"`
}

// IsProbeKind reports whether kind is admitted by the v1 declarative runtime.
func IsProbeKind(kind string) bool {
	switch kind {
	case ProbeKindSQLQuery, ProbeKindFileRead, ProbeKindRegistryRead, ProbeKindWMIQuery, ProbeKindCommand:
		return true
	default:
		return false
	}
}

// Module declares the capability imports of a shared wasm module.
type Module struct {
	Path    string   `json:"path"`
	Imports []string `json:"imports"`
}

// Handler binds a core handler-backed op or an ext.* op to a module entrypoint.
type Handler struct {
	ID           string            `json:"id"`
	Op           string            `json:"op"`
	Match        map[string]string `json:"match,omitempty"`
	Module       string            `json:"module"`
	Export       string            `json:"export,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Secrets      []string          `json:"secrets,omitempty"`
}

// OpEntry declares an extension op provided by this pack.
type OpEntry struct {
	ID           string   `json:"id"`
	Module       string   `json:"module"`
	Export       string   `json:"export,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// ExecutorEntry declares an extension executor engine provided by this pack.
// A .json module is a statement_batch program and carries no export or
// capabilities.
type ExecutorEntry struct {
	ID           string   `json:"id"`
	Module       string   `json:"module"`
	Export       string   `json:"export,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// DecodeManifest decodes a manifest with unknown keys rejected.
func DecodeManifest(data []byte) (*Manifest, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("pack manifest: empty document (fail-closed)")
	}
	if len(data) > MaxManifestBytes {
		return nil, fmt.Errorf("pack manifest: %d bytes exceeds cap %d (fail-closed)", len(data), MaxManifestBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("pack manifest: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("pack manifest: trailing JSON content (fail-closed)")
	}
	return &m, nil
}

// Validate checks a decoded manifest against the design §2.3 rules that do
// not require bundle bytes. It normalizes defaults in place (export,
// guestAbi, minAgentApi). ParseBundle additionally checks module existence,
// hashes, wasm magic/size, and statement_batch programs.
func Validate(m *Manifest) error {
	if m == nil {
		return fmt.Errorf("pack manifest: nil manifest (fail-closed)")
	}
	switch m.APIVersion {
	case APIVersion:
		if m.Kind != "" || m.Parameters != nil || len(m.Probes) > 0 {
			return fmt.Errorf("pack manifest %s: kind/parameters/probes require apiVersion %q (fail-closed)", m.ID, APIVersionV2)
		}
	case APIVersionV2:
		// v2 sections are validated after the common bundle rules.
	default:
		return fmt.Errorf("pack manifest %s: unsupported apiVersion %q (want %q or %q)", m.ID, m.APIVersion, APIVersion, APIVersionV2)
	}
	if err := validatePackID(m.ID); err != nil {
		return fmt.Errorf("pack manifest: %w", err)
	}
	if m.Rev < 1 {
		return fmt.Errorf("pack manifest %s: rev must be >= 1 (got %d)", m.ID, m.Rev)
	}
	if m.GuestABI == 0 {
		m.GuestABI = SupportedGuestABI
	}
	if m.GuestABI != SupportedGuestABI {
		return fmt.Errorf("pack manifest %s: unsupported guestAbi %d (supported %d)", m.ID, m.GuestABI, SupportedGuestABI)
	}
	if m.APIVersion == APIVersionV2 {
		if m.MinAgentAPI == 0 {
			m.MinAgentAPI = SupportedAgentAPIV2
		}
		if m.MinAgentAPI != SupportedAgentAPIV2 {
			return fmt.Errorf("pack manifest %s: v2 requires agent API %d (got %d, fail-closed)", m.ID, SupportedAgentAPIV2, m.MinAgentAPI)
		}
	} else {
		if m.MinAgentAPI == 0 {
			m.MinAgentAPI = SupportedAgentAPI
		}
		if m.MinAgentAPI < 1 || m.MinAgentAPI > SupportedAgentAPI {
			return fmt.Errorf("pack manifest %s: requires agent API %d, supported %d (fail-closed)", m.ID, m.MinAgentAPI, SupportedAgentAPI)
		}
	}

	packCaps, err := capabilitySet(m.Capabilities, nil)
	if err != nil {
		return fmt.Errorf("pack manifest %s: %w", m.ID, err)
	}

	declaredModules := make(map[string]Module, len(m.Modules))
	for i := range m.Modules {
		mod := &m.Modules[i]
		if err := validateBundlePath(mod.Path); err != nil {
			return fmt.Errorf("pack manifest %s: modules[%d]: %w", m.ID, i, err)
		}
		if strings.HasSuffix(mod.Path, ".json") {
			return fmt.Errorf("pack manifest %s: modules[%d] %q: modules entries must be wasm modules", m.ID, i, mod.Path)
		}
		if _, dup := declaredModules[mod.Path]; dup {
			return fmt.Errorf("pack manifest %s: duplicate modules path %q", m.ID, mod.Path)
		}
		declaredModules[mod.Path] = *mod
		imports, err := capabilitySet(mod.Imports, packCaps)
		if err != nil {
			return fmt.Errorf("pack manifest %s: modules[%d] %q imports: %w", m.ID, i, mod.Path, err)
		}
		for cap := range imports {
			if !IsGuestCapability(cap) {
				return fmt.Errorf("pack manifest %s: modules[%d] %q: capability %q is host-only and cannot be a guest import (fail-closed)", m.ID, i, mod.Path, cap)
			}
		}
	}

	ids := make(map[string]string)
	addID := func(id, kind string) error {
		if prev, ok := ids[id]; ok {
			return fmt.Errorf("pack manifest %s: duplicate id %q (%s and %s)", m.ID, id, prev, kind)
		}
		ids[id] = kind
		return nil
	}

	type moduleRef struct {
		kind string
		caps map[Capability]struct{}
	}
	refs := make(map[string][]moduleRef)
	addRef := func(module, kind string, caps map[Capability]struct{}) {
		refs[module] = append(refs[module], moduleRef{kind: kind, caps: caps})
	}

	seenMatch := make(map[string]string)
	for i := range m.Handlers {
		h := &m.Handlers[i]
		if err := validateNamePart(h.ID); err != nil {
			return fmt.Errorf("pack manifest %s: handlers[%d]: invalid id %q: %w", m.ID, i, h.ID, err)
		}
		if err := addID(h.ID, "handler"); err != nil {
			return err
		}
		if strings.TrimSpace(h.Op) == "" {
			return fmt.Errorf("pack manifest %s: handler %q: op required", m.ID, h.ID)
		}
		if strings.TrimSpace(h.Module) == "" {
			return fmt.Errorf("pack manifest %s: handler %q: module required", m.ID, h.ID)
		}
		if err := validateBundlePath(h.Module); err != nil {
			return fmt.Errorf("pack manifest %s: handler %q module: %w", m.ID, h.ID, err)
		}
		if strings.HasSuffix(h.Module, ".json") {
			return fmt.Errorf("pack manifest %s: handler %q: handler modules must be wasm (got %q)", m.ID, h.ID, h.Module)
		}
		if h.Export == "" {
			h.Export = DefaultExport
		}
		caps, err := capabilitySet(h.Capabilities, packCaps)
		if err != nil {
			return fmt.Errorf("pack manifest %s: handler %q: %w", m.ID, h.ID, err)
		}
		for cap := range caps {
			if !IsGuestCapability(cap) {
				return fmt.Errorf("pack manifest %s: handler %q: capability %q is host-only (fail-closed)", m.ID, h.ID, cap)
			}
		}
		if err := validateHandlerOp(m, h); err != nil {
			return err
		}
		matchKey := h.Op + "\x00" + canonicalMatch(h.Match)
		if prev, ok := seenMatch[matchKey]; ok {
			return fmt.Errorf("pack manifest %s: handlers %q and %q declare the same (op, match)", m.ID, prev, h.ID)
		}
		seenMatch[matchKey] = h.ID
		if len(h.Secrets) > MaxSecrets {
			return fmt.Errorf("pack manifest %s: handler %q declares %d secrets, limit %d", m.ID, h.ID, len(h.Secrets), MaxSecrets)
		}
		secretSeen := make(map[string]struct{}, len(h.Secrets))
		for _, name := range h.Secrets {
			if err := validateNamePart(name); err != nil {
				return fmt.Errorf("pack manifest %s: handler %q secret %q: %w", m.ID, h.ID, name, err)
			}
			if _, dup := secretSeen[name]; dup {
				return fmt.Errorf("pack manifest %s: handler %q duplicate secret %q", m.ID, h.ID, name)
			}
			secretSeen[name] = struct{}{}
		}
		addRef(h.Module, "handler", caps)
	}

	for i := range m.Ops {
		entry := &m.Ops[i]
		if err := validateExtID(entry.ID, m.ID); err != nil {
			return fmt.Errorf("pack manifest %s: ops[%d]: %w", m.ID, i, err)
		}
		if err := addID(entry.ID, "op"); err != nil {
			return err
		}
		if strings.TrimSpace(entry.Module) == "" {
			return fmt.Errorf("pack manifest %s: op %q: module required", m.ID, entry.ID)
		}
		if err := validateBundlePath(entry.Module); err != nil {
			return fmt.Errorf("pack manifest %s: op %q module: %w", m.ID, entry.ID, err)
		}
		if strings.HasSuffix(entry.Module, ".json") {
			return fmt.Errorf("pack manifest %s: op %q: op modules must be wasm (got %q)", m.ID, entry.ID, entry.Module)
		}
		if entry.Export == "" {
			entry.Export = DefaultExport
		}
		caps, err := capabilitySet(entry.Capabilities, packCaps)
		if err != nil {
			return fmt.Errorf("pack manifest %s: op %q: %w", m.ID, entry.ID, err)
		}
		for cap := range caps {
			if !IsGuestCapability(cap) {
				return fmt.Errorf("pack manifest %s: op %q: capability %q is host-only (fail-closed)", m.ID, entry.ID, cap)
			}
		}
		addRef(entry.Module, "op", caps)
	}

	for i := range m.Executors {
		entry := &m.Executors[i]
		if err := validateExtID(entry.ID, m.ID); err != nil {
			return fmt.Errorf("pack manifest %s: executors[%d]: %w", m.ID, i, err)
		}
		if err := addID(entry.ID, "executor"); err != nil {
			return err
		}
		if strings.TrimSpace(entry.Module) == "" {
			return fmt.Errorf("pack manifest %s: executor %q: module required", m.ID, entry.ID)
		}
		if err := validateBundlePath(entry.Module); err != nil {
			return fmt.Errorf("pack manifest %s: executor %q module: %w", m.ID, entry.ID, err)
		}
		isJSON := strings.HasSuffix(entry.Module, ".json")
		if isJSON {
			if entry.Export != "" {
				return fmt.Errorf("pack manifest %s: executor %q: statement_batch module must not declare export", m.ID, entry.ID)
			}
			if len(entry.Capabilities) > 0 {
				return fmt.Errorf("pack manifest %s: executor %q: statement_batch module must not declare capabilities", m.ID, entry.ID)
			}
		} else if entry.Export == "" {
			entry.Export = DefaultExport
		}
		caps, err := capabilitySet(entry.Capabilities, packCaps)
		if err != nil {
			return fmt.Errorf("pack manifest %s: executor %q: %w", m.ID, entry.ID, err)
		}
		for cap := range caps {
			if !IsGuestCapability(cap) {
				return fmt.Errorf("pack manifest %s: executor %q: capability %q is host-only (fail-closed)", m.ID, entry.ID, cap)
			}
		}
		addRef(entry.Module, "executor", caps)
	}

	// Every declared modules entry must be referenced, and shared modules must
	// cover every referencing entry's capabilities.
	for modulePath, mod := range declaredModules {
		moduleRefs, ok := refs[modulePath]
		if !ok || len(moduleRefs) == 0 {
			return fmt.Errorf("pack manifest %s: modules entry %q is not referenced by any handler/op/executor", m.ID, modulePath)
		}
		imports, err := capabilitySet(mod.Imports, packCaps)
		if err != nil {
			return fmt.Errorf("pack manifest %s: modules entry %q: %w", m.ID, modulePath, err)
		}
		for _, ref := range moduleRefs {
			for cap := range ref.caps {
				if _, ok := imports[cap]; !ok {
					return fmt.Errorf("pack manifest %s: module %q imports do not cover capability %q required by a %s entry", m.ID, modulePath, cap, ref.kind)
				}
			}
		}
	}

	// A wasm module referenced by more than one entry needs a modules entry so
	// the shared import set is explicit.
	for modulePath, moduleRefs := range refs {
		if strings.HasSuffix(modulePath, ".json") {
			continue
		}
		if len(moduleRefs) > 1 {
			if _, ok := declaredModules[modulePath]; !ok {
				return fmt.Errorf("pack manifest %s: module %q is referenced by %d entries; a modules entry is required", m.ID, modulePath, len(moduleRefs))
			}
		}
	}
	if m.APIVersion == APIVersionV2 {
		return validateV2Sections(m)
	}
	return nil
}

// validateV2Sections validates the probe/parameter contract sections.
func validateV2Sections(m *Manifest) error {
	switch m.Kind {
	case "probe":
		return validateProbePack(m)
	case "executor":
		return validateExecutorPack(m)
	case "hybrid":
		return fmt.Errorf("pack manifest %s: kind hybrid is not admitted in the C3/C4 slice (fail-closed)", m.ID)
	default:
		return fmt.Errorf("pack manifest %s: kind %q is not probe|executor (fail-closed)", m.ID, m.Kind)
	}
}

func validateProbePack(m *Manifest) error {
	if m.Parameters == nil || len(m.Parameters.Provides) == 0 {
		return fmt.Errorf("pack manifest %s: probe kind requires parameters.provides (fail-closed)", m.ID)
	}
	if len(m.Parameters.Requires) > 0 || len(m.Parameters.Consumes) > 0 || len(m.Parameters.Produces) > 0 {
		return fmt.Errorf("pack manifest %s: probe packs may only declare parameters.provides (probes are read-only; D2)", m.ID)
	}
	if len(m.Handlers) > 0 || len(m.Ops) > 0 || len(m.Executors) > 0 || len(m.Modules) > 0 {
		return fmt.Errorf("pack manifest %s: declarative probe packs are data-only; modules/handlers/ops/executors are not allowed (fail-closed)", m.ID)
	}
	if len(m.Probes) == 0 {
		return fmt.Errorf("pack manifest %s: probe kind requires probes[] (fail-closed)", m.ID)
	}
	provides := make(map[string]ParameterContract, len(m.Parameters.Provides))
	for i, ct := range m.Parameters.Provides {
		if err := validateContract("provides", i, ct); err != nil {
			return fmt.Errorf("pack manifest %s: %w", m.ID, err)
		}
		if _, dup := provides[ct.ID]; dup {
			return fmt.Errorf("pack manifest %s: duplicate provides parameter %q", m.ID, ct.ID)
		}
		provides[ct.ID] = ct
	}
	packCaps, err := capabilitySet(m.Capabilities, nil)
	if err != nil {
		return fmt.Errorf("pack manifest %s: %w", m.ID, err)
	}
	allowed := probePackCapabilities(m)
	for cap := range packCaps {
		if _, ok := allowed[cap]; !ok {
			return fmt.Errorf("pack manifest %s: probe pack capability %q is not allowed for a read-only probe (fail-closed)", m.ID, cap)
		}
	}
	seen := make(map[string]struct{}, len(m.Probes))
	for i := range m.Probes {
		key := m.Probes[i].Parameter + "\x00" + m.Probes[i].EndpointKind
		if _, dup := seen[key]; dup {
			return fmt.Errorf("pack manifest %s: probes[%d]: duplicate probe for parameter %q endpoint kind %q (fail-closed)", m.ID, i, m.Probes[i].Parameter, m.Probes[i].EndpointKind)
		}
		seen[key] = struct{}{}
		if err := validateProbe(m, i, &m.Probes[i], provides, packCaps); err != nil {
			return err
		}
	}
	return nil
}

// probePackCapabilities is the pack-level capability set implied by the probe
// kinds. It is fail-closed: a capability without a matching probe is rejected.
func probePackCapabilities(m *Manifest) map[Capability]struct{} {
	out := map[Capability]struct{}{CapEmitEvidence: {}}
	for _, probe := range m.Probes {
		switch probe.Kind {
		case ProbeKindSQLQuery:
			out[CapStoreRead] = struct{}{}
		case ProbeKindFileRead:
			out[CapFSRead] = struct{}{}
		case ProbeKindRegistryRead, ProbeKindWMIQuery:
			out[CapOSRead] = struct{}{}
		case ProbeKindCommand:
			out[CapToolRun] = struct{}{}
		}
	}
	return out
}

func validateExecutorPack(m *Manifest) error {
	if m.Parameters == nil {
		return fmt.Errorf("pack manifest %s: v2 executor pack requires a parameters block (fail-closed)", m.ID)
	}
	if len(m.Parameters.Provides) > 0 {
		return fmt.Errorf("pack manifest %s: executor packs must not declare parameters.provides (fail-closed)", m.ID)
	}
	if len(m.Executors) != 1 {
		return fmt.Errorf("pack manifest %s: an executor pack declaring parameters must contain exactly one executors entry (got %d)", m.ID, len(m.Executors))
	}
	if len(m.Probes) > 0 {
		return fmt.Errorf("pack manifest %s: executor kind must not declare probes (use hybrid, not admitted)", m.ID)
	}
	for i, ct := range m.Parameters.Requires {
		if err := validateContract("requires", i, ct); err != nil {
			return fmt.Errorf("pack manifest %s: %w", m.ID, err)
		}
	}
	for i, ct := range m.Parameters.Consumes {
		if err := validateContract("consumes", i, ct); err != nil {
			return fmt.Errorf("pack manifest %s: %w", m.ID, err)
		}
	}
	for i, ct := range m.Parameters.Produces {
		if err := validateContract("produces", i, ct); err != nil {
			return fmt.Errorf("pack manifest %s: %w", m.ID, err)
		}
	}
	return nil
}

func validateContract(kind string, index int, ct ParameterContract) error {
	if strings.TrimSpace(ct.ID) == "" {
		return fmt.Errorf("%s[%d]: id required (fail-closed)", kind, index)
	}
	if ct.SchemaVersion < 1 {
		return fmt.Errorf("%s[%d] %q: schemaVersion must be >= 1", kind, index, ct.ID)
	}
	for _, endpointKind := range ct.EndpointKinds {
		if strings.TrimSpace(endpointKind) == "" {
			return fmt.Errorf("%s[%d] %q: empty endpoint kind", kind, index, ct.ID)
		}
	}
	if err := validateProposalFields(ct); err != nil {
		return fmt.Errorf("%s[%d] %q: %w", kind, index, ct.ID, err)
	}
	return nil
}

// validateProposalFields validates the optional semantic proposal fields when
// present. They are not required here: a new-parameter proposal is rejected by
// the Engine when they are missing (C5 M4), and an edge to an existing admitted
// contract may omit them (the catalog wins). A field that is present but
// malformed always fails closed.
func validateProposalFields(ct ParameterContract) error {
	return paramcatalog.ValidateProposalFields(paramcatalog.Parameter{
		ID:             ct.ID,
		SchemaVersion:  ct.SchemaVersion,
		DigestVersion:  ct.DigestVersion,
		Type:           ct.Type,
		Unit:           ct.Unit,
		Scope:          ct.Scope,
		Cardinality:    ct.Cardinality,
		EndpointKinds:  ct.EndpointKinds,
		Sensitivity:    ct.Sensitivity,
		Freshness:      ct.Freshness,
		Domain:         ct.Domain,
		Constraints:    ct.Constraints,
		ConceptRefs:    ct.ConceptRefs,
		Examples:       ct.Examples,
		WriteAuthority: ct.WriteAuthority,
	})
}

func validateProbe(m *Manifest, index int, probe *Probe, provides map[string]ParameterContract, packCaps map[Capability]struct{}) error {
	if strings.TrimSpace(probe.Parameter) == "" {
		return fmt.Errorf("pack manifest %s: probes[%d]: parameter required", m.ID, index)
	}
	contract, ok := provides[probe.Parameter]
	if !ok {
		return fmt.Errorf("pack manifest %s: probes[%d]: parameter %q is not in parameters.provides", m.ID, index, probe.Parameter)
	}
	if !IsProbeKind(probe.Kind) {
		return fmt.Errorf("pack manifest %s: probes[%d]: kind %q is not implemented (want sql_query|file_read|registry_read|wmi_query|command)", m.ID, index, probe.Kind)
	}
	if len(contract.EndpointKinds) > 0 && strings.TrimSpace(probe.EndpointKind) == "" {
		return fmt.Errorf("pack manifest %s: probes[%d]: endpointKind required for endpoint-scoped parameter %q", m.ID, index, probe.Parameter)
	}
	if probe.EndpointKind != "" && len(contract.EndpointKinds) > 0 && !containsString(contract.EndpointKinds, probe.EndpointKind) {
		return fmt.Errorf("pack manifest %s: probes[%d]: endpointKind %q is not declared by provides %q", m.ID, index, probe.EndpointKind, probe.Parameter)
	}
	if probe.Output == nil {
		return fmt.Errorf("pack manifest %s: probes[%d]: output mapping required", m.ID, index)
	}
	if probe.Output.Type == "" {
		return fmt.Errorf("pack manifest %s: probes[%d]: output.type required", m.ID, index)
	}
	if contract.Type != "" && probe.Output.Type != contract.Type {
		return fmt.Errorf("pack manifest %s: probes[%d]: output.type %q does not match provides type %q", m.ID, index, probe.Output.Type, contract.Type)
	}
	if probe.Timeout != "" {
		d, err := time.ParseDuration(probe.Timeout)
		if err != nil || d <= 0 || d > time.Minute {
			return fmt.Errorf("pack manifest %s: probes[%d]: timeout %q must be >0 and <=1m", m.ID, index, probe.Timeout)
		}
	}
	if probe.MaxBytes < 0 || probe.MaxBytes > 1<<20 {
		return fmt.Errorf("pack manifest %s: probes[%d]: maxBytes must be 0..1MiB", m.ID, index)
	}
	if probe.MaxRows < 0 || probe.MaxRows > 1000 {
		return fmt.Errorf("pack manifest %s: probes[%d]: maxRows must be 0..1000", m.ID, index)
	}
	if probe.Placement != "" && probe.Placement != "host" {
		return fmt.Errorf("pack manifest %s: probes[%d]: placement %q is not supported in v1 (host only)", m.ID, index, probe.Placement)
	}
	if err := validatePlatforms(probe.Platforms); err != nil {
		return fmt.Errorf("pack manifest %s: probes[%d]: %w", m.ID, index, err)
	}
	if _, err := capabilitySet(probe.Capabilities, packCaps); err != nil {
		return fmt.Errorf("pack manifest %s: probes[%d]: %w", m.ID, index, err)
	}
	var err error
	switch probe.Kind {
	case ProbeKindSQLQuery:
		err = validateSQLProbe(probe)
	case ProbeKindFileRead:
		err = validateFileProbe(probe)
	case ProbeKindRegistryRead:
		err = validateRegistryProbe(probe)
	case ProbeKindWMIQuery:
		err = validateWMIProbe(probe)
	case ProbeKindCommand:
		err = validateCommandProbe(probe)
	}
	if err != nil {
		return fmt.Errorf("pack manifest %s: probes[%d]: %w", m.ID, index, err)
	}
	return nil
}

func validateSQLProbe(probe *Probe) error {
	if strings.TrimSpace(probe.EndpointKind) == "" {
		return fmt.Errorf("endpointKind required for sql_query")
	}
	if strings.TrimSpace(probe.Query) == "" {
		return fmt.Errorf("query required")
	}
	if err := validateNoInterpolation("query", probe.Query); err != nil {
		return err
	}
	if err := validateReadOnlyQuery(probe.Query); err != nil {
		return err
	}
	if probe.Output.Column < 0 {
		return fmt.Errorf("output.column must be >= 0")
	}
	if probe.Output.Selector != "" || probe.Output.Pointer != "" {
		return fmt.Errorf("sql_query output must use column, not selector/pointer")
	}
	if err := rejectProbeFields(probe, "path", "hive", "key", "value", "view", "tool", "args", "namespace"); err != nil {
		return err
	}
	return validateProbeCapabilities(probe, CapStoreRead)
}

func validateFileProbe(probe *Probe) error {
	if strings.TrimSpace(probe.Path) == "" {
		return fmt.Errorf("path required")
	}
	if err := validateProbePath(probe.Path); err != nil {
		return err
	}
	if err := validateNoInterpolation("path", probe.Path); err != nil {
		return err
	}
	if probe.Output.Column != 0 {
		return fmt.Errorf("file_read output must use selector, not column")
	}
	if probe.MaxRows != 0 {
		return fmt.Errorf("file_read does not support maxRows")
	}
	if err := rejectProbeFields(probe, "query", "namespace", "hive", "key", "value", "view", "tool", "args"); err != nil {
		return err
	}
	switch probe.Output.Selector {
	case ProbeSelectorText, ProbeSelectorSHA256:
		if probe.Output.Pointer != "" {
			return fmt.Errorf("output.pointer is only valid with the json selector")
		}
	case ProbeSelectorVersion:
		if probe.Output.Pointer != "" {
			return fmt.Errorf("output.pointer is only valid with the json selector")
		}
		if len(probe.Platforms) == 0 {
			probe.Platforms = []string{"windows"}
		}
		if len(probe.Platforms) != 1 || probe.Platforms[0] != "windows" {
			return fmt.Errorf("the version selector requires the windows platform")
		}
	case ProbeSelectorJSON:
		if probe.Output.Pointer == "" {
			return fmt.Errorf("output.pointer required for the json selector")
		}
		if !strings.HasPrefix(probe.Output.Pointer, "/") {
			return fmt.Errorf("output.pointer %q must be an RFC 6901 pointer starting with /", probe.Output.Pointer)
		}
		if err := validateNoInterpolation("output.pointer", probe.Output.Pointer); err != nil {
			return err
		}
	default:
		return fmt.Errorf("output.selector %q is not supported (want text|json|sha256|version)", probe.Output.Selector)
	}
	return validateProbeCapabilities(probe, CapFSRead)
}

func validateRegistryProbe(probe *Probe) error {
	switch strings.ToUpper(strings.TrimSpace(probe.Hive)) {
	case "HKLM", "HKCU":
	default:
		return fmt.Errorf("hive %q is not supported (want HKLM|HKCU)", probe.Hive)
	}
	if strings.TrimSpace(probe.Key) == "" {
		return fmt.Errorf("key required")
	}
	if err := validateNoInterpolation("key", probe.Key); err != nil {
		return err
	}
	if err := validateNoInterpolation("value", probe.Value); err != nil {
		return err
	}
	switch strings.TrimSpace(probe.View) {
	case "", "32", "64":
	default:
		return fmt.Errorf("view %q is not supported (want 32|64)", probe.View)
	}
	if probe.Output.Column != 0 || probe.Output.Selector != "" || probe.Output.Pointer != "" {
		return fmt.Errorf("registry_read output must use type only")
	}
	if probe.MaxRows != 0 {
		return fmt.Errorf("registry_read does not support maxRows")
	}
	if err := rejectProbeFields(probe, "path", "query", "namespace", "tool", "args"); err != nil {
		return err
	}
	if len(probe.Platforms) == 0 {
		probe.Platforms = []string{"windows"}
	}
	if len(probe.Platforms) != 1 || probe.Platforms[0] != "windows" {
		return fmt.Errorf("registry_read requires the windows platform")
	}
	return validateProbeCapabilities(probe, CapOSRead)
}

func validateWMIProbe(probe *Probe) error {
	if strings.TrimSpace(probe.Namespace) == "" {
		probe.Namespace = `root\cimv2`
	}
	if err := validateNoInterpolation("namespace", probe.Namespace); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(probe.Namespace)) {
	case `root\cimv2`, `root\wmi`, `root\standardcimv2`:
	default:
		return fmt.Errorf("namespace %q is not admitted (want root\\cimv2|root\\wmi|root\\standardcimv2)", probe.Namespace)
	}
	if strings.TrimSpace(probe.Query) == "" {
		return fmt.Errorf("query required")
	}
	if err := validateNoInterpolation("query", probe.Query); err != nil {
		return err
	}
	if err := validateWMIQuery(probe.Query); err != nil {
		return err
	}
	if probe.Output.Column < 0 {
		return fmt.Errorf("output.column must be >= 0")
	}
	if probe.Output.Selector != "" || probe.Output.Pointer != "" {
		return fmt.Errorf("wmi_query output must use column, not selector/pointer")
	}
	if probe.MaxRows != 0 {
		return fmt.Errorf("wmi_query does not support maxRows")
	}
	if err := rejectProbeFields(probe, "path", "hive", "key", "value", "view", "tool", "args"); err != nil {
		return err
	}
	if len(probe.Platforms) == 0 {
		probe.Platforms = []string{"windows"}
	}
	if len(probe.Platforms) != 1 || probe.Platforms[0] != "windows" {
		return fmt.Errorf("wmi_query requires the windows platform")
	}
	return validateProbeCapabilities(probe, CapOSRead)
}

func validateCommandProbe(probe *Probe) error {
	if strings.TrimSpace(probe.Tool) == "" {
		return fmt.Errorf("tool required")
	}
	if err := validateNamePart(probe.Tool); err != nil {
		return fmt.Errorf("tool: %w", err)
	}
	if err := validateNoInterpolation("tool", probe.Tool); err != nil {
		return err
	}
	if len(probe.Args) > 32 {
		return fmt.Errorf("args has %d entries, limit 32", len(probe.Args))
	}
	for i, arg := range probe.Args {
		if len(arg) > 4096 {
			return fmt.Errorf("args[%d] is longer than 4096 bytes", i)
		}
		if err := validateNoInterpolation(fmt.Sprintf("args[%d]", i), arg); err != nil {
			return err
		}
	}
	if probe.Output.Column != 0 {
		return fmt.Errorf("command output must use selector, not column")
	}
	if probe.MaxRows != 0 {
		return fmt.Errorf("command does not support maxRows")
	}
	if err := rejectProbeFields(probe, "query", "namespace", "path", "hive", "key", "value", "view"); err != nil {
		return err
	}
	switch probe.Output.Selector {
	case ProbeSelectorText:
		if probe.Output.Pointer != "" {
			return fmt.Errorf("output.pointer is only valid with the json selector")
		}
	case ProbeSelectorJSON:
		if probe.Output.Pointer == "" {
			return fmt.Errorf("output.pointer required for the json selector")
		}
		if !strings.HasPrefix(probe.Output.Pointer, "/") {
			return fmt.Errorf("output.pointer %q must be an RFC 6901 pointer starting with /", probe.Output.Pointer)
		}
		if err := validateNoInterpolation("output.pointer", probe.Output.Pointer); err != nil {
			return err
		}
	default:
		return fmt.Errorf("output.selector %q is not supported (want text|json)", probe.Output.Selector)
	}
	return validateProbeCapabilities(probe, CapToolRun)
}

func validateProbeCapabilities(probe *Probe, required Capability) error {
	caps, err := capabilitySet(probe.Capabilities, nil)
	if err != nil {
		return err
	}
	if _, ok := caps[required]; !ok {
		return fmt.Errorf("%s requires %s capability", probe.Kind, required)
	}
	for cap := range caps {
		switch cap {
		case required, CapEmitEvidence:
		default:
			return fmt.Errorf("capability %q is not allowed for a read-only probe (fail-closed)", cap)
		}
	}
	return nil
}

func rejectProbeFields(probe *Probe, fields ...string) error {
	for _, field := range fields {
		switch field {
		case "query":
			if probe.Query != "" {
				return fmt.Errorf("%s does not support query", probe.Kind)
			}
		case "namespace":
			if probe.Namespace != "" {
				return fmt.Errorf("%s does not support namespace", probe.Kind)
			}
		case "path":
			if probe.Path != "" {
				return fmt.Errorf("%s does not support path", probe.Kind)
			}
		case "hive":
			if probe.Hive != "" {
				return fmt.Errorf("%s does not support hive", probe.Kind)
			}
		case "key":
			if probe.Key != "" {
				return fmt.Errorf("%s does not support key", probe.Kind)
			}
		case "value":
			if probe.Value != "" {
				return fmt.Errorf("%s does not support value", probe.Kind)
			}
		case "view":
			if probe.View != "" {
				return fmt.Errorf("%s does not support view", probe.Kind)
			}
		case "tool":
			if probe.Tool != "" {
				return fmt.Errorf("%s does not support tool", probe.Kind)
			}
		case "args":
			if len(probe.Args) > 0 {
				return fmt.Errorf("%s does not support args", probe.Kind)
			}
		}
	}
	return nil
}

func validatePlatforms(platforms []string) error {
	seen := make(map[string]struct{}, len(platforms))
	for _, platform := range platforms {
		switch platform {
		case "windows", "linux", "darwin":
		default:
			return fmt.Errorf("platform %q is not supported (want windows|linux|darwin)", platform)
		}
		if _, dup := seen[platform]; dup {
			return fmt.Errorf("duplicate platform %q", platform)
		}
		seen[platform] = struct{}{}
	}
	return nil
}

func validateProbePath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("path is empty (fail-closed)")
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("path contains NUL (fail-closed)")
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) {
		return fmt.Errorf("path %q uses a Windows device namespace (fail-closed)", p)
	}
	for _, segment := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == ".." {
			return fmt.Errorf("path %q contains a traversal segment (fail-closed)", p)
		}
	}
	if strings.HasPrefix(p, "/") {
		return nil
	}
	if len(p) >= 3 && isASCIIAlpha(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return nil
	}
	if strings.HasPrefix(p, `\\`) {
		return nil
	}
	return fmt.Errorf("path %q must be absolute (drive letter, UNC, or POSIX /)", p)
}

func isASCIIAlpha(r byte) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func validateNoInterpolation(field, value string) error {
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("%s contains NUL (fail-closed)", field)
	}
	for _, marker := range []string{"{{", "}}", "${", "$("} {
		if strings.Contains(value, marker) {
			return fmt.Errorf("%s contains interpolation marker %q (fail-closed)", field, marker)
		}
	}
	return nil
}

func validateReadOnlyQuery(query string) error {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return fmt.Errorf("query is empty")
	}
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "SELECT ") && !strings.HasPrefix(upper, "WITH ") {
		return fmt.Errorf("query must start with SELECT or WITH (read-only, fail-closed)")
	}
	if strings.Contains(trimmed, ";") {
		return fmt.Errorf("query must be a single statement (no ';')")
	}
	if strings.Contains(trimmed, "--") || strings.Contains(trimmed, "/*") {
		return fmt.Errorf("query comments are not allowed (fail-closed)")
	}
	return nil
}

// validateWMIQuery accepts one fixed scalar SELECT and rejects expressions,
// multiple columns, comments, and statement chaining. The selected property is
// returned by WMIProperty for the Agent's native IWbemClassObject.Get call.
func validateWMIQuery(query string) error {
	trimmed := strings.TrimSpace(query)
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "SELECT ") {
		return fmt.Errorf("query must start with SELECT (fail-closed)")
	}
	if strings.Contains(trimmed, ";") {
		return fmt.Errorf("query must be a single statement (no ';')")
	}
	if strings.Contains(trimmed, "--") || strings.Contains(trimmed, "/*") {
		return fmt.Errorf("query comments are not allowed (fail-closed)")
	}
	_, err := WMIProperty(query)
	return err
}

// WMIProperty extracts the single selected property from a fixed WQL query.
// Only simple identifiers and "identifier AS alias" are admitted.
func WMIProperty(query string) (string, error) {
	trimmed := strings.TrimSpace(query)
	upper := strings.ToUpper(trimmed)
	if !strings.HasPrefix(upper, "SELECT ") {
		return "", fmt.Errorf("query must start with SELECT (fail-closed)")
	}
	rest := strings.TrimSpace(trimmed[len("SELECT "):])
	from := strings.Index(strings.ToUpper(rest), " FROM ")
	if from <= 0 {
		return "", fmt.Errorf("query must select one column FROM a class")
	}
	selected := strings.TrimSpace(rest[:from])
	if selected == "" || selected == "*" || strings.Contains(selected, ",") {
		return "", fmt.Errorf("query must select exactly one scalar column")
	}
	fields := strings.Fields(selected)
	var property string
	switch len(fields) {
	case 1:
		property = fields[0]
	case 3:
		if !strings.EqualFold(fields[1], "AS") {
			return "", fmt.Errorf("query must select exactly one scalar column")
		}
		property = fields[2]
	default:
		return "", fmt.Errorf("query must select exactly one scalar column")
	}
	if !isIdentifier(property) {
		return "", fmt.Errorf("selected property %q must be a simple identifier", property)
	}
	return property, nil
}

func isIdentifier(s string) bool {
	if s == "" || !isASCIIAlpha(s[0]) && s[0] != '_' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlpha(c) && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func validateHandlerOp(m *Manifest, h *Handler) error {
	if strings.HasPrefix(h.Op, "ext.") {
		prefix := m.ID + ":"
		if !strings.HasPrefix(h.Op, prefix) {
			return fmt.Errorf("pack manifest %s: handler %q: extension op %q must belong to pack %s", m.ID, h.ID, h.Op, m.ID)
		}
		local := strings.TrimPrefix(h.Op, prefix)
		if err := validateNamePart(local); err != nil {
			return fmt.Errorf("pack manifest %s: handler %q: op %q: %w", m.ID, h.ID, h.Op, err)
		}
		found := false
		for _, op := range m.Ops {
			if op.ID == h.Op {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("pack manifest %s: handler %q: op %q is not declared in this pack's ops", m.ID, h.ID, h.Op)
		}
		if len(h.Match) > 0 {
			return fmt.Errorf("pack manifest %s: handler %q: match is not allowed for extension op %q", m.ID, h.ID, h.Op)
		}
		return nil
	}

	op, ok := opcatalog.Lookup(h.Op)
	if !ok {
		return fmt.Errorf("pack manifest %s: handler %q: unknown core op %q", m.ID, h.ID, h.Op)
	}
	if op.Class != opcatalog.ClassHandlerBacked {
		return fmt.Errorf("pack manifest %s: handler %q: core op %q is %s, not handler-backed (packs cannot override native ops)", m.ID, h.ID, h.Op, op.Class)
	}
	if len(h.Match) > MaxMatchKeys {
		return fmt.Errorf("pack manifest %s: handler %q: match has %d keys, limit %d", m.ID, h.ID, len(h.Match), MaxMatchKeys)
	}
	for key := range h.Match {
		allowed := false
		for _, selector := range op.SelectorKeys {
			if key == selector {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("pack manifest %s: handler %q: match key %q is not a selector key for op %q", m.ID, h.ID, key, h.Op)
		}
	}
	return nil
}

func capabilitySet(raw []string, packCaps map[Capability]struct{}) (map[Capability]struct{}, error) {
	out := make(map[Capability]struct{}, len(raw))
	for _, name := range raw {
		c, ok := ParseCapability(name)
		if !ok {
			return nil, fmt.Errorf("unknown capability %q (fail-closed)", name)
		}
		if packCaps != nil {
			if _, ok := packCaps[c]; !ok {
				return nil, fmt.Errorf("capability %q is not declared at pack level (fail-closed)", name)
			}
		}
		out[c] = struct{}{}
	}
	return out, nil
}

func validatePackID(id string) error {
	if !strings.HasPrefix(id, "ext.") {
		return fmt.Errorf("pack id %q must start with ext. (fail-closed)", id)
	}
	parts := strings.Split(id, ".")
	if len(parts) < 3 {
		return fmt.Errorf("pack id %q must be ext.<publisher>.<name> (fail-closed)", id)
	}
	for _, part := range parts {
		if err := validateNamePart(part); err != nil {
			return fmt.Errorf("pack id %q: %w", id, err)
		}
	}
	return nil
}

func validateExtID(id, packID string) error {
	prefix := packID + ":"
	if !strings.HasPrefix(id, prefix) {
		return fmt.Errorf("id %q must be %s<localId> (fail-closed)", id, prefix)
	}
	local := strings.TrimPrefix(id, prefix)
	if err := validateNamePart(local); err != nil {
		return fmt.Errorf("id %q: %w", id, err)
	}
	return nil
}

// validateNamePart enforces [A-Za-z0-9._-]+ with at least one character.
func validateNamePart(s string) error {
	if s == "" {
		return fmt.Errorf("name is empty")
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-':
		default:
			return fmt.Errorf("name %q contains forbidden character %q", s, r)
		}
	}
	return nil
}

// validateBundlePath enforces relative, clean, slash-separated paths with no
// traversal or absolute prefixes.
func validateBundlePath(p string) error {
	if p == "" {
		return fmt.Errorf("path is empty (fail-closed)")
	}
	if strings.Contains(p, "\\") {
		return fmt.Errorf("path %q must use '/' separators (fail-closed)", p)
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("path %q contains NUL (fail-closed)", p)
	}
	if strings.HasPrefix(p, "/") {
		return fmt.Errorf("path %q must be relative (fail-closed)", p)
	}
	if len(p) >= 2 && p[1] == ':' {
		return fmt.Errorf("path %q must not carry a drive letter (fail-closed)", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("path %q is not clean (fail-closed)", p)
	}
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return fmt.Errorf("path %q escapes the bundle root (fail-closed)", p)
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return fmt.Errorf("path %q contains an empty or traversal segment (fail-closed)", p)
		}
	}
	return nil
}

func canonicalMatch(match map[string]string) string {
	if len(match) == 0 {
		return ""
	}
	keys := make([]string, 0, len(match))
	for key := range match {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(match[key])
		b.WriteByte('\x00')
	}
	return b.String()
}
