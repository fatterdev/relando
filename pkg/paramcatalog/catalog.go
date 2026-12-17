// Package paramcatalog is the canonical parameter catalog for the probe /
// executor supply chain (D1, D10). The catalog is the source of truth for the
// matcher vocabulary, the Portal, publish validation, and provider contracts.
//
// The document is content-addressed: Canonical renders the deterministic
// compact JSON and Digest hashes it. A parameter id may appear at several
// schemaVersions; at most one version per id is active, and Lookup resolves
// that active version while LookupVersion resolves a pinned contract.
//
// The matcher vocabulary is generated from catalog.json by
// cmd/genvocab; do not hand-edit pkg/matcher/vocabulary_gen.go.
package paramcatalog

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed catalog.json
var catalogJSON []byte

//go:embed catalog_v1.json
var catalogV1JSON []byte

// Document schema versions. SchemaVersion is the current embedded-floor
// document shape (SR4 moved the floor to v2); SchemaVersionV1 is the frozen v1
// document shape that catalog_v1.json keeps as the rollback source. Both are
// accepted by Parse/Validate.
const (
	SchemaVersionV1 = 1
	SchemaVersionV2 = 2
	SchemaVersion   = SchemaVersionV2
)

// Contract digest versions. A v1 contract omits DigestVersion; a v2 contract
// sets it to DigestVersionV2. DigestVersion is immutable per (id, schemaVersion).
const (
	DigestVersionV1 = 1
	DigestVersionV2 = 2
)

// v2 constraint bounds.
const (
	MaxEnumValues  = 256
	MaxConceptRefs = 16
	MaxExamples    = 16
)

// String formats accepted by Constraints.Format.
const (
	FormatHostname = "hostname"
	FormatURI      = "uri"
	FormatSemver   = "semver"
)

// Parameter types (D1/D2 contract vocabulary).
const (
	TypeInteger  = "integer"
	TypeVersion  = "version"
	TypeString   = "string"
	TypeBoolean  = "boolean"
	TypeEnum     = "enum"
	TypeDuration = "duration"
	TypeJSON     = "json"
)

// Scopes and cardinality.
const (
	ScopeHost     = "host"
	ScopeEndpoint = "endpoint"
	ScopeDatabase = "database"
	ScopeTenant   = "tenant"
	ScopeGlobal   = "global"

	CardinalityOne         = "one"
	CardinalityMany        = "many"
	CardinalityPerEndpoint = "per-endpoint"
)

// Parameter kinds.
const (
	KindObserved = "observed"
	KindDerived  = "derived"
	KindManual   = "manual"
	KindExpected = "expected"
	KindInternal = "internal"
)

// Sensitivities.
const (
	SensitivityPublic         = "public"
	SensitivityInternal       = "internal"
	SensitivitySensitive      = "sensitive"
	SensitivitySecretAdjacent = "secret-adjacent"
)

// Lifecycle states.
const (
	LifecycleActive     = "active"
	LifecycleDeprecated = "deprecated"
	LifecycleRetired    = "retired"
)

// Alias lifecycles. Active and deprecated aliases resolve for the matcher; a
// retired alias is omitted from the alias table and never resolves (P9).
const (
	AliasLifecycleActive     = "active"
	AliasLifecycleDeprecated = "deprecated"
	AliasLifecycleRetired    = "retired"
)

// Write authorities.
const (
	WriteAuthorityProbeOnly = "probe-only"
	WriteAuthorityExecutor  = "executor"
	WriteAuthorityJournal   = "journal"
	WriteAuthorityManual    = "manual"
	WriteAuthorityInternal  = "internal"
)

// ControlDimRebootPending is an advance control key, not a predicate dim.
const ControlDimRebootPending = "rebootPending"

// Constraints is the v2 type-specific constraint object. A field is only
// meaningful for the types documented in the SR spec; validation rejects a key
// that does not apply to the declared type.
type Constraints struct {
	Pattern     string   `json:"pattern,omitempty"`
	Min         *int64   `json:"min,omitempty"`
	Max         *int64   `json:"max,omitempty"`
	MinLength   *int     `json:"minLength,omitempty"`
	MaxLength   *int     `json:"maxLength,omitempty"`
	Values      []string `json:"values,omitempty"`
	Format      string   `json:"format,omitempty"`
	MinDuration string   `json:"minDuration,omitempty"`
	MaxDuration string   `json:"maxDuration,omitempty"`
}

// Empty reports whether the constraint object carries no constraint. An empty
// object is normalized to absent by Canonical.
func (c *Constraints) Empty() bool {
	return c == nil || (c.Pattern == "" &&
		c.Min == nil && c.Max == nil &&
		c.MinLength == nil && c.MaxLength == nil &&
		c.Values == nil &&
		c.Format == "" &&
		c.MinDuration == "" && c.MaxDuration == "")
}

// ConceptRef is traceability metadata: an external system term, standard or
// documentation link. It is not part of the contract digest.
type ConceptRef struct {
	System string `json:"system"`
	ID     string `json:"id"`
	URL    string `json:"url,omitempty"`
}

// Parameter is one catalogued contract. The same ID may be present at several
// schemaVersions; at most one of them may be active.
type Parameter struct {
	ID             string       `json:"id"`
	DisplayName    string       `json:"displayName"`
	Description    string       `json:"description"`
	SchemaVersion  int          `json:"schemaVersion"`
	DigestVersion  int          `json:"digestVersion,omitempty"`
	Type           string       `json:"type"`
	Unit           string       `json:"unit,omitempty"`
	Domain         string       `json:"domain,omitempty"`
	Constraints    *Constraints `json:"constraints,omitempty"`
	ConceptRefs    []ConceptRef `json:"conceptRefs,omitempty"`
	Examples       []any        `json:"examples,omitempty"`
	Cardinality    string       `json:"cardinality"`
	Scope          string       `json:"scope"`
	EndpointKinds  []string     `json:"endpointKinds,omitempty"`
	Kind           string       `json:"kind"`
	Sensitivity    string       `json:"sensitivity"`
	Owner          string       `json:"owner"`
	Freshness      string       `json:"freshness,omitempty"`
	Lifecycle      string       `json:"lifecycle"`
	ReplacedBy     int          `json:"replacedBy,omitempty"`
	WriteAuthority string       `json:"writeAuthority"`
}

// RequiresV2Document reports whether a contract needs the v2 document shape.
// A v2 contract (DigestVersion 2) and the v2-only fields (constraints,
// conceptRefs, examples) do; a v1 contract carrying only v1 fields, including a
// free-text unit, stays valid in a v1 document. The admission document builder
// and the proposal validator share this predicate so a v1 base is raised only
// when the contract set actually uses the v2 shape.
func RequiresV2Document(p Parameter) bool {
	return p.DigestVersion == DigestVersionV2 ||
		p.Constraints != nil || p.ConceptRefs != nil || p.Examples != nil
}

// Alias is one matcher alias mapping with its lifecycle. Aliases are single
// hop: From is a legacy dim spelling and To is the canonical dim it resolves
// to.
type Alias struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Lifecycle string `json:"lifecycle"`
}

// FreshnessDuration parses the TTL. An empty freshness returns 0, false.
func (p Parameter) FreshnessDuration() (time.Duration, bool) {
	if strings.TrimSpace(p.Freshness) == "" {
		return 0, false
	}
	d, err := time.ParseDuration(p.Freshness)
	if err != nil || d <= 0 {
		return 0, false
	}
	return d, true
}

// Catalog is the canonical document.
//
// AliasList is the document `aliases` array. A nil slice means the key was
// absent, in which case the alias table is derived from the legacy
// matcherAliases map with lifecycle active. A non-nil (possibly empty) slice is
// authoritative. The field is not named Aliases because Catalog keeps the
// Aliases method for the matcher projection.
type Catalog struct {
	SchemaVersion  int               `json:"schemaVersion"`
	Parameters     []Parameter       `json:"parameters"`
	LegacyDims     []string          `json:"legacyDims"`
	AliasList      []Alias           `json:"aliases,omitempty"`
	MatcherAliases map[string]string `json:"matcherAliases,omitempty"`
	LegacyAliases  []string          `json:"legacyAliases,omitempty"`

	byKey  map[paramKey]Parameter
	active map[string]Parameter
	dims   []string
}

// paramKey is the immutable unit of the catalog: one parameter contract.
type paramKey struct {
	id      string
	version int
}

var (
	loadOnce sync.Once
	loaded   *Catalog
	loadErr  error

	loadV1Once sync.Once
	loadedV1   *Catalog
	loadV1Err  error
)

// Load returns the embedded catalog. The result is read-only.
func Load() (*Catalog, error) {
	loadOnce.Do(func() {
		loaded, loadErr = Parse(catalogJSON)
	})
	return loaded, loadErr
}

// LoadV1Floor returns the previous embedded v1 floor (catalog_v1.json). It is
// the rollback source for the SR4 v2 floor migration: the bytes and the digest
// are frozen, so an operator can reactivate the v1 revision after a downgrade.
// The result is read-only.
func LoadV1Floor() (*Catalog, error) {
	loadV1Once.Do(func() {
		loadedV1, loadV1Err = Parse(catalogV1JSON)
	})
	return loadedV1, loadV1Err
}

// V1FloorVersion returns the canonical digest of the previous embedded v1
// floor. It is the detector the store floor migration uses to recognize the
// revision it may migrate.
func V1FloorVersion() string {
	c, err := LoadV1Floor()
	if err != nil {
		return ""
	}
	return CanonicalDigest(c)
}

// Parse decodes and validates a catalog document.
func Parse(data []byte) (*Catalog, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("parameter catalog: empty document (fail-closed)")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Catalog
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parameter catalog: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("parameter catalog: trailing JSON content (fail-closed)")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.index()
	return &c, nil
}

// index builds the lookup projections. Dims is the active parameter set plus
// the explicit legacy dims: a deprecated-only id is not a matcher dim, while a
// deprecated version alongside an active one contributes the id once.
func (c *Catalog) index() {
	c.byKey = make(map[paramKey]Parameter, len(c.Parameters))
	c.active = make(map[string]Parameter, len(c.Parameters))
	seen := make(map[string]struct{}, len(c.Parameters)+len(c.LegacyDims))
	for _, p := range c.Parameters {
		c.byKey[paramKey{id: p.ID, version: p.SchemaVersion}] = p
		if p.Lifecycle == LifecycleActive {
			c.active[p.ID] = p
			seen[p.ID] = struct{}{}
		}
	}
	for _, d := range c.LegacyDims {
		seen[d] = struct{}{}
	}
	c.dims = make([]string, 0, len(seen))
	for d := range seen {
		c.dims = append(c.dims, d)
	}
	sort.Strings(c.dims)
}

var paramIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z0-9]+)+$`)

// Validate enforces the catalog document contract: unique (id, schemaVersion),
// at most one active version per id, and a well-formed single-hop alias table.
func (c *Catalog) Validate() error {
	if c == nil {
		return fmt.Errorf("parameter catalog: nil catalog (fail-closed)")
	}
	if c.SchemaVersion != SchemaVersionV1 && c.SchemaVersion != SchemaVersionV2 {
		return fmt.Errorf("parameter catalog: unsupported schemaVersion %d (want %d or %d)", c.SchemaVersion, SchemaVersionV1, SchemaVersionV2)
	}
	byKey := make(map[paramKey]struct{}, len(c.Parameters))
	active := make(map[string]struct{}, len(c.Parameters))
	paramIDs := make(map[string]struct{}, len(c.Parameters))
	for i, p := range c.Parameters {
		if c.SchemaVersion == SchemaVersionV1 &&
			(p.Constraints != nil || p.ConceptRefs != nil || p.Examples != nil || p.DigestVersion == DigestVersionV2) {
			return fmt.Errorf("parameter catalog: parameters[%d]: parameter %q: document schemaVersion 1 does not allow v2 fields (fail-closed)", i, p.ID)
		}
		if err := validateParameter(p); err != nil {
			return fmt.Errorf("parameter catalog: parameters[%d]: %w", i, err)
		}
		key := paramKey{id: p.ID, version: p.SchemaVersion}
		if _, dup := byKey[key]; dup {
			return fmt.Errorf("parameter catalog: duplicate parameter (%q, schemaVersion %d)", p.ID, p.SchemaVersion)
		}
		byKey[key] = struct{}{}
		if p.Lifecycle == LifecycleActive {
			if _, dup := active[p.ID]; dup {
				return fmt.Errorf("parameter catalog: parameter %q has more than one active schemaVersion (fail-closed)", p.ID)
			}
			active[p.ID] = struct{}{}
		}
		paramIDs[p.ID] = struct{}{}
	}
	legacy := make(map[string]struct{}, len(c.LegacyDims))
	for _, d := range c.LegacyDims {
		if strings.TrimSpace(d) == "" {
			return fmt.Errorf("parameter catalog: empty legacy dim (fail-closed)")
		}
		if _, dup := legacy[d]; dup {
			return fmt.Errorf("parameter catalog: duplicate legacy dim %q", d)
		}
		if _, dup := paramIDs[d]; dup {
			return fmt.Errorf("parameter catalog: legacy dim %q collides with a parameter", d)
		}
		legacy[d] = struct{}{}
	}
	// A known dim is an active parameter id or an explicit legacy dim. A
	// deprecated-only id is not a dim (fail closed for predicates), while a
	// deprecated version alongside an active one keeps the id known.
	knownDim := func(dim string) bool {
		if _, ok := active[dim]; ok {
			return true
		}
		_, ok := legacy[dim]
		return ok
	}
	aliases := c.effectiveAliases()
	seenAlias := make(map[[2]string]struct{}, len(aliases))
	sources := make(map[string]struct{}, len(aliases))
	for _, a := range aliases {
		if err := oneOf("alias lifecycle", a.Lifecycle, AliasLifecycleActive, AliasLifecycleDeprecated, AliasLifecycleRetired); err != nil {
			return fmt.Errorf("parameter catalog: alias %q -> %q: %w", a.From, a.To, err)
		}
		if strings.TrimSpace(a.From) == "" || strings.TrimSpace(a.To) == "" {
			return fmt.Errorf("parameter catalog: alias with an empty source or target (fail-closed)")
		}
		if a.From == a.To {
			return fmt.Errorf("parameter catalog: alias %q maps to itself", a.From)
		}
		if !knownDim(a.From) {
			return fmt.Errorf("parameter catalog: alias %q is not a known dim", a.From)
		}
		if !knownDim(a.To) {
			return fmt.Errorf("parameter catalog: alias %q target %q is not a known dim", a.From, a.To)
		}
		if _, isParameter := paramIDs[a.From]; isParameter {
			return fmt.Errorf("parameter catalog: parameter %q must not be an alias source (fail-closed)", a.From)
		}
		pair := [2]string{a.From, a.To}
		if _, dup := seenAlias[pair]; dup {
			return fmt.Errorf("parameter catalog: duplicate alias %q -> %q", a.From, a.To)
		}
		if _, dup := sources[a.From]; dup {
			return fmt.Errorf("parameter catalog: alias source %q maps to more than one target (fail-closed)", a.From)
		}
		seenAlias[pair] = struct{}{}
		sources[a.From] = struct{}{}
	}
	for _, a := range aliases {
		if _, chain := sources[a.To]; chain {
			return fmt.Errorf("parameter catalog: alias %q -> %q is a chain (fail-closed)", a.From, a.To)
		}
	}
	for _, alias := range c.LegacyAliases {
		if !knownDim(alias) {
			return fmt.Errorf("parameter catalog: legacy alias %q is not a known dim", alias)
		}
	}
	return nil
}

// effectiveAliases returns the authoritative alias list. The `aliases` array
// wins when present (a non-nil slice, including an explicit empty array);
// otherwise the legacy matcherAliases map is derived as lifecycle active. The
// legacyAliases list is a legacy *dim* declaration (dbEngineVersion) and is
// never turned into an alias mapping.
func (c *Catalog) effectiveAliases() []Alias {
	if c == nil {
		return nil
	}
	if c.AliasList != nil {
		return append([]Alias(nil), c.AliasList...)
	}
	if len(c.MatcherAliases) == 0 {
		return nil
	}
	out := make([]Alias, 0, len(c.MatcherAliases))
	for from, to := range c.MatcherAliases {
		out = append(out, Alias{From: from, To: to, Lifecycle: AliasLifecycleActive})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

func validateParameter(p Parameter) error {
	if !paramIDPattern.MatchString(p.ID) {
		return fmt.Errorf("id %q must be lowercase dotted (fail-closed)", p.ID)
	}
	if strings.TrimSpace(p.DisplayName) == "" {
		return fmt.Errorf("parameter %q: displayName required", p.ID)
	}
	if p.SchemaVersion < 1 {
		return fmt.Errorf("parameter %q: schemaVersion must be >= 1", p.ID)
	}
	if err := oneOf("type", p.Type, TypeInteger, TypeVersion, TypeString, TypeBoolean, TypeEnum, TypeDuration, TypeJSON); err != nil {
		return fmt.Errorf("parameter %q: %w", p.ID, err)
	}
	if err := oneOf("scope", p.Scope, ScopeHost, ScopeEndpoint, ScopeDatabase, ScopeTenant, ScopeGlobal); err != nil {
		return fmt.Errorf("parameter %q: %w", p.ID, err)
	}
	if err := oneOf("cardinality", p.Cardinality, CardinalityOne, CardinalityMany, CardinalityPerEndpoint); err != nil {
		return fmt.Errorf("parameter %q: %w", p.ID, err)
	}
	if err := oneOf("kind", p.Kind, KindObserved, KindDerived, KindManual, KindExpected, KindInternal); err != nil {
		return fmt.Errorf("parameter %q: %w", p.ID, err)
	}
	if err := oneOf("sensitivity", p.Sensitivity, SensitivityPublic, SensitivityInternal, SensitivitySensitive, SensitivitySecretAdjacent); err != nil {
		return fmt.Errorf("parameter %q: %w", p.ID, err)
	}
	if err := oneOf("lifecycle", p.Lifecycle, LifecycleActive, LifecycleDeprecated, LifecycleRetired); err != nil {
		return fmt.Errorf("parameter %q: %w", p.ID, err)
	}
	if err := oneOf("writeAuthority", p.WriteAuthority, WriteAuthorityProbeOnly, WriteAuthorityExecutor, WriteAuthorityJournal, WriteAuthorityManual, WriteAuthorityInternal); err != nil {
		return fmt.Errorf("parameter %q: %w", p.ID, err)
	}
	if strings.TrimSpace(p.Owner) == "" {
		return fmt.Errorf("parameter %q: owner required (C1)", p.ID)
	}
	if p.ReplacedBy != 0 {
		if p.ReplacedBy < 1 {
			return fmt.Errorf("parameter %q: replacedBy must be >= 1", p.ID)
		}
		if p.ReplacedBy == p.SchemaVersion {
			return fmt.Errorf("parameter %q: replacedBy must differ from schemaVersion", p.ID)
		}
	}
	if p.Scope == ScopeEndpoint && len(p.EndpointKinds) == 0 {
		return fmt.Errorf("parameter %q: endpointKinds required for endpoint scope", p.ID)
	}
	if p.Kind == KindObserved {
		if _, ok := p.FreshnessDuration(); !ok {
			return fmt.Errorf("parameter %q: observed parameters require a positive freshness", p.ID)
		}
	} else if strings.TrimSpace(p.Freshness) != "" {
		if _, ok := p.FreshnessDuration(); !ok {
			return fmt.Errorf("parameter %q: freshness %q is invalid", p.ID, p.Freshness)
		}
	}
	kindSeen := make(map[string]struct{}, len(p.EndpointKinds))
	for _, kind := range p.EndpointKinds {
		if strings.TrimSpace(kind) == "" {
			return fmt.Errorf("parameter %q: empty endpoint kind", p.ID)
		}
		if _, dup := kindSeen[kind]; dup {
			return fmt.Errorf("parameter %q: duplicate endpoint kind %q", p.ID, kind)
		}
		kindSeen[kind] = struct{}{}
	}
	if err := validateSemanticFields(p); err != nil {
		return fmt.Errorf("parameter %q: %w", p.ID, err)
	}
	return nil
}

func oneOf(field, value string, allowed ...string) error {
	for _, candidate := range allowed {
		if value == candidate {
			return nil
		}
	}
	return fmt.Errorf("%s %q is not one of %v (fail-closed)", field, value, allowed)
}

// ValidateParameter runs the single-contract checks of the catalog document on
// one Parameter that is not (yet) part of a served document. It is the shared
// validator for a proposal (C5/M3/M4, I5): the store's proposal writer and the
// pack-proposal publish gate must not drift into two rule sets.
func ValidateParameter(p Parameter) error {
	return validateParameter(p)
}

// Lookup returns the active version of a parameter id. An id with no active
// version is not found (fail closed); callers resolving a pinned contract use
// LookupVersion.
func (c *Catalog) Lookup(id string) (Parameter, bool) {
	if c == nil {
		return Parameter{}, false
	}
	if c.active != nil {
		p, ok := c.active[id]
		return p, ok
	}
	for _, p := range c.Parameters {
		if p.ID == id && p.Lifecycle == LifecycleActive {
			return p, true
		}
	}
	return Parameter{}, false
}

// LookupVersion returns one exact parameter contract by id and schemaVersion,
// regardless of lifecycle. A deprecated version remains resolvable so existing
// locks and pinned provider edges keep validating.
func (c *Catalog) LookupVersion(id string, schemaVersion int) (Parameter, bool) {
	if c == nil {
		return Parameter{}, false
	}
	if c.byKey != nil {
		p, ok := c.byKey[paramKey{id: id, version: schemaVersion}]
		return p, ok
	}
	for _, p := range c.Parameters {
		if p.ID == id && p.SchemaVersion == schemaVersion {
			return p, true
		}
	}
	return Parameter{}, false
}

// KnownDim reports whether dim is an active parameter id or an explicit legacy
// compatibility dim. A deprecated-only id is not a known dim.
func (c *Catalog) KnownDim(dim string) bool {
	if c == nil {
		return false
	}
	if _, ok := c.Lookup(dim); ok {
		return true
	}
	for _, legacy := range c.LegacyDims {
		if legacy == dim {
			return true
		}
	}
	return false
}

// ParameterForDim resolves a matcher dimension to a catalogued parameter.
// Exact active ids win. A legacy alias spelling declared in legacyAliases (for
// example dbEngineVersion -> db.engine.version) resolves to the unique active
// parameter whose id has the same normalized form; anything else is not a
// catalogued parameter. The collection projection uses this to decide whether
// an unresolved predicate input can be probed.
func (c *Catalog) ParameterForDim(dim string) (Parameter, bool) {
	if c == nil {
		return Parameter{}, false
	}
	if p, ok := c.Lookup(dim); ok {
		return p, true
	}
	legacy := false
	for _, alias := range c.LegacyAliases {
		if alias == dim {
			legacy = true
			break
		}
	}
	if !legacy {
		return Parameter{}, false
	}
	want := normalizeDim(dim)
	var match Parameter
	found := 0
	// Scan active versions only: a deprecated version of the same (or a
	// similarly normalized) id must not make the match ambiguous.
	for _, p := range c.Parameters {
		if p.Lifecycle != LifecycleActive {
			continue
		}
		if normalizeDim(p.ID) == want {
			match = p
			found++
		}
	}
	if found != 1 {
		return Parameter{}, false
	}
	return match, true
}

func normalizeDim(dim string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(dim) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Dims returns the sorted matcher vocabulary: active parameter ids plus the
// explicit legacy compatibility dims. A deprecated-only id is excluded.
func (c *Catalog) Dims() []string {
	if c == nil {
		return nil
	}
	if c.dims != nil {
		return append([]string(nil), c.dims...)
	}
	// Not built by Parse: derive the same projection without mutating c.
	seen := make(map[string]struct{}, len(c.Parameters)+len(c.LegacyDims))
	for _, p := range c.Parameters {
		if p.Lifecycle == LifecycleActive {
			seen[p.ID] = struct{}{}
		}
	}
	for _, d := range c.LegacyDims {
		seen[d] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// Aliases returns a copy of the matcher alias table. Active and deprecated
// aliases resolve; a retired alias is omitted (fail closed).
func (c *Catalog) Aliases() map[string]string {
	if c == nil {
		return nil
	}
	entries := c.AliasEntries()
	out := make(map[string]string, len(entries))
	for _, a := range entries {
		if a.Lifecycle == AliasLifecycleRetired {
			continue
		}
		out[a.From] = a.To
	}
	return out
}

// AliasEntries returns the effective alias document sorted by (from, to). It is
// the authoritative `aliases` array when present, otherwise the legacy
// matcherAliases map derived with lifecycle active. Retired entries are
// included so callers can display their lifecycle; Aliases is the matcher
// projection and omits them.
func (c *Catalog) AliasEntries() []Alias {
	if c == nil {
		return nil
	}
	out := c.effectiveAliases()
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}

// Digest domains. The vocabulary domain separates the revision identity from
// other SHA-256 uses; the contract domain separates the per-contract semantic
// digest (M4).
const (
	vocabularyDigestDomain         = "relando-vocabulary-v1\n"
	vocabularyDigestDomainV2       = "relando-vocabulary-v2\n"
	contractDigestDomain           = "relando-contract-v1\n"
	contractDigestDomainV2         = "relando-contract-v2\n"
	contractIdentityDigestDomainV1 = "relando-contract-identity-v1\n"
)

// canonicalDocument is the deterministic wire form. The legacy matcherAliases
// and legacyAliases maps are never emitted: the effective aliases array is the
// one alias representation in the digest.
type canonicalDocument struct {
	SchemaVersion int         `json:"schemaVersion"`
	Parameters    []Parameter `json:"parameters"`
	LegacyDims    []string    `json:"legacyDims"`
	Aliases       []Alias     `json:"aliases"`
}

// Canonical renders the deterministic compact JSON document: parameters sorted
// by (id, schemaVersion), endpointKinds sorted, legacyDims sorted, aliases
// sorted by (from, to). The aliases array is always emitted, even when empty,
// and the legacy alias maps are omitted. The document is validated first; an
// invalid catalog has no canonical form.
func Canonical(c *Catalog) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("parameter catalog: nil catalog (fail-closed)")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	params := make([]Parameter, len(c.Parameters))
	for i, p := range c.Parameters {
		kinds := append([]string(nil), p.EndpointKinds...)
		sort.Strings(kinds)
		p.EndpointKinds = kinds
		if p.DigestVersion == DigestVersionV1 {
			p.DigestVersion = 0
		}
		if c.SchemaVersion == SchemaVersionV2 {
			normalizeV2Parameter(&p)
		}
		params[i] = p
	}
	sort.Slice(params, func(i, j int) bool {
		if params[i].ID != params[j].ID {
			return params[i].ID < params[j].ID
		}
		return params[i].SchemaVersion < params[j].SchemaVersion
	})
	dims := append([]string{}, c.LegacyDims...)
	sort.Strings(dims)
	aliases := c.AliasEntries()
	if aliases == nil {
		aliases = []Alias{}
	}
	doc := canonicalDocument{
		SchemaVersion: c.SchemaVersion,
		Parameters:    params,
		LegacyDims:    dims,
		Aliases:       aliases,
	}
	return json.Marshal(doc)
}

// normalizeV2Parameter applies the v2-only deterministic normalization. A v1
// contract in a v2 document keeps its v1 fields; only the v2 metadata is
// normalized. The v1 document path never calls this function.
func normalizeV2Parameter(p *Parameter) {
	if p.DigestVersion == DigestVersionV1 {
		p.DigestVersion = 0
	}
	if p.Constraints != nil {
		if p.Constraints.Empty() {
			p.Constraints = nil
		} else if len(p.Constraints.Values) > 0 {
			values := append([]string(nil), p.Constraints.Values...)
			sort.Strings(values)
			p.Constraints.Values = values
		}
	}
	if len(p.ConceptRefs) == 0 {
		p.ConceptRefs = nil
	} else {
		refs := append([]ConceptRef(nil), p.ConceptRefs...)
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].System != refs[j].System {
				return refs[i].System < refs[j].System
			}
			return refs[i].ID < refs[j].ID
		})
		p.ConceptRefs = refs
	}
	if len(p.Examples) == 0 {
		p.Examples = nil
	}
}

// VocabularyDigestDomain returns the digest domain for a document schema
// version. cmd/genvocab emits it in the generated comment, so the comment
// cannot drift from Digest.
func VocabularyDigestDomain(schemaVersion int) string {
	if schemaVersion == SchemaVersionV2 {
		return vocabularyDigestDomainV2
	}
	return vocabularyDigestDomain
}

// Digest returns the hex SHA-256 of the schema-versioned vocabulary domain plus
// Canonical(c): "relando-vocabulary-v1\n" for v1, "relando-vocabulary-v2\n"
// for v2. It is the revision identity and the matcher VocabularyVersion. There
// is no "sha256:" prefix: the value is exactly 64 hex characters.
func Digest(c *Catalog) (string, error) {
	canonical, err := Canonical(c)
	if err != nil {
		return "", err
	}
	domain := VocabularyDigestDomain(c.SchemaVersion)
	sum := sha256.Sum256(append([]byte(domain), canonical...))
	return hex.EncodeToString(sum[:]), nil
}

// CanonicalDigest is Digest with an empty string on error.
func CanonicalDigest(c *Catalog) string {
	digest, err := Digest(c)
	if err != nil {
		return ""
	}
	return digest
}

// EmbeddedVersion returns the canonical digest of the compiled-in catalog.
func EmbeddedVersion() string {
	c, err := Load()
	if err != nil {
		return ""
	}
	return CanonicalDigest(c)
}

// contractDocument is the semantic contract: the fields that define what a
// parameter is. Owner, lifecycle, display metadata, unit, and replacedBy are
// governance/presentation data, not contract identity.
type contractDocument struct {
	ID             string   `json:"id"`
	SchemaVersion  int      `json:"schemaVersion"`
	Type           string   `json:"type"`
	Scope          string   `json:"scope"`
	Cardinality    string   `json:"cardinality"`
	EndpointKinds  []string `json:"endpointKinds"`
	Sensitivity    string   `json:"sensitivity"`
	Freshness      string   `json:"freshness"`
	Domain         string   `json:"domain"`
	WriteAuthority string   `json:"writeAuthority"`
}

// contractDocumentV2 is the v2 semantic contract: kind, unit and constraints
// are contract identity; conceptRefs/examples and governance fields are not.
type contractDocumentV2 struct {
	ID             string       `json:"id"`
	SchemaVersion  int          `json:"schemaVersion"`
	DigestVersion  int          `json:"digestVersion"`
	Type           string       `json:"type"`
	Kind           string       `json:"kind"`
	Scope          string       `json:"scope"`
	Cardinality    string       `json:"cardinality"`
	EndpointKinds  []string     `json:"endpointKinds"`
	Sensitivity    string       `json:"sensitivity"`
	Freshness      string       `json:"freshness"`
	WriteAuthority string       `json:"writeAuthority"`
	Constraints    *Constraints `json:"constraints,omitempty"`
	Unit           string       `json:"unit,omitempty"`
}

// ContractDigest returns the hex SHA-256 of the schema-versioned contract
// domain plus the canonical semantic contract fields. v1 contracts keep the
// v1 digest; v2 contracts (DigestVersion 2) use the v2 domain and include
// kind, unit and constraints. An owner change is an authorization change, not
// a contract change (C5 §1.2).
func ContractDigest(p Parameter) string {
	if p.DigestVersion == DigestVersionV2 {
		return contractDigestV2(p)
	}
	kinds := append([]string{}, p.EndpointKinds...)
	sort.Strings(kinds)
	raw, err := json.Marshal(contractDocument{
		ID:             p.ID,
		SchemaVersion:  p.SchemaVersion,
		Type:           p.Type,
		Scope:          p.Scope,
		Cardinality:    p.Cardinality,
		EndpointKinds:  kinds,
		Sensitivity:    p.Sensitivity,
		Freshness:      p.Freshness,
		Domain:         p.Domain,
		WriteAuthority: p.WriteAuthority,
	})
	if err != nil {
		// Strings, an int, and a []string cannot fail to marshal; keep the
		// signature total (the value is only used as a comparison token).
		return ""
	}
	sum := sha256.Sum256(append([]byte(contractDigestDomain), raw...))
	return hex.EncodeToString(sum[:])
}

func contractDigestV2(p Parameter) string {
	kinds := append([]string{}, p.EndpointKinds...)
	sort.Strings(kinds)
	constraints := p.Constraints
	if constraints != nil {
		copied := *constraints
		if copied.Empty() {
			constraints = nil
		} else if len(copied.Values) > 0 {
			values := append([]string(nil), copied.Values...)
			sort.Strings(values)
			copied.Values = values
			constraints = &copied
		}
	}
	raw, err := json.Marshal(contractDocumentV2{
		ID:             p.ID,
		SchemaVersion:  p.SchemaVersion,
		DigestVersion:  DigestVersionV2,
		Type:           p.Type,
		Kind:           p.Kind,
		Scope:          p.Scope,
		Cardinality:    p.Cardinality,
		EndpointKinds:  kinds,
		Sensitivity:    p.Sensitivity,
		Freshness:      p.Freshness,
		WriteAuthority: p.WriteAuthority,
		Constraints:    constraints,
		Unit:           p.Unit,
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte(contractDigestDomainV2), raw...))
	return hex.EncodeToString(sum[:])
}

// contractIdentityDocumentV1 is the v1 admission identity projection: the v1
// contract digest fields plus kind and unit, the two v1 digest blind spots.
// Display metadata, owner, lifecycle, replacedBy, conceptRefs and examples are
// excluded.
type contractIdentityDocumentV1 struct {
	ID             string   `json:"id"`
	SchemaVersion  int      `json:"schemaVersion"`
	Type           string   `json:"type"`
	Kind           string   `json:"kind"`
	Scope          string   `json:"scope"`
	Cardinality    string   `json:"cardinality"`
	EndpointKinds  []string `json:"endpointKinds"`
	Sensitivity    string   `json:"sensitivity"`
	Freshness      string   `json:"freshness"`
	Domain         string   `json:"domain"`
	Unit           string   `json:"unit,omitempty"`
	WriteAuthority string   `json:"writeAuthority"`
}

// ContractIdentityDigest returns the digest the admission layer uses for
// immutability at an existing (id, schemaVersion). A v1 contract includes the
// v1 digest fields plus kind and unit; a v2 contract uses ContractDigest, which
// already covers them. Metadata changes do not move it.
func ContractIdentityDigest(p Parameter) string {
	if p.DigestVersion == DigestVersionV2 {
		return ContractDigest(p)
	}
	kinds := append([]string{}, p.EndpointKinds...)
	sort.Strings(kinds)
	raw, err := json.Marshal(contractIdentityDocumentV1{
		ID:             p.ID,
		SchemaVersion:  p.SchemaVersion,
		Type:           p.Type,
		Kind:           p.Kind,
		Scope:          p.Scope,
		Cardinality:    p.Cardinality,
		EndpointKinds:  kinds,
		Sensitivity:    p.Sensitivity,
		Freshness:      p.Freshness,
		Domain:         p.Domain,
		Unit:           p.Unit,
		WriteAuthority: p.WriteAuthority,
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte(contractIdentityDigestDomainV1), raw...))
	return hex.EncodeToString(sum[:])
}

// Contract is the provider/executor side of a parameter edge.
type Contract struct {
	ID            string
	SchemaVersion int
	EndpointKinds []string
	Type          string
	Optional      bool
}

// pinnedParameter resolves a versioned edge. A deprecated version remains
// resolvable (an existing lock or provider edge keeps validating); a version
// absent from the document fails closed.
func (c *Catalog) pinnedParameter(edge string, ct Contract) (Parameter, error) {
	p, ok := c.LookupVersion(ct.ID, ct.SchemaVersion)
	if ok {
		return p, nil
	}
	if c.hasParameter(ct.ID) {
		return Parameter{}, fmt.Errorf("%s %q: schemaVersion %d is not in the catalog (fail-closed)", edge, ct.ID, ct.SchemaVersion)
	}
	return Parameter{}, fmt.Errorf("%s %q: parameter is not in the catalog (fail-closed)", edge, ct.ID)
}

// hasParameter reports whether any version of id is in the document.
func (c *Catalog) hasParameter(id string) bool {
	for _, p := range c.Parameters {
		if p.ID == id {
			return true
		}
	}
	return false
}

// ValidateProvides checks a probe provides edge against the pinned contract.
func (c *Catalog) ValidateProvides(contracts []Contract) error {
	for _, ct := range contracts {
		p, err := c.pinnedParameter("provides", ct)
		if err != nil {
			return err
		}
		if ct.Type != "" && ct.Type != p.Type {
			return fmt.Errorf("provides %q: type %q does not match catalog %q", ct.ID, ct.Type, p.Type)
		}
		if err := endpointKindsSubset(ct.ID, ct.EndpointKinds, p.EndpointKinds); err != nil {
			return err
		}
	}
	return nil
}

// ValidateRequires checks an executor requires edge against the pinned
// contract.
func (c *Catalog) ValidateRequires(contracts []Contract) error {
	for _, ct := range contracts {
		p, err := c.pinnedParameter("requires", ct)
		if err != nil {
			return err
		}
		if err := endpointKindsSubset(ct.ID, ct.EndpointKinds, p.EndpointKinds); err != nil {
			return err
		}
	}
	return nil
}

// ValidateProduces checks an executor produces edge against the pinned
// contract's write authority. Probes may not produce or advance state (D2).
func (c *Catalog) ValidateProduces(contracts []Contract) error {
	for _, ct := range contracts {
		p, err := c.pinnedParameter("produces", ct)
		if err != nil {
			return err
		}
		if p.WriteAuthority != WriteAuthorityExecutor {
			return fmt.Errorf("produces %q: catalog writeAuthority is %q, not executor (fail-closed)", ct.ID, p.WriteAuthority)
		}
	}
	return nil
}

// ValidateAdvanceDim checks an advances key. rebootPending is a control key,
// not a predicate dimension.
func (c *Catalog) ValidateAdvanceDim(dim string) error {
	if dim == ControlDimRebootPending {
		return nil
	}
	if !c.KnownDim(dim) {
		return fmt.Errorf("advances dim %q is not in the catalog or legacy vocabulary (fail-closed)", dim)
	}
	return nil
}

func endpointKindsSubset(id string, got, allowed []string) error {
	if len(got) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(allowed))
	for _, kind := range allowed {
		set[kind] = struct{}{}
	}
	for _, kind := range got {
		if _, ok := set[kind]; !ok {
			return fmt.Errorf("%s: endpoint kind %q is not declared by the parameter (allowed %v)", id, kind, allowed)
		}
	}
	return nil
}
