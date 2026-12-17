// Package capability implements the ADR-0010 capability broker core: the host
// profile (AGENT_HANDLER_PROFILE), the guest import surface, and the
// fs/tool/secret/evidence brokers.
//
// The package root owns policy and enforcement only. Store adapters, HTTP
// transport, and raw TCP live in subpackages (capability/store,
// capability/net) and plug into a Broker through the handler interfaces and
// registration hooks declared in broker.go.
package capability

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/opcatalog"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

const (
	// EnvHandlerProfile names the host capability profile: either inline JSON
	// or a path to a JSON document (ADR-0010 §5).
	EnvHandlerProfile = "AGENT_HANDLER_PROFILE"
	// EnvPackHandlers is the feature gate for handler execution (ADR-0010 §9).
	EnvPackHandlers = "AGENT_PACK_HANDLERS"

	// MaxProfileBytes caps the host profile document (256 KiB).
	MaxProfileBytes = 256 << 10

	// Redacted replaces in-scope secret values in captured payloads.
	Redacted = "[REDACTED]"
)

// Default policy limits applied when the profile omits them. They mirror the
// ADR-0010 §5 examples and fail closed rather than running unbounded.
const (
	DefaultToolTimeout        = 60 * time.Second
	DefaultToolMaxOutputBytes = 64 << 10
	MaxToolOutputBytes        = 16 << 20

	DefaultStoreTimeout  = 30 * time.Second
	DefaultStoreMaxRows  = 1000
	DefaultStoreMaxBytes = 1 << 20
	DefaultStoreMaxConns = 1
	MaxStoreConns        = 16

	DefaultHTTPTimeout     = 30 * time.Second
	DefaultHTTPMaxRequest  = 1 << 20
	DefaultHTTPMaxResponse = 4 << 20

	DefaultTCPTimeout  = 30 * time.Second
	DefaultTCPMaxConns = 4
	DefaultTCPMaxBytes = 4 << 20
)

// Profile is the host capability policy (AGENT_HANDLER_PROFILE, ADR-0010 §5).
// The zero value grants nothing: default deny.
//
// Packs is optional. When it is empty, the host-wide grant and resource
// policies apply to every pack (legacy profile). When it is non-empty, each
// enabled pack must have an entry and receives only the intersection of the
// host policy and its own entry; packs without an entry are denied entirely.
// This is the per-pack grant model added by the ADR-0010 follow-up.
type Profile struct {
	Grant     []string               `json:"grant"`
	FS        FSConfig               `json:"fs"`
	Tools     map[string]ToolPolicy  `json:"tools"`
	Secrets   []string               `json:"secrets"`
	Stores    map[string]StorePolicy `json:"stores"`
	Net       NetConfig              `json:"net"`
	Overrides map[string]string      `json:"overrides"`
	Packs     map[string]PackPolicy  `json:"packs,omitempty"`
}

// PackPolicy scopes the host policy to one extension pack. Grant is required
// and must be a subset of the host grant. Resource lists name host policy
// entries; omitted lists deny that resource class for the pack. Net entries
// must be subsets of the corresponding host allowlist.
type PackPolicy struct {
	Grant   []string      `json:"grant"`
	FSRoots []string      `json:"fsRoots,omitempty"`
	Tools   []string      `json:"tools,omitempty"`
	Secrets []string      `json:"secrets,omitempty"`
	Stores  []string      `json:"stores,omitempty"`
	Net     PackNetConfig `json:"net,omitempty"`
}

// PackNetConfig is the per-pack network allowlist. Entries narrow the host
// allowlist; an empty list denies that transport for the pack.
type PackNetConfig struct {
	HTTP []HTTPAllow `json:"http,omitempty"`
	TCP  []TCPAllow  `json:"tcp,omitempty"`
}

// FSConfig names the filesystem roots the fs_* capabilities may touch.
type FSConfig struct {
	Roots map[string]string `json:"roots"`
}

// NetConfig groups the network capability policies.
type NetConfig struct {
	HTTP HTTPPolicy `json:"http"`
	TCP  TCPPolicy  `json:"tcp"`
}

// ToolPolicy allowlists one executable (ADR-0010 §5, design §6.3).
type ToolPolicy struct {
	Path           string   `json:"path"`
	FixedArgs      []string `json:"fixedArgs"`
	AllowFlags     []string `json:"allowFlags"`
	PathArgs       []string `json:"pathArgs"`
	Timeout        string   `json:"timeout"`
	MaxOutputBytes int      `json:"maxOutputBytes"`
}

// TimeoutDuration returns the validated timeout (default when empty).
func (p ToolPolicy) TimeoutDuration() time.Duration {
	return parseDurationOr(p.Timeout, DefaultToolTimeout)
}

// StorePolicy configures one named store profile (ADR-0010 §5, design §6.6).
type StorePolicy struct {
	Driver     string `json:"driver"`
	DSNSecret  string `json:"dsnSecret"`
	Mode       string `json:"mode"`
	MaxRows    int    `json:"maxRows"`
	MaxBytes   int    `json:"maxBytes"`
	MaxConns   int    `json:"maxConns"`
	Timeout    string `json:"timeout"`
	AllowTx    bool   `json:"allowTx"`
	AllowMulti bool   `json:"allowMulti"`
}

// TimeoutDuration returns the validated timeout (default when empty).
func (p StorePolicy) TimeoutDuration() time.Duration {
	return parseDurationOr(p.Timeout, DefaultStoreTimeout)
}

// HTTPAllow is one exact HTTP destination allowlist entry.
type HTTPAllow struct {
	Host    string   `json:"host"`
	Ports   []int    `json:"ports"`
	Schemes []string `json:"schemes"`
	Methods []string `json:"methods"`
}

// HTTPPolicy configures net_http (ADR-0010 §5, design §6.7).
type HTTPPolicy struct {
	Allow            []HTTPAllow `json:"allow"`
	MaxRequestBytes  int         `json:"maxRequestBytes"`
	MaxResponseBytes int         `json:"maxResponseBytes"`
	Timeout          string      `json:"timeout"`
	FollowRedirects  bool        `json:"followRedirects"`
}

// TimeoutDuration returns the validated timeout (default when empty).
func (p HTTPPolicy) TimeoutDuration() time.Duration {
	return parseDurationOr(p.Timeout, DefaultHTTPTimeout)
}

// TCPAllow is one exact raw TCP destination allowlist entry.
type TCPAllow struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	TLS  bool   `json:"tls"`
}

// TCPPolicy configures net_tcp (ADR-0010 §5, design §6.7).
type TCPPolicy struct {
	Allow    []TCPAllow `json:"allow"`
	MaxConns int        `json:"maxConns"`
	MaxBytes int        `json:"maxBytes"`
	Timeout  string     `json:"timeout"`
}

// TimeoutDuration returns the validated timeout (default when empty).
func (p TCPPolicy) TimeoutDuration() time.Duration {
	return parseDurationOr(p.Timeout, DefaultTCPTimeout)
}

// supportedStoreDrivers is the v1 pure-Go driver set (ADR-0010 §5).
var supportedStoreDrivers = map[string]struct{}{
	"postgres":  {},
	"mysql":     {},
	"sqlserver": {},
	"sqlite":    {},
}

// SupportedStoreDrivers returns the v1 store driver names in stable order.
func SupportedStoreDrivers() []string {
	out := make([]string, 0, len(supportedStoreDrivers))
	for name := range supportedStoreDrivers {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// LoadProfileFromEnv loads AGENT_HANDLER_PROFILE. An unset value returns the
// default-deny profile (non-nil, no grants) and no error.
func LoadProfileFromEnv() (*Profile, error) {
	raw := strings.TrimSpace(os.Getenv(EnvHandlerProfile))
	if raw == "" {
		return &Profile{}, nil
	}
	return LoadProfile(raw)
}

// LoadProfile loads a profile from inline JSON (source starts with '{') or
// from a JSON file path. Decoding rejects unknown fields and trailing content;
// validation fails closed on malformed policy.
func LoadProfile(source string) (*Profile, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, fmt.Errorf("capability profile: empty source (fail-closed)")
	}
	var data []byte
	if strings.HasPrefix(source, "{") {
		data = []byte(source)
	} else {
		raw, err := os.ReadFile(source)
		if err != nil {
			return nil, fmt.Errorf("capability profile %s: %w", source, err)
		}
		data = raw
	}
	if len(data) > MaxProfileBytes {
		return nil, fmt.Errorf("capability profile: %d bytes exceeds cap %d (fail-closed)", len(data), MaxProfileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Profile
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("capability profile: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("capability profile: trailing JSON content (fail-closed)")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Grants reports whether the host grants a capability. The nil profile grants
// nothing (default deny), which also makes the frozen packruntime GrantChecker
// interface satisfied structurally.
func (p *Profile) Grants(capability packmanifest.Capability) bool {
	if p == nil {
		return false
	}
	for _, name := range p.Grant {
		if name == string(capability) {
			return true
		}
	}
	return false
}

// Override returns the host pack override for a core handler-backed op
// ("ext.pack@rev") or "" when no override applies (ADR-0010 §3).
func (p *Profile) Override(op string) string {
	if p == nil {
		return ""
	}
	return p.Overrides[op]
}

// EffectiveGrants returns the granted capabilities in stable capability order.
func (p *Profile) EffectiveGrants() []packmanifest.Capability {
	out := make([]packmanifest.Capability, 0, len(packmanifest.KnownCapabilities()))
	if p == nil {
		return out
	}
	for _, c := range packmanifest.KnownCapabilities() {
		if p.Grants(c) {
			out = append(out, c)
		}
	}
	return out
}

// GrantsForPack reports whether the host grants a capability to one pack. With
// no per-pack policy (legacy profile) it is the host-wide grant. With per-pack
// policy, a pack without an entry is denied and a pack entry is the
// intersection of host and pack grants.
func (p *Profile) GrantsForPack(packID string, capability packmanifest.Capability) bool {
	if p == nil {
		return false
	}
	if len(p.Packs) == 0 {
		return p.Grants(capability)
	}
	pack, ok := p.Packs[packID]
	if !ok {
		return false
	}
	if !p.Grants(capability) {
		return false
	}
	for _, name := range pack.Grant {
		if name == string(capability) {
			return true
		}
	}
	return false
}

// FSRootsForPack returns the named filesystem roots available to a pack.
func (p *Profile) FSRootsForPack(packID string) map[string]string {
	if p == nil {
		return nil
	}
	if len(p.Packs) == 0 {
		return p.FS.Roots
	}
	pack, ok := p.Packs[packID]
	if !ok {
		return nil
	}
	out := make(map[string]string, len(pack.FSRoots))
	for _, name := range pack.FSRoots {
		if root, ok := p.FS.Roots[name]; ok {
			out[name] = root
		}
	}
	return out
}

// ToolsForPack returns the tool policies available to a pack.
func (p *Profile) ToolsForPack(packID string) map[string]ToolPolicy {
	if p == nil {
		return nil
	}
	if len(p.Packs) == 0 {
		return p.Tools
	}
	pack, ok := p.Packs[packID]
	if !ok {
		return nil
	}
	out := make(map[string]ToolPolicy, len(pack.Tools))
	for _, name := range pack.Tools {
		if policy, ok := p.Tools[name]; ok {
			out[name] = policy
		}
	}
	return out
}

// SecretGrantedForPack reports whether a secret name is in the pack scope.
func (p *Profile) SecretGrantedForPack(packID, name string) bool {
	if p == nil {
		return false
	}
	if len(p.Packs) == 0 {
		return containsString(p.Secrets, name)
	}
	pack, ok := p.Packs[packID]
	if !ok {
		return false
	}
	return containsString(pack.Secrets, name)
}

// StoresForPack returns the store profiles available to a pack.
func (p *Profile) StoresForPack(packID string) map[string]StorePolicy {
	if p == nil {
		return nil
	}
	if len(p.Packs) == 0 {
		return p.Stores
	}
	pack, ok := p.Packs[packID]
	if !ok {
		return nil
	}
	out := make(map[string]StorePolicy, len(pack.Stores))
	for _, name := range pack.Stores {
		if policy, ok := p.Stores[name]; ok {
			out[name] = policy
		}
	}
	return out
}

// HTTPForPack returns the effective net_http policy for a pack. Host limits are
// retained; the destination allowlist is narrowed to the pack entries.
func (p *Profile) HTTPForPack(packID string) HTTPPolicy {
	if p == nil {
		return HTTPPolicy{}
	}
	if len(p.Packs) == 0 {
		return p.Net.HTTP
	}
	pack, ok := p.Packs[packID]
	if !ok {
		return HTTPPolicy{MaxRequestBytes: p.Net.HTTP.MaxRequestBytes, MaxResponseBytes: p.Net.HTTP.MaxResponseBytes, Timeout: p.Net.HTTP.Timeout, FollowRedirects: p.Net.HTTP.FollowRedirects}
	}
	policy := p.Net.HTTP
	policy.Allow = pack.Net.HTTP
	return policy
}

// TCPForPack returns the effective net_tcp policy for a pack. Host limits are
// retained; the destination allowlist is narrowed to the pack entries.
func (p *Profile) TCPForPack(packID string) TCPPolicy {
	if p == nil {
		return TCPPolicy{}
	}
	if len(p.Packs) == 0 {
		return p.Net.TCP
	}
	pack, ok := p.Packs[packID]
	if !ok {
		return TCPPolicy{MaxConns: p.Net.TCP.MaxConns, MaxBytes: p.Net.TCP.MaxBytes, Timeout: p.Net.TCP.Timeout}
	}
	policy := p.Net.TCP
	policy.Allow = pack.Net.TCP
	return policy
}

// Validate checks the profile shape and normalizes defaults in place. Unknown
// grants, unsupported store drivers, and malformed policy fail closed.
func (p *Profile) Validate() error {
	if p == nil {
		return fmt.Errorf("capability profile: nil profile (fail-closed)")
	}

	seenGrant := make(map[string]struct{}, len(p.Grant))
	for _, name := range p.Grant {
		c, ok := packmanifest.ParseCapability(name)
		if !ok {
			return fmt.Errorf("capability profile: unknown grant %q (fail-closed)", name)
		}
		if _, dup := seenGrant[string(c)]; dup {
			return fmt.Errorf("capability profile: duplicate grant %q", name)
		}
		seenGrant[string(c)] = struct{}{}
	}

	for _, name := range sortedKeys(p.FS.Roots) {
		if err := validatePolicyName(name); err != nil {
			return fmt.Errorf("capability profile: fs root %q: %w", name, err)
		}
		if err := validateAbsolutePath(p.FS.Roots[name]); err != nil {
			return fmt.Errorf("capability profile: fs root %q: %w", name, err)
		}
	}

	for _, name := range sortedKeys(p.Tools) {
		policy := p.Tools[name]
		if err := validatePolicyName(name); err != nil {
			return fmt.Errorf("capability profile: tool %q: %w", name, err)
		}
		if err := policy.validate(); err != nil {
			return fmt.Errorf("capability profile: tool %q: %w", name, err)
		}
		p.Tools[name] = policy
	}

	seenSecret := make(map[string]struct{}, len(p.Secrets))
	for _, name := range p.Secrets {
		if err := validatePolicyName(name); err != nil {
			return fmt.Errorf("capability profile: secret %q: %w", name, err)
		}
		if _, dup := seenSecret[name]; dup {
			return fmt.Errorf("capability profile: duplicate secret %q", name)
		}
		seenSecret[name] = struct{}{}
	}

	for _, name := range sortedKeys(p.Stores) {
		policy := p.Stores[name]
		if err := validatePolicyName(name); err != nil {
			return fmt.Errorf("capability profile: store %q: %w", name, err)
		}
		if err := policy.validate(); err != nil {
			return fmt.Errorf("capability profile: store %q: %w", name, err)
		}
		p.Stores[name] = policy
	}

	if err := p.Net.HTTP.validate(); err != nil {
		return fmt.Errorf("capability profile: net.http: %w", err)
	}
	if err := p.Net.TCP.validate(); err != nil {
		return fmt.Errorf("capability profile: net.tcp: %w", err)
	}

	for _, op := range sortedKeys(p.Overrides) {
		if err := validateOverride(op, p.Overrides[op]); err != nil {
			return fmt.Errorf("capability profile: overrides[%q]: %w", op, err)
		}
	}
	if err := p.validatePacks(); err != nil {
		return err
	}
	return nil
}

// validatePacks enforces the per-pack grant model: every pack entry is an
// ext.* id, its grants and resources are subsets of the host policy, and its
// network allowlist narrows the host allowlist. Unknown references fail closed.
func (p *Profile) validatePacks() error {
	if len(p.Packs) == 0 {
		return nil
	}
	hostGrants := make(map[string]struct{}, len(p.Grant))
	for _, name := range p.Grant {
		hostGrants[name] = struct{}{}
	}
	hostSecrets := make(map[string]struct{}, len(p.Secrets))
	for _, name := range p.Secrets {
		hostSecrets[name] = struct{}{}
	}

	for _, packID := range sortedKeys(p.Packs) {
		pack := p.Packs[packID]
		if err := validatePackID(packID); err != nil {
			return fmt.Errorf("capability profile: packs[%q]: %w", packID, err)
		}
		seenGrant := make(map[string]struct{}, len(pack.Grant))
		for _, name := range pack.Grant {
			c, ok := packmanifest.ParseCapability(name)
			if !ok {
				return fmt.Errorf("capability profile: pack %q: unknown grant %q (fail-closed)", packID, name)
			}
			if _, ok := hostGrants[string(c)]; !ok {
				return fmt.Errorf("capability profile: pack %q: grant %q is not granted at host level (fail-closed)", packID, name)
			}
			if _, dup := seenGrant[string(c)]; dup {
				return fmt.Errorf("capability profile: pack %q: duplicate grant %q", packID, name)
			}
			seenGrant[string(c)] = struct{}{}
		}
		if err := validateUniqueStrings("fs root", pack.FSRoots); err != nil {
			return fmt.Errorf("capability profile: pack %q: %w", packID, err)
		}
		for _, name := range pack.FSRoots {
			if _, ok := p.FS.Roots[name]; !ok {
				return fmt.Errorf("capability profile: pack %q: fs root %q is not configured at host level (fail-closed)", packID, name)
			}
		}
		if err := validateUniqueStrings("tool", pack.Tools); err != nil {
			return fmt.Errorf("capability profile: pack %q: %w", packID, err)
		}
		for _, name := range pack.Tools {
			if _, ok := p.Tools[name]; !ok {
				return fmt.Errorf("capability profile: pack %q: tool %q is not configured at host level (fail-closed)", packID, name)
			}
		}
		if err := validateUniqueStrings("secret", pack.Secrets); err != nil {
			return fmt.Errorf("capability profile: pack %q: %w", packID, err)
		}
		for _, name := range pack.Secrets {
			if _, ok := hostSecrets[name]; !ok {
				return fmt.Errorf("capability profile: pack %q: secret %q is not granted at host level (fail-closed)", packID, name)
			}
		}
		if err := validateUniqueStrings("store", pack.Stores); err != nil {
			return fmt.Errorf("capability profile: pack %q: %w", packID, err)
		}
		for _, name := range pack.Stores {
			if _, ok := p.Stores[name]; !ok {
				return fmt.Errorf("capability profile: pack %q: store %q is not configured at host level (fail-closed)", packID, name)
			}
		}
		for i := range pack.Net.HTTP {
			entry := &pack.Net.HTTP[i]
			if err := validateHTTPAllow(entry); err != nil {
				return fmt.Errorf("capability profile: pack %q: net.http.allow[%d]: %w", packID, i, err)
			}
			if !httpAllowSubset(*entry, p.Net.HTTP.Allow) {
				return fmt.Errorf("capability profile: pack %q: net.http.allow[%d] %q exceeds the host allowlist (fail-closed)", packID, i, entry.Host)
			}
		}
		for i := range pack.Net.TCP {
			entry := &pack.Net.TCP[i]
			if err := validateTCPAllow(entry); err != nil {
				return fmt.Errorf("capability profile: pack %q: net.tcp.allow[%d]: %w", packID, i, err)
			}
			if !tcpAllowSubset(*entry, p.Net.TCP.Allow) {
				return fmt.Errorf("capability profile: pack %q: net.tcp.allow[%d] %q:%d exceeds the host allowlist (fail-closed)", packID, i, entry.Host, entry.Port)
			}
		}
		p.Packs[packID] = pack
	}
	return nil
}

func validateUniqueStrings(kind string, names []string) error {
	seen := make(map[string]struct{}, len(names))
	for _, name := range names {
		if _, dup := seen[name]; dup {
			return fmt.Errorf("duplicate %s %q (fail-closed)", kind, name)
		}
		seen[name] = struct{}{}
	}
	return nil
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
		if err := validatePolicyName(part); err != nil {
			return fmt.Errorf("pack id %q: %w", id, err)
		}
	}
	return nil
}

func httpAllowSubset(want HTTPAllow, host []HTTPAllow) bool {
	for _, entry := range host {
		if !strings.EqualFold(entry.Host, want.Host) {
			continue
		}
		if !intSubset(want.Ports, entry.Ports) {
			continue
		}
		if !stringSubsetFold(want.Schemes, entry.Schemes) {
			continue
		}
		if !stringSubsetFold(want.Methods, entry.Methods) {
			continue
		}
		return true
	}
	return false
}

func tcpAllowSubset(want TCPAllow, host []TCPAllow) bool {
	for _, entry := range host {
		if strings.EqualFold(entry.Host, want.Host) && entry.Port == want.Port && entry.TLS == want.TLS {
			return true
		}
	}
	return false
}

func intSubset(want, host []int) bool {
	set := make(map[int]struct{}, len(host))
	for _, value := range host {
		set[value] = struct{}{}
	}
	for _, value := range want {
		if _, ok := set[value]; !ok {
			return false
		}
	}
	return true
}

func stringSubsetFold(want, host []string) bool {
	set := make(map[string]struct{}, len(host))
	for _, value := range host {
		set[strings.ToLower(strings.TrimSpace(value))] = struct{}{}
	}
	for _, value := range want {
		if _, ok := set[strings.ToLower(strings.TrimSpace(value))]; !ok {
			return false
		}
	}
	return true
}

func (p *ToolPolicy) validate() error {
	if err := validateAbsolutePath(p.Path); err != nil {
		return fmt.Errorf("path: %w", err)
	}
	for _, arg := range p.FixedArgs {
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("fixedArgs contains NUL (fail-closed)")
		}
	}
	allow := make(map[string]struct{}, len(p.AllowFlags))
	for _, flag := range p.AllowFlags {
		if err := validateFlag(flag); err != nil {
			return fmt.Errorf("allowFlags: %w", err)
		}
		if _, dup := allow[flag]; dup {
			return fmt.Errorf("duplicate allowFlags entry %q", flag)
		}
		allow[flag] = struct{}{}
	}
	for _, flag := range p.PathArgs {
		if err := validateFlag(flag); err != nil {
			return fmt.Errorf("pathArgs: %w", err)
		}
		if _, ok := allow[flag]; !ok {
			return fmt.Errorf("pathArgs entry %q is not in allowFlags (fail-closed)", flag)
		}
	}
	if _, err := parsePolicyDuration("timeout", p.Timeout, DefaultToolTimeout); err != nil {
		return err
	}
	if p.Timeout == "" {
		p.Timeout = DefaultToolTimeout.String()
	}
	if p.MaxOutputBytes < 0 {
		return fmt.Errorf("maxOutputBytes must be >= 0 (fail-closed)")
	}
	if p.MaxOutputBytes == 0 {
		p.MaxOutputBytes = DefaultToolMaxOutputBytes
	}
	if p.MaxOutputBytes > MaxToolOutputBytes {
		return fmt.Errorf("maxOutputBytes %d exceeds cap %d (fail-closed)", p.MaxOutputBytes, MaxToolOutputBytes)
	}
	return nil
}

func (p *StorePolicy) validate() error {
	if strings.TrimSpace(p.Driver) == "" {
		return fmt.Errorf("driver required (fail-closed)")
	}
	if _, ok := supportedStoreDrivers[p.Driver]; !ok {
		return fmt.Errorf("unsupported driver %q (supported %v; fail-closed)", p.Driver, SupportedStoreDrivers())
	}
	if strings.TrimSpace(p.DSNSecret) == "" {
		return fmt.Errorf("dsnSecret required (fail-closed)")
	}
	if err := validatePolicyName(p.DSNSecret); err != nil {
		return fmt.Errorf("dsnSecret: %w", err)
	}
	if p.Mode == "" {
		p.Mode = "read-only"
	}
	switch p.Mode {
	case "read-only", "read-write", "admin":
	default:
		return fmt.Errorf("unsupported mode %q (want read-only|read-write|admin; fail-closed)", p.Mode)
	}
	if p.MaxRows < 0 {
		return fmt.Errorf("maxRows must be >= 0 (fail-closed)")
	}
	if p.MaxRows == 0 {
		p.MaxRows = DefaultStoreMaxRows
	}
	if p.MaxBytes < 0 {
		return fmt.Errorf("maxBytes must be >= 0 (fail-closed)")
	}
	if p.MaxBytes == 0 {
		p.MaxBytes = DefaultStoreMaxBytes
	}
	if p.MaxConns < 0 {
		return fmt.Errorf("maxConns must be >= 0 (fail-closed)")
	}
	if p.MaxConns == 0 {
		p.MaxConns = DefaultStoreMaxConns
	}
	if p.MaxConns > MaxStoreConns {
		return fmt.Errorf("maxConns %d exceeds cap %d (fail-closed)", p.MaxConns, MaxStoreConns)
	}
	if _, err := parsePolicyDuration("timeout", p.Timeout, DefaultStoreTimeout); err != nil {
		return err
	}
	if p.Timeout == "" {
		p.Timeout = DefaultStoreTimeout.String()
	}
	return nil
}

func validateHTTPAllow(entry *HTTPAllow) error {
	if entry == nil {
		return fmt.Errorf("nil allow entry (fail-closed)")
	}
	if err := validateHost(entry.Host); err != nil {
		return fmt.Errorf("host: %w", err)
	}
	if len(entry.Ports) == 0 {
		return fmt.Errorf("%q: ports required (fail-closed)", entry.Host)
	}
	seenPort := make(map[int]struct{}, len(entry.Ports))
	for _, port := range entry.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("%q: invalid port %d (fail-closed)", entry.Host, port)
		}
		if _, dup := seenPort[port]; dup {
			return fmt.Errorf("%q: duplicate port %d", entry.Host, port)
		}
		seenPort[port] = struct{}{}
	}
	if len(entry.Schemes) == 0 {
		return fmt.Errorf("%q: schemes required (fail-closed)", entry.Host)
	}
	for j, scheme := range entry.Schemes {
		scheme = strings.ToLower(strings.TrimSpace(scheme))
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("%q: unsupported scheme %q (fail-closed)", entry.Host, scheme)
		}
		entry.Schemes[j] = scheme
	}
	if len(entry.Methods) == 0 {
		return fmt.Errorf("%q: methods required (fail-closed)", entry.Host)
	}
	for j, method := range entry.Methods {
		method = strings.ToUpper(strings.TrimSpace(method))
		if !validHTTPMethod(method) {
			return fmt.Errorf("%q: invalid method %q (fail-closed)", entry.Host, method)
		}
		entry.Methods[j] = method
	}
	return nil
}

func validateTCPAllow(entry *TCPAllow) error {
	if entry == nil {
		return fmt.Errorf("nil allow entry (fail-closed)")
	}
	if err := validateHost(entry.Host); err != nil {
		return fmt.Errorf("host: %w", err)
	}
	if entry.Port < 1 || entry.Port > 65535 {
		return fmt.Errorf("%q: invalid port %d (fail-closed)", entry.Host, entry.Port)
	}
	return nil
}

func (p *HTTPPolicy) validate() error {
	for i := range p.Allow {
		if err := validateHTTPAllow(&p.Allow[i]); err != nil {
			return fmt.Errorf("allow[%d]: %w", i, err)
		}
	}
	if p.MaxRequestBytes < 0 {
		return fmt.Errorf("maxRequestBytes must be >= 0 (fail-closed)")
	}
	if p.MaxRequestBytes == 0 {
		p.MaxRequestBytes = DefaultHTTPMaxRequest
	}
	if p.MaxResponseBytes < 0 {
		return fmt.Errorf("maxResponseBytes must be >= 0 (fail-closed)")
	}
	if p.MaxResponseBytes == 0 {
		p.MaxResponseBytes = DefaultHTTPMaxResponse
	}
	if _, err := parsePolicyDuration("timeout", p.Timeout, DefaultHTTPTimeout); err != nil {
		return err
	}
	if p.Timeout == "" {
		p.Timeout = DefaultHTTPTimeout.String()
	}
	return nil
}

func (p *TCPPolicy) validate() error {
	for i := range p.Allow {
		if err := validateTCPAllow(&p.Allow[i]); err != nil {
			return fmt.Errorf("allow[%d]: %w", i, err)
		}
	}
	if p.MaxConns < 0 {
		return fmt.Errorf("maxConns must be >= 0 (fail-closed)")
	}
	if p.MaxConns == 0 {
		p.MaxConns = DefaultTCPMaxConns
	}
	if p.MaxBytes < 0 {
		return fmt.Errorf("maxBytes must be >= 0 (fail-closed)")
	}
	if p.MaxBytes == 0 {
		p.MaxBytes = DefaultTCPMaxBytes
	}
	if _, err := parsePolicyDuration("timeout", p.Timeout, DefaultTCPTimeout); err != nil {
		return err
	}
	if p.Timeout == "" {
		p.Timeout = DefaultTCPTimeout.String()
	}
	return nil
}

func validateOverride(op, ref string) error {
	core, ok := opcatalog.Lookup(op)
	if !ok {
		return fmt.Errorf("unknown core op %q (fail-closed)", op)
	}
	if core.Class != opcatalog.ClassHandlerBacked {
		return fmt.Errorf("core op %q is %s, not handler-backed (fail-closed)", op, core.Class)
	}
	if _, _, err := parsePackRef(ref); err != nil {
		return err
	}
	return nil
}

// parsePackRef validates ext.<pack>@<rev> and returns the pack id and rev.
func parsePackRef(ref string) (string, int, error) {
	ref = strings.TrimSpace(ref)
	idx := strings.LastIndex(ref, "@")
	if idx <= 0 || idx == len(ref)-1 {
		return "", 0, fmt.Errorf("pack reference %q must be ext.<pack>@<rev> (fail-closed)", ref)
	}
	packID := ref[:idx]
	rev, err := strconv.Atoi(ref[idx+1:])
	if err != nil || rev < 1 {
		return "", 0, fmt.Errorf("pack reference %q: rev must be an integer >= 1 (fail-closed)", ref)
	}
	if !strings.HasPrefix(packID, "ext.") {
		return "", 0, fmt.Errorf("pack reference %q: pack id must start with ext. (fail-closed)", ref)
	}
	parts := strings.Split(packID, ".")
	if len(parts) < 3 {
		return "", 0, fmt.Errorf("pack reference %q: pack id must be ext.<publisher>.<name> (fail-closed)", ref)
	}
	for _, part := range parts {
		if err := validatePolicyName(part); err != nil {
			return "", 0, fmt.Errorf("pack reference %q: %w", ref, err)
		}
	}
	return packID, rev, nil
}

func validatePolicyName(name string) error {
	if name == "" {
		return fmt.Errorf("name is empty (fail-closed)")
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '.', r == '_', r == '-':
		default:
			return fmt.Errorf("name %q contains forbidden character %q", name, r)
		}
	}
	return nil
}

func validateAbsolutePath(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("path required (fail-closed)")
	}
	if strings.ContainsRune(p, '\x00') {
		return fmt.Errorf("path contains NUL (fail-closed)")
	}
	if !filepath.IsAbs(p) {
		return fmt.Errorf("path %q must be absolute (fail-closed)", p)
	}
	return nil
}

func validateFlag(flag string) error {
	if len(flag) < 2 || !strings.HasPrefix(flag, "-") {
		return fmt.Errorf("flag %q must start with '-' (fail-closed)", flag)
	}
	if strings.ContainsAny(flag, " \t\r\n\x00") {
		return fmt.Errorf("flag %q contains whitespace or NUL (fail-closed)", flag)
	}
	return nil
}

func validateHost(host string) error {
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("host required (fail-closed)")
	}
	if strings.ContainsAny(host, " \t\r\n\x00/?#@") || strings.Contains(host, "://") {
		return fmt.Errorf("host %q must be a bare hostname or IP (fail-closed)", host)
	}
	return nil
}

func validHTTPMethod(method string) bool {
	if method == "" {
		return false
	}
	for _, r := range method {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}

func parsePolicyDuration(what, raw string, def time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s: invalid duration %q (fail-closed)", what, raw)
	}
	return d, nil
}

func parseDurationOr(raw string, def time.Duration) time.Duration {
	d, err := parsePolicyDuration("timeout", raw, def)
	if err != nil {
		return def
	}
	return d
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
