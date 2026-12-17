// Package proberuntime executes declarative read-only probes on the host
// (C3/D12). It reuses the ADR-0010 pack loader, host capability profile and
// store broker; it never opens a second trust or credential path.
package proberuntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	capstore "github.com/fatterdev/relando/agent/internal/capability/store"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

// defaultProbeMaxBytes caps file and command reads when the declaration omits
// maxBytes. The manifest cap is 1 MiB; this default keeps a probe cheap.
const defaultProbeMaxBytes = 64 << 10

// Endpoint is the host-local probe endpoint mapping. StoreProfile names a host
// profile store; it is never reported to the Engine.
type Endpoint struct {
	EndpointID   string
	Kind         string
	StoreProfile string
}

// BundleLoader loads a pinned pack bundle (implemented by packruntime.Loader).
type BundleLoader interface {
	Load(ctx context.Context, id string, rev int) (*packmanifest.Bundle, error)
}

// Engine executes one ProbePlan on the host.
type Engine struct {
	HostID    string
	Endpoints []Endpoint
	Profile   *capability.Profile
	Loader    BundleLoader
	Now       func() time.Time
	// Platform overrides runtime.GOOS in tests; empty means runtime.GOOS.
	Platform string
	// Catalog overrides the embedded parameter catalog in tests.
	Catalog *paramcatalog.Catalog
}

// Run executes every request and returns the observation report. Per-request
// failures become error observations; a malformed plan or vocabulary mismatch
// fails the whole run closed.
func (e *Engine) Run(ctx context.Context, plan supply.ProbePlan) (supply.ObservationReport, error) {
	now := time.Now
	if e.Now != nil {
		now = e.Now
	}
	report := supply.ObservationReport{
		HostID:            e.HostID,
		LockDigest:        plan.LockDigest,
		ProbeAPI:          supply.ProbeAPI,
		VocabularyVersion: matcher.VocabularyVersion,
	}
	if plan.SchemaVersion != 1 {
		return report, fmt.Errorf("probe plan schemaVersion %d is not supported (fail-closed)", plan.SchemaVersion)
	}
	if plan.HostID == "" || plan.HostID != e.HostID {
		return report, fmt.Errorf("probe plan host %q does not match Agent host %q (fail-closed)", plan.HostID, e.HostID)
	}
	if plan.Digest == "" || plan.Digest != plan.ComputeDigest() {
		return report, fmt.Errorf("probe plan digest missing or mismatched (fail-closed)")
	}
	if plan.LockDigest == "" {
		return report, fmt.Errorf("probe plan lockDigest is required (fail-closed)")
	}
	if plan.VocabularyVersion == "" || plan.VocabularyVersion != matcher.VocabularyVersion {
		return report, fmt.Errorf("probe plan vocabulary %s does not match Agent %s (fail-closed)", plan.VocabularyVersion, matcher.VocabularyVersion)
	}
	catalog := e.Catalog
	if catalog == nil {
		var err error
		catalog, err = paramcatalog.Load()
		if err != nil {
			return report, err
		}
	}
	for _, request := range plan.Requests {
		report.Observations = append(report.Observations, e.runOne(ctx, catalog, request, now().UTC()))
	}
	return report, nil
}

type probeRun struct {
	engine   *Engine
	request  supply.ProbeRequest
	param    paramcatalog.Parameter
	probe    packmanifest.Probe
	endpoint Endpoint
	packID   string
	now      time.Time
}

func (r *probeRun) fail(code, detail string) supply.Observation {
	return supply.Observation{
		HostID: r.engine.HostID, EndpointID: r.request.EndpointID, ParameterID: r.request.ParameterID,
		SchemaVersion: r.request.SchemaVersion, ObservedAt: r.now, Status: supply.StatusError,
		ProviderRef: r.request.ProviderRef, ProviderVersion: providerVersion(r.request.ProviderRef),
		ProviderContentHash: r.request.ProviderContentHash, SigningKeyID: r.request.ProviderSigningKeyID,
		ErrorCode: code, ErrorDetail: detail,
	}
}

func (r *probeRun) ok(value any) supply.Observation {
	return supply.Observation{
		HostID: r.engine.HostID, EndpointID: r.request.EndpointID, ParameterID: r.request.ParameterID,
		SchemaVersion: r.request.SchemaVersion, Value: value, ObservedAt: r.now, Status: supply.StatusOK,
		ProviderRef: r.request.ProviderRef, ProviderVersion: providerVersion(r.request.ProviderRef),
		ProviderContentHash: r.request.ProviderContentHash, SigningKeyID: r.request.ProviderSigningKeyID,
		EvidenceRef: evidenceRef(value),
	}
}

func (r *probeRun) requireGrant(cap packmanifest.Capability) *supply.Observation {
	if r.engine.Profile == nil || !r.engine.Profile.GrantsForPack(r.packID, cap) {
		obs := r.fail(supply.ReasonCapabilityNotGranted, string(cap)+" is not granted to pack "+r.packID)
		return &obs
	}
	return nil
}

func (r *probeRun) broker(cap packmanifest.Capability) *capability.Broker {
	return capability.NewBroker(capability.BrokerOptions{
		Profile: r.engine.Profile,
		Entry: capability.Entry{
			ID: r.packID + ":probe", Op: "probe", PackRef: r.request.ProviderRef,
			Capabilities: []packmanifest.Capability{cap},
		},
		Logf: func(string, ...any) {},
	})
}

func (e *Engine) runOne(ctx context.Context, catalog *paramcatalog.Catalog, request supply.ProbeRequest, now time.Time) supply.Observation {
	run := &probeRun{engine: e, request: request, now: now}
	if request.Placement != supply.PlacementHost {
		return run.fail(supply.ReasonUnsupportedPlacement, request.Placement)
	}
	deadline, err := supply.ParseDeadline(request.Deadline)
	if err != nil {
		return run.fail(supply.ReasonProbeExpired, "invalid probe deadline: "+err.Error())
	}
	if !deadline.IsZero() && now.After(deadline) {
		return run.fail(supply.ReasonProbeExpired, "probe deadline passed")
	}
	// A probeApi 3 Agent verifies the exact contract before touching the host:
	// an unknown (id, schemaVersion) or a contractDigest mismatch refuses the
	// request with no probe. The Engine's per-parameter fence should never emit
	// such a request; this is the Agent-side fail-closed guard (C5 M6).
	param, ok := catalog.LookupVersion(request.ParameterID, request.SchemaVersion)
	if !ok {
		return run.fail(supply.ReasonVocabularyContractMismatch,
			fmt.Sprintf("Agent does not know contract %s@%d (fail-closed)", request.ParameterID, request.SchemaVersion))
	}
	if request.ContractDigest == "" || !strings.EqualFold(request.ContractDigest, paramcatalog.ContractDigest(param)) {
		return run.fail(supply.ReasonVocabularyContractMismatch,
			"contract digest does not match the Agent catalog (fail-closed)")
	}
	if param.Kind != paramcatalog.KindObserved || param.WriteAuthority != paramcatalog.WriteAuthorityProbeOnly {
		return run.fail("write-authority", "parameter is not observed/probe-only")
	}
	run.param = param

	endpointKind := ""
	if param.Scope == paramcatalog.ScopeEndpoint {
		if strings.TrimSpace(request.EndpointID) == "" {
			return run.fail(supply.ReasonEndpointMissing, "endpoint-scoped parameter requires an endpoint")
		}
		endpoint, ok := e.endpoint(request.EndpointID)
		if !ok {
			return run.fail(supply.ReasonEndpointMissing, "endpoint is not in the host inventory")
		}
		if len(param.EndpointKinds) > 0 && !slices.Contains(param.EndpointKinds, endpoint.Kind) {
			return run.fail(supply.ReasonProviderIncompatible, "endpoint kind is not declared by the parameter")
		}
		run.endpoint = endpoint
		endpointKind = endpoint.Kind
	} else if strings.TrimSpace(request.EndpointID) != "" {
		return run.fail("endpoint-invalid", "host-scoped parameter must not carry an endpoint")
	}

	packID, rev, err := parseProviderRef(request.ProviderRef)
	if err != nil {
		return run.fail(supply.ReasonProviderIncompatible, err.Error())
	}
	run.packID = packID
	if e.Loader == nil {
		return run.fail(supply.ReasonProviderUnpinned, "no pack loader configured (fail-closed)")
	}
	bundle, err := e.Loader.Load(ctx, packID, rev)
	if err != nil {
		return run.fail(supply.ReasonProviderUnpinned, err.Error())
	}
	if request.ProviderContentHash != "" && !strings.EqualFold(bundle.Hash, request.ProviderContentHash) {
		return run.fail(supply.ReasonProviderIncompatible, "bundle hash does not match the probe plan")
	}
	if request.ProviderSigningKeyID != bundle.SignatureKeyID {
		return run.fail(supply.ReasonProviderIncompatible, "signing key id does not match the verified bundle")
	}
	probe, ok := findProbe(bundle.Manifest, request.ParameterID, endpointKind, e.platform())
	if !ok {
		return run.fail(supply.ReasonProviderIncompatible, "pack does not declare this parameter/endpoint kind on this platform")
	}
	run.probe = probe

	if param.Scope == paramcatalog.ScopeEndpoint && probe.Kind != packmanifest.ProbeKindSQLQuery {
		return run.fail(supply.ReasonProviderIncompatible, "endpoint-scoped parameters require sql_query")
	}
	if param.Scope != paramcatalog.ScopeEndpoint && probe.Kind == packmanifest.ProbeKindSQLQuery {
		return run.fail(supply.ReasonProviderIncompatible, "host-scoped parameters cannot use sql_query")
	}

	return run.withTimeout(ctx, func() supply.Observation {
		switch probe.Kind {
		case packmanifest.ProbeKindSQLQuery:
			if obs := run.requireGrant(packmanifest.CapStoreRead); obs != nil {
				return *obs
			}
			return run.sql(ctx)
		case packmanifest.ProbeKindFileRead:
			if obs := run.requireGrant(packmanifest.CapFSRead); obs != nil {
				return *obs
			}
			return run.file()
		case packmanifest.ProbeKindRegistryRead:
			if obs := run.requireGrant(packmanifest.CapOSRead); obs != nil {
				return *obs
			}
			return run.registry()
		case packmanifest.ProbeKindWMIQuery:
			if obs := run.requireGrant(packmanifest.CapOSRead); obs != nil {
				return *obs
			}
			return run.wmi()
		case packmanifest.ProbeKindCommand:
			if obs := run.requireGrant(packmanifest.CapToolRun); obs != nil {
				return *obs
			}
			return run.command(ctx)
		default:
			return run.fail(supply.ReasonProviderIncompatible, "unsupported probe kind "+probe.Kind)
		}
	})
}

func (r *probeRun) sql(ctx context.Context) supply.Observation {
	policy, ok := r.engine.Profile.StoresForPack(r.packID)[r.endpoint.StoreProfile]
	if !ok {
		return r.fail(supply.ReasonCapabilityNotGranted, "store profile is not granted to pack "+r.packID)
	}
	mode := strings.ToLower(strings.TrimSpace(policy.Mode))
	if mode != "" && mode != capstore.ModeReadOnly {
		return r.fail(supply.ReasonCapabilityNotGranted, "store profile mode must be read-only for a probe")
	}
	policy.Mode = capstore.ModeReadOnly
	policy.AllowTx = false
	policy.AllowMulti = false
	policy.MaxRows = minPositive(policy.MaxRows, r.probe.MaxRows)
	policy.MaxBytes = minPositive(policy.MaxBytes, r.probe.MaxBytes)
	if r.probe.Timeout != "" {
		if probeTimeout, err := time.ParseDuration(r.probe.Timeout); err == nil && probeTimeout > 0 {
			profileTimeout := policy.TimeoutDuration()
			if profileTimeout <= 0 || probeTimeout < profileTimeout {
				policy.Timeout = r.probe.Timeout
			}
		}
	}
	dsn, ok := capability.EnvSecretLookup(policy.DSNSecret)
	if !ok || dsn == "" {
		return r.fail(supply.ReasonCapabilityNotGranted, "store DSN secret is not configured")
	}
	result, err := capstore.NewHandler().Exec(ctx, r.endpoint.StoreProfile, policy, dsn, capability.StoreRequest{
		Statements: []capability.StoreStatement{{SQL: r.probe.Query}},
	})
	if err != nil {
		detail := err.Error()
		if dsn != "" {
			detail = strings.ReplaceAll(detail, dsn, "<redacted>")
		}
		return r.fail(supply.ReasonProbeError, detail)
	}
	if len(result.Rows) != 1 {
		return r.fail(supply.ReasonValueInvalid, fmt.Sprintf("expected exactly one row, got %d", len(result.Rows)))
	}
	if r.probe.Output == nil || r.probe.Output.Column < 0 || r.probe.Output.Column >= len(result.Rows[0]) {
		return r.fail(supply.ReasonValueInvalid, "output column is out of range")
	}
	value := normalizeValue(result.Rows[0][r.probe.Output.Column])
	if err := supply.ValidateValue(r.param, value); err != nil {
		return r.fail(supply.ReasonValueInvalid, err.Error())
	}
	return r.ok(value)
}

func (r *probeRun) file() supply.Observation {
	if r.probe.Output == nil {
		return r.fail(supply.ReasonValueInvalid, "file_read output is missing")
	}
	broker := r.broker(packmanifest.CapFSRead)
	defer broker.Close()
	// The PE version selector reads the version resource through the platform
	// API; maxBytes caps value reads, not the image size.
	if r.probe.Output.Selector == packmanifest.ProbeSelectorVersion {
		resolved, err := broker.ResolveFSAbsolute(r.probe.Path)
		if err != nil {
			return r.fail(supply.ReasonProbeError, err.Error())
		}
		version, err := fileVersion(resolved)
		if err != nil {
			return r.fail(supply.ReasonProbeError, err.Error())
		}
		if err := supply.ValidateValue(r.param, version); err != nil {
			return r.fail(supply.ReasonValueInvalid, err.Error())
		}
		return r.ok(version)
	}
	maxBytes := probeMaxBytes(r.probe.MaxBytes)
	_, data, err := broker.FSReadAbsoluteLimit(r.probe.Path, maxBytes)
	if err != nil {
		return r.fail(supply.ReasonProbeError, err.Error())
	}
	var value any
	switch r.probe.Output.Selector {
	case packmanifest.ProbeSelectorText:
		value = strings.TrimSpace(string(data))
	case packmanifest.ProbeSelectorSHA256:
		sum := sha256.Sum256(data)
		value = hex.EncodeToString(sum[:])
	case packmanifest.ProbeSelectorJSON:
		value, err = selectJSON(data, r.probe.Output.Pointer)
		if err != nil {
			return r.fail(supply.ReasonValueInvalid, err.Error())
		}
	default:
		return r.fail(supply.ReasonValueInvalid, "unsupported file_read selector "+r.probe.Output.Selector)
	}
	if err := supply.ValidateValue(r.param, value); err != nil {
		return r.fail(supply.ReasonValueInvalid, err.Error())
	}
	return r.ok(value)
}

func (r *probeRun) command(ctx context.Context) supply.Observation {
	if r.probe.Output == nil {
		return r.fail(supply.ReasonValueInvalid, "command output is missing")
	}
	broker := r.broker(packmanifest.CapToolRun)
	defer broker.Close()
	out, truncated, err := broker.RunToolFixedLimited(ctx, r.probe.Tool, r.probe.Args)
	if err != nil {
		return r.fail(supply.ReasonProbeError, err.Error())
	}
	if truncated {
		return r.fail(supply.ReasonProbeError, "tool output was truncated at the host output cap")
	}
	maxBytes := probeMaxBytes(r.probe.MaxBytes)
	if len(out) > maxBytes {
		return r.fail(supply.ReasonProbeError, fmt.Sprintf("tool output exceeds maxBytes %d", maxBytes))
	}
	var value any
	switch r.probe.Output.Selector {
	case packmanifest.ProbeSelectorText:
		value = strings.TrimSpace(string(out))
	case packmanifest.ProbeSelectorJSON:
		value, err = selectJSON(out, r.probe.Output.Pointer)
		if err != nil {
			return r.fail(supply.ReasonValueInvalid, err.Error())
		}
	default:
		return r.fail(supply.ReasonValueInvalid, "unsupported command selector "+r.probe.Output.Selector)
	}
	if err := supply.ValidateValue(r.param, value); err != nil {
		return r.fail(supply.ReasonValueInvalid, err.Error())
	}
	return r.ok(value)
}

func (e *Engine) endpoint(id string) (Endpoint, bool) {
	for _, endpoint := range e.Endpoints {
		if endpoint.EndpointID == id {
			return endpoint, true
		}
	}
	return Endpoint{}, false
}

func (e *Engine) platform() string {
	if e.Platform != "" {
		return e.Platform
	}
	return runtime.GOOS
}

func findProbe(m packmanifest.Manifest, parameterID, endpointKind, platform string) (packmanifest.Probe, bool) {
	if m.APIVersion != packmanifest.APIVersionV2 || m.Kind != "probe" {
		return packmanifest.Probe{}, false
	}
	for _, probe := range m.Probes {
		if probe.Parameter != parameterID || probe.EndpointKind != endpointKind {
			continue
		}
		if len(probe.Platforms) > 0 && !slices.Contains(probe.Platforms, platform) {
			continue
		}
		return probe, true
	}
	return packmanifest.Probe{}, false
}

func parseProviderRef(ref string) (string, int, error) {
	at := strings.LastIndex(ref, "@")
	if at <= 0 || at == len(ref)-1 {
		return "", 0, fmt.Errorf("providerRef %q must be pack@rev", ref)
	}
	rev, err := strconv.Atoi(ref[at+1:])
	if err != nil || rev < 1 {
		return "", 0, fmt.Errorf("providerRef %q has an invalid rev", ref)
	}
	return ref[:at], rev, nil
}

func providerVersion(ref string) string {
	if at := strings.LastIndex(ref, "@"); at >= 0 && at < len(ref)-1 {
		return ref[at+1:]
	}
	return ""
}

func normalizeValue(value any) any {
	switch v := value.(type) {
	case []byte:
		return string(v)
	default:
		return v
	}
}

func minPositive(a, b int) int {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}

func probeMaxBytes(declared int) int {
	if declared <= 0 {
		return defaultProbeMaxBytes
	}
	return declared
}

func probeTimeout(declared string) time.Duration {
	if declared != "" {
		if d, err := time.ParseDuration(declared); err == nil && d > 0 {
			return d
		}
	}
	return 30 * time.Second
}

// withTimeout bounds one probe execution. The underlying operation may not be
// cancellable (file/registry reads), but the Agent must not stall the tick: the
// goroutine finishes into a buffered channel and the run reports a probe error.
func (r *probeRun) withTimeout(ctx context.Context, fn func() supply.Observation) supply.Observation {
	timeout := probeTimeout(r.probe.Timeout)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	done := make(chan supply.Observation, 1)
	go func() { done <- fn() }()
	select {
	case observation := <-done:
		return observation
	case <-runCtx.Done():
		return r.fail(supply.ReasonProbeExpired, "probe timed out after "+timeout.String())
	}
}

func evidenceRef(value any) string {
	sum := sha256.Sum256([]byte(fmt.Sprint(value)))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// selectJSON decodes one JSON document and resolves an RFC 6901 pointer. A
// pointer of "" selects the whole document; numbers stay json.Number so the
// catalog validator can reject fractional integers.
func selectJSON(data []byte, pointer string) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON content (fail-closed)")
	}
	return jsonPointer(doc, pointer)
}

func jsonPointer(value any, pointer string) (any, error) {
	if pointer == "" {
		return value, nil
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil, fmt.Errorf("JSON pointer %q must start with /", pointer)
	}
	current := value
	for _, token := range strings.Split(pointer[1:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return nil, fmt.Errorf("JSON pointer %q does not resolve", pointer)
			}
			current = next
		case []any:
			index, err := strconv.Atoi(token)
			if err != nil || index < 0 || index >= len(node) {
				return nil, fmt.Errorf("JSON pointer %q index %q is out of range", pointer, token)
			}
			current = node[index]
		default:
			return nil, fmt.Errorf("JSON pointer %q does not resolve through %T", pointer, current)
		}
	}
	if current == nil {
		return nil, fmt.Errorf("JSON pointer %q selects null", pointer)
	}
	return current, nil
}
