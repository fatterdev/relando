package httpserver

// C5/M4: pack contract admission at publish.
//
// A pack declares parameter edges. Probe packs *propose*: a `provides` edge for
// an unknown (id, schemaVersion) carries the semantic contract fields, is
// recorded as a `proposed` contract plus a `proposed` provider edge in the same
// transaction as the pack, and stays inert until the owner admits it (M4
// decision 1/2). Executor packs *consume*: every `requires`/`consumes`/
// `produces` edge must already be admitted, and a deprecated or retired
// versioned edge is a hard 422 with the precise reason (M4 decision 6/7).
//
// The gate reads the serving snapshot's admission projection (one read per
// rebuild); the pure wrappers below run catalog-only, which keeps the
// floor-intentional unit tests and pre-M4 callers unchanged.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

// PackContractOutcome is what validatePackContractsForPublish returns: the
// admission rows to write in the pack's transaction, plus non-fatal warnings.
type PackContractOutcome struct {
	Proposals     []store.ProposalInput
	ProviderEdges []store.ProviderProposal
	Warnings      []string
}

// packContractError is a structured publish refusal. Code is an admission
// reason code (pkg/supply) or "contract-invalid"; the HTTP layer renders it as
// the machine-readable 422 body, so a Portal can name the parameter and the
// replacement instead of parsing a message.
type packContractError struct {
	Code          string
	Detail        string
	ParameterID   string
	SchemaVersion int
	ReplacedBy    int
	MissingFields []string
}

func (e *packContractError) Error() string {
	if len(e.MissingFields) > 0 {
		return fmt.Sprintf("%s: missing %s", e.Detail, strings.Join(e.MissingFields, ", "))
	}
	return e.Detail
}

// validatePackContracts is the C3/C4 catalog admission gate against the
// embedded floor. The publish handler passes the active catalog revision and
// the admission projection through validatePackContractsForPublish (C5/M2/M4);
// this wrapper keeps the pure tests and any floor-intentional caller unchanged.
func validatePackContracts(m packmanifest.Manifest) error {
	catalog, err := paramcatalog.Load()
	if err != nil {
		return err
	}
	return validatePackContractsWithCatalog(m, catalog)
}

// validatePackContractsWithCatalog is the catalog-only admission gate: it
// validates the declared edges against the given parameter catalog, including
// executor write authority, and writes nothing. A zero projection means "no
// admission projection": the catalog is authoritative, which is the pre-M4
// behavior the unit tests pin.
func validatePackContractsWithCatalog(m packmanifest.Manifest, catalog *paramcatalog.Catalog) error {
	_, err := validatePackContractsForPublish(m, catalog, store.AdmissionProjection{}, "")
	return err
}

// validatePackContractsForPublish is the C5/M4 publish gate. It returns the
// proposals a probe pack contributes (contracts plus provider edges) and fails
// closed on an executor edge that is not admitted, naming the precise reason.
//
// A zero projection (nil Parameters) means the caller has no admission
// projection; only the catalog checks run. The DB-backed publish path always
// passes the snapshot projection, so the admission rules apply there.
func validatePackContractsForPublish(m packmanifest.Manifest, catalog *paramcatalog.Catalog, projection store.AdmissionProjection, actor string) (PackContractOutcome, error) {
	outcome := PackContractOutcome{
		Proposals:     []store.ProposalInput{},
		ProviderEdges: []store.ProviderProposal{},
		Warnings:      []string{},
	}
	if m.APIVersion != packmanifest.APIVersionV2 {
		return outcome, nil
	}
	if catalog == nil {
		return outcome, fmt.Errorf("pack manifest %s: no catalog (fail-closed)", m.ID)
	}
	if m.Parameters == nil {
		return outcome, fmt.Errorf("pack manifest %s: v2 pack has no parameters block (fail-closed)", m.ID)
	}
	switch m.Kind {
	case "probe":
		proposed, err := probePackProposals(m, catalog, projection, actor, &outcome)
		if err != nil {
			return outcome, err
		}
		if err := catalog.ValidateProvides(knownProvides(m, catalog)); err != nil {
			return outcome, fmt.Errorf("pack manifest %s: %w", m.ID, err)
		}
		if err := validateProbeScopes(m, proposalLookup(catalog, proposed)); err != nil {
			return outcome, err
		}
	case "executor":
		for _, group := range []struct {
			edge     string
			contract []packmanifest.ParameterContract
		}{
			{"requires", m.Parameters.Requires},
			{"consumes", m.Parameters.Consumes},
			{"produces", m.Parameters.Produces},
		} {
			if err := validateExecutorEdges(m, group.edge, group.contract, projection); err != nil {
				return outcome, err
			}
		}
		if err := catalog.ValidateRequires(catalogContracts(m.Parameters.Requires)); err != nil {
			return outcome, fmt.Errorf("pack manifest %s: %w", m.ID, err)
		}
		if err := catalog.ValidateRequires(catalogContracts(m.Parameters.Consumes)); err != nil {
			return outcome, fmt.Errorf("pack manifest %s: consumes: %w", m.ID, err)
		}
		if err := catalog.ValidateProduces(catalogContracts(m.Parameters.Produces)); err != nil {
			return outcome, fmt.Errorf("pack manifest %s: %w", m.ID, err)
		}
	default:
		return outcome, fmt.Errorf("pack manifest %s: kind %q is not admitted (fail-closed)", m.ID, m.Kind)
	}
	return outcome, nil
}

// parameterLookup resolves one pinned contract. The proposal map wins: a
// proposed parameter is not in the served document yet, and the probe
// declaration must be cross-checked against the proposal, not skipped.
type parameterLookup func(id string, schemaVersion int) (paramcatalog.Parameter, bool)

// proposalLookup combines the proposals of this publish with the catalog.
func proposalLookup(catalog *paramcatalog.Catalog, proposed map[string]paramcatalog.Parameter) parameterLookup {
	return func(id string, schemaVersion int) (paramcatalog.Parameter, bool) {
		if p, ok := proposed[supply.AdmissionKey(id, schemaVersion)]; ok {
			return p, true
		}
		return catalog.LookupVersion(id, schemaVersion)
	}
}

// knownProvides returns the provides edges that resolve in the catalog. A
// proposed edge is validated by its proposal contract instead, so
// ValidateProvides must not see it.
func knownProvides(m packmanifest.Manifest, catalog *paramcatalog.Catalog) []paramcatalog.Contract {
	out := make([]paramcatalog.Contract, 0, len(m.Parameters.Provides))
	for _, ct := range m.Parameters.Provides {
		if _, ok := catalog.LookupVersion(ct.ID, ct.SchemaVersion); !ok {
			continue
		}
		out = append(out, catalogContract(ct))
	}
	return out
}

// probePackProposals resolves every `provides` edge of a probe pack: it rejects
// a non-admitted catalogued contract, builds a proposal for an unknown one, and
// records one proposed provider edge per provides edge (a signed pack is not an
// admitted provider, M4 decision 3).
func probePackProposals(m packmanifest.Manifest, catalog *paramcatalog.Catalog, projection store.AdmissionProjection, actor string, outcome *PackContractOutcome) (map[string]paramcatalog.Parameter, error) {
	proposed := make(map[string]paramcatalog.Parameter, len(m.Parameters.Provides))
	capabilities := probeCapabilities(m)
	riskClass := riskClassFor(capabilities)
	view := projection.View()
	for i, ct := range m.Parameters.Provides {
		label := fmt.Sprintf("provides[%d] %q@%d", i, ct.ID, ct.SchemaVersion)
		p, inCatalog := catalog.LookupVersion(ct.ID, ct.SchemaVersion)
		if inCatalog {
			if block, blocked := packEdgeAdmission(view, ct.ID, ct.SchemaVersion); blocked {
				return nil, &packContractError{
					Code: block.Code, Detail: fmt.Sprintf("pack manifest %s: %s: %s", m.ID, label, block.Detail),
					ParameterID: block.ParameterID, SchemaVersion: ct.SchemaVersion, ReplacedBy: block.ReplacedBy,
				}
			}
			if mismatch := proposalFieldMismatch(ct, p); len(mismatch) > 0 {
				outcome.Warnings = append(outcome.Warnings, fmt.Sprintf(
					"pack manifest %s: %s declares %s, which the catalog contract ignores (the catalog wins)",
					m.ID, label, strings.Join(mismatch, ", ")))
			}
		} else {
			proposal, err := buildPackProposal(m, label, ct)
			if err != nil {
				return nil, err
			}
			proposed[supply.AdmissionKey(proposal.ID, proposal.SchemaVersion)] = proposal
			outcome.Proposals = append(outcome.Proposals, store.ProposalInput{
				Contract:      proposal,
				Actor:         actor,
				ProposerKind:  store.ProposerKindPack,
				PackID:        m.ID,
				PackRev:       m.Rev,
				Justification: "pack publish",
			})
		}
		outcome.ProviderEdges = append(outcome.ProviderEdges, store.ProviderProposal{
			ParameterID:   ct.ID,
			SchemaVersion: ct.SchemaVersion,
			PackID:        m.ID,
			Rev:           m.Rev,
			Capabilities:  capabilities,
			RiskClass:     riskClass,
			Proposer:      actor,
			Justification: "pack publish",
		})
	}
	return proposed, nil
}

// buildPackProposal turns an unknown provides edge into the contract the owner
// reviews. The semantic fields are mandatory for a new parameter (M4 decision
// 2); a missing field is a 422 contract-invalid that names every gap at once.
// The optional v2 fields are copied through: constraints and a unit are v2
// semantic fields and require digestVersion 2 (SR-D10), while conceptRefs and
// examples are metadata that a v2 document may carry on a v1 contract.
func buildPackProposal(m packmanifest.Manifest, label string, ct packmanifest.ParameterContract) (paramcatalog.Parameter, error) {
	var missing []string
	require := func(field, value string) {
		if strings.TrimSpace(value) == "" {
			missing = append(missing, field)
		}
	}
	require("scope", ct.Scope)
	require("cardinality", ct.Cardinality)
	require("sensitivity", ct.Sensitivity)
	require("writeAuthority", ct.WriteAuthority)
	require("type", ct.Type)
	if ct.Scope == paramcatalog.ScopeEndpoint {
		require("endpointKinds", strings.Join(ct.EndpointKinds, ""))
	}
	require("freshness", ct.Freshness) // kind is observed for a probe
	if (ct.Constraints != nil || strings.TrimSpace(ct.Unit) != "") &&
		ct.DigestVersion != paramcatalog.DigestVersionV2 {
		require("digestVersion", "")
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return paramcatalog.Parameter{}, &packContractError{
			Code:          "contract-invalid",
			Detail:        fmt.Sprintf("pack manifest %s: %s is not in the catalog and cannot be proposed", m.ID, label),
			ParameterID:   ct.ID,
			SchemaVersion: ct.SchemaVersion,
			MissingFields: missing,
		}
	}
	constraints := ct.Constraints
	if constraints != nil {
		copied := *constraints
		if copied.Empty() {
			constraints = nil
		} else {
			constraints = &copied
		}
	}
	var conceptRefs []paramcatalog.ConceptRef
	if len(ct.ConceptRefs) > 0 {
		conceptRefs = append([]paramcatalog.ConceptRef{}, ct.ConceptRefs...)
	}
	var examples []any
	if len(ct.Examples) > 0 {
		examples = append([]any{}, ct.Examples...)
	}
	proposal := paramcatalog.Parameter{
		ID:             ct.ID,
		DisplayName:    ct.ID,
		Description:    fmt.Sprintf("Proposed by pack %s@%d", m.ID, m.Rev),
		SchemaVersion:  ct.SchemaVersion,
		DigestVersion:  ct.DigestVersion,
		Type:           ct.Type,
		Unit:           ct.Unit,
		Domain:         ct.Domain,
		Constraints:    constraints,
		ConceptRefs:    conceptRefs,
		Examples:       examples,
		Cardinality:    ct.Cardinality,
		Scope:          ct.Scope,
		EndpointKinds:  append([]string(nil), ct.EndpointKinds...),
		Kind:           paramcatalog.KindObserved,
		Sensitivity:    ct.Sensitivity,
		Owner:          "seat:catalog-owner",
		Freshness:      ct.Freshness,
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: ct.WriteAuthority,
	}
	if err := paramcatalog.ValidateParameter(proposal); err != nil {
		return paramcatalog.Parameter{}, &packContractError{
			Code:          "contract-invalid",
			Detail:        fmt.Sprintf("pack manifest %s: %s cannot be proposed: %v", m.ID, label, err),
			ParameterID:   ct.ID,
			SchemaVersion: ct.SchemaVersion,
		}
	}
	return proposal, nil
}

// proposalFieldMismatch lists the optional semantic fields an edge declares
// that disagree with the served contract. They are ignored (the catalog wins),
// so they are a warning, never a way to change a contract through a pack.
func proposalFieldMismatch(ct packmanifest.ParameterContract, p paramcatalog.Parameter) []string {
	var mismatch []string
	if ct.Type != "" && ct.Type != p.Type {
		mismatch = append(mismatch, fmt.Sprintf("type %q (catalog %q)", ct.Type, p.Type))
	}
	if ct.Scope != "" && ct.Scope != p.Scope {
		mismatch = append(mismatch, fmt.Sprintf("scope %q (catalog %q)", ct.Scope, p.Scope))
	}
	if ct.Cardinality != "" && ct.Cardinality != p.Cardinality {
		mismatch = append(mismatch, fmt.Sprintf("cardinality %q (catalog %q)", ct.Cardinality, p.Cardinality))
	}
	if ct.Sensitivity != "" && ct.Sensitivity != p.Sensitivity {
		mismatch = append(mismatch, fmt.Sprintf("sensitivity %q (catalog %q)", ct.Sensitivity, p.Sensitivity))
	}
	if ct.WriteAuthority != "" && ct.WriteAuthority != p.WriteAuthority {
		mismatch = append(mismatch, fmt.Sprintf("writeAuthority %q (catalog %q)", ct.WriteAuthority, p.WriteAuthority))
	}
	return mismatch
}

// validateExecutorEdges applies the admission gate to one executor edge group.
// A versioned edge to a deprecated, retired, or non-admitted contract is a hard
// 422: an executor consumes contracts, it never proposes them (M4 decision 1).
// A zero projection leaves the catalog authoritative (pre-M4 behavior).
func validateExecutorEdges(m packmanifest.Manifest, group string, contracts []packmanifest.ParameterContract, projection store.AdmissionProjection) error {
	if projection.Parameters == nil {
		return nil
	}
	view := projection.View()
	for i, ct := range contracts {
		if block, blocked := admissionStateBlock(view, ct.ID, ct.SchemaVersion, false); blocked {
			return &packContractError{
				Code: block.Code, Detail: fmt.Sprintf("pack manifest %s: %s[%d] %q@%d: %s", m.ID, group, i, ct.ID, ct.SchemaVersion, block.Detail),
				ParameterID: block.ParameterID, SchemaVersion: ct.SchemaVersion, ReplacedBy: block.ReplacedBy,
			}
		}
		if _, known := view.State(ct.ID, ct.SchemaVersion); !known {
			// The projection is present and has no row for this contract: an
			// executor edge must already be admitted, so absence fails closed.
			return &packContractError{
				Code: supply.ReasonParameterNotAdmitted,
				Detail: fmt.Sprintf("pack manifest %s: %s[%d] %q@%d: no admission row (fail-closed)",
					m.ID, group, i, ct.ID, ct.SchemaVersion),
				ParameterID: ct.ID, SchemaVersion: ct.SchemaVersion,
			}
		}
	}
	return nil
}

// packEdgeAdmission maps one versioned edge to the precise admission refusal.
// Deprecation always blocks a versioned edge (M4 decision 6); an absent row is
// not blocked here, so the caller decides whether absence fails closed.
func packEdgeAdmission(view *supply.AdmissionView, id string, schemaVersion int) (admissionDimBlock, bool) {
	return admissionStateBlock(view, id, schemaVersion, false)
}

// probeCapabilities is the stable union of the capabilities the pack's probes
// declare, so the proposed provider edge carries the risk surface the owner
// reviews. Sorted for a deterministic row and audit payload.
func probeCapabilities(m packmanifest.Manifest) []string {
	seen := map[string]struct{}{}
	for _, probe := range m.Probes {
		for _, capability := range probe.Capabilities {
			if strings.TrimSpace(capability) == "" {
				continue
			}
			seen[capability] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for capability := range seen {
		out = append(out, capability)
	}
	sort.Strings(out)
	return out
}

// riskClassFor mirrors the high-risk capability set (ADR-0010): a provider edge
// that can execute, read the host store, or reach the network is high risk.
func riskClassFor(capabilities []string) string {
	for _, capability := range capabilities {
		switch capability {
		case "tool_run", "store_exec", "net_http", "net_tcp":
			return "high"
		}
	}
	return "low"
}

// validateProbeScopes cross-checks each probe declaration against the pinned
// contract (the catalog or a proposal). packmanifest validates the declaration
// shape; this gate prevents a host-scoped read from satisfying an
// endpoint-scoped parameter (or vice versa) and catches a missing/mismatched
// provides type.
func validateProbeScopes(m packmanifest.Manifest, lookup parameterLookup) error {
	provides := make(map[string]packmanifest.ParameterContract, len(m.Parameters.Provides))
	for _, ct := range m.Parameters.Provides {
		provides[ct.ID] = ct
	}
	for i, probe := range m.Probes {
		// Resolve the probe against the pinned provides contract, not the
		// active version: a deprecated pinned schemaVersion is cross-checked
		// against its own contract (C5/M2), never against a newer active one.
		p, ok := lookup(probe.Parameter, provides[probe.Parameter].SchemaVersion)
		if !ok {
			continue // ValidateProvides / the proposal gate already failed closed.
		}
		if p.Kind != paramcatalog.KindObserved || p.WriteAuthority != paramcatalog.WriteAuthorityProbeOnly {
			return fmt.Errorf("pack manifest %s: probes[%d]: parameter %q is not observed/probe-only (fail-closed)", m.ID, i, probe.Parameter)
		}
		ct := provides[probe.Parameter]
		if p.Scope == paramcatalog.ScopeEndpoint {
			if probe.Kind != packmanifest.ProbeKindSQLQuery {
				return fmt.Errorf("pack manifest %s: probes[%d]: endpoint-scoped parameter %q requires the sql_query kind (got %q)", m.ID, i, probe.Parameter, probe.Kind)
			}
			if len(ct.EndpointKinds) == 0 {
				return fmt.Errorf("pack manifest %s: probes[%d]: provides %q must declare endpointKinds for an endpoint-scoped parameter", m.ID, i, probe.Parameter)
			}
			if probe.EndpointKind == "" {
				return fmt.Errorf("pack manifest %s: probes[%d]: endpointKind required for endpoint-scoped parameter %q", m.ID, i, probe.Parameter)
			}
			if !hasString(ct.EndpointKinds, probe.EndpointKind) {
				return fmt.Errorf("pack manifest %s: probes[%d]: endpointKind %q is not declared by provides %q", m.ID, i, probe.EndpointKind, probe.Parameter)
			}
			if len(p.EndpointKinds) > 0 && !hasString(p.EndpointKinds, probe.EndpointKind) {
				return fmt.Errorf("pack manifest %s: probes[%d]: endpointKind %q is not declared by the catalog parameter %q", m.ID, i, probe.EndpointKind, probe.Parameter)
			}
		} else {
			if probe.Kind == packmanifest.ProbeKindSQLQuery {
				return fmt.Errorf("pack manifest %s: probes[%d]: host-scoped parameter %q cannot use the sql_query kind", m.ID, i, probe.Parameter)
			}
			if probe.EndpointKind != "" {
				return fmt.Errorf("pack manifest %s: probes[%d]: host-scoped parameter %q must not declare endpointKind %q", m.ID, i, probe.Parameter, probe.EndpointKind)
			}
		}
		if probe.Output != nil && probe.Output.Type != p.Type {
			return fmt.Errorf("pack manifest %s: probes[%d]: output.type %q does not match catalog type %q", m.ID, i, probe.Output.Type, p.Type)
		}
	}
	return nil
}

func hasString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func catalogContracts(in []packmanifest.ParameterContract) []paramcatalog.Contract {
	out := make([]paramcatalog.Contract, 0, len(in))
	for _, ct := range in {
		out = append(out, catalogContract(ct))
	}
	return out
}

func catalogContract(ct packmanifest.ParameterContract) paramcatalog.Contract {
	return paramcatalog.Contract{
		ID: ct.ID, SchemaVersion: ct.SchemaVersion,
		EndpointKinds: append([]string(nil), ct.EndpointKinds...),
		Type:          ct.Type, Optional: ct.Optional,
	}
}
