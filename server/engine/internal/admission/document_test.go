package admission

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// testParameter renders one valid host-scoped observed contract.
func testParameter(id string, version int) paramcatalog.Parameter {
	return paramcatalog.Parameter{
		ID:             id,
		DisplayName:    "Test " + id,
		Description:    "test parameter",
		SchemaVersion:  version,
		Type:           paramcatalog.TypeInteger,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindObserved,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Freshness:      "1h",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityProbeOnly,
	}
}

// emptyBase parses an empty catalog revision with no compatibility data.
func emptyBase(t *testing.T) *paramcatalog.Catalog {
	t.Helper()
	base, err := paramcatalog.Parse([]byte(`{"schemaVersion":1,"parameters":[],"legacyDims":[]}`))
	if err != nil {
		t.Fatalf("parse empty base: %v", err)
	}
	return base
}

// TestBuildDocumentFloorIdentity is the M3.10 invariant: the embedded floor as
// the base plus one admission row per floor parameter reproduces the floor
// document and digest exactly. The SR4 floor carries deprecated v1 twins
// alongside the active v2 contracts, so the row state follows the lifecycle.
func TestBuildDocumentFloorIdentity(t *testing.T) {
	floor, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("load floor: %v", err)
	}
	contracts := make([]Contract, 0, len(floor.Parameters))
	for _, p := range floor.Parameters {
		switch p.Lifecycle {
		case paramcatalog.LifecycleActive:
			contracts = append(contracts, Contract{Parameter: p, State: ParameterAdmitted})
		case paramcatalog.LifecycleDeprecated:
			contracts = append(contracts, Contract{Parameter: p, State: ParameterDeprecated, ReplacedBy: p.ReplacedBy})
		default:
			t.Fatalf("floor parameter %q@%d is %q, the invariant assumes active or deprecated contracts", p.ID, p.SchemaVersion, p.Lifecycle)
		}
	}
	doc, canonical, digest, err := BuildDocument(floor, contracts)
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	wantCanonical, err := paramcatalog.Canonical(floor)
	if err != nil {
		t.Fatalf("canonical floor: %v", err)
	}
	if !bytes.Equal(canonical, wantCanonical) {
		t.Errorf("canonical document differs from the floor\n got: %s\nwant: %s", canonical, wantCanonical)
	}
	if want := paramcatalog.EmbeddedVersion(); digest != want {
		t.Errorf("digest = %q, want the embedded floor digest %q", digest, want)
	}
	if got := paramcatalog.CanonicalDigest(doc); got != digest {
		t.Errorf("parsed document digest = %q, want %q", got, digest)
	}
}

func TestBuildDocumentDeprecated(t *testing.T) {
	v1 := testParameter("p.one", 1)
	v2 := testParameter("p.one", 2)
	doc, canonical, digest, err := BuildDocument(emptyBase(t), []Contract{
		{Parameter: v1, State: ParameterDeprecated, ReplacedBy: 2},
		{Parameter: v2, State: ParameterAdmitted},
	})
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	old, ok := doc.LookupVersion("p.one", 1)
	if !ok {
		t.Fatal("deprecated contract is absent from the document")
	}
	if old.Lifecycle != paramcatalog.LifecycleDeprecated {
		t.Errorf("deprecated contract lifecycle = %q, want %q", old.Lifecycle, paramcatalog.LifecycleDeprecated)
	}
	if old.ReplacedBy != 2 {
		t.Errorf("deprecated contract replacedBy = %d, want 2", old.ReplacedBy)
	}
	active, ok := doc.Lookup("p.one")
	if !ok || active.SchemaVersion != 2 {
		t.Fatalf("active lookup = (%d, %v), want schemaVersion 2", active.SchemaVersion, ok)
	}
	if active.Lifecycle != paramcatalog.LifecycleActive {
		t.Errorf("active contract lifecycle = %q, want %q", active.Lifecycle, paramcatalog.LifecycleActive)
	}
	if !bytes.Contains(canonical, []byte(`"lifecycle":"deprecated"`)) {
		t.Errorf("canonical document does not carry the deprecated lifecycle: %s", canonical)
	}
	if !bytes.Contains(canonical, []byte(`"replacedBy":2`)) {
		t.Errorf("canonical document does not carry replacedBy: %s", canonical)
	}
	if got := paramcatalog.CanonicalDigest(doc); got != digest {
		t.Errorf("document digest = %q, want %q", got, digest)
	}
}

func TestBuildDocumentOmitsUnservableStates(t *testing.T) {
	base := emptyBase(t)
	_, _, emptyDigest, err := BuildDocument(base, nil)
	if err != nil {
		t.Fatalf("BuildDocument(empty): %v", err)
	}
	for _, state := range []string{
		ParameterProposed,
		ParameterInReview,
		ParameterRetired,
		ParameterRejected,
		ParameterWithdrawn,
	} {
		doc, canonical, digest, err := BuildDocument(base, []Contract{
			{Parameter: testParameter("p.one", 1), State: state},
		})
		if err != nil {
			t.Errorf("state %q: BuildDocument: %v", state, err)
			continue
		}
		if len(doc.Parameters) != 0 {
			t.Errorf("state %q: document has %d parameters, want 0", state, len(doc.Parameters))
		}
		if _, ok := doc.LookupVersion("p.one", 1); ok {
			t.Errorf("state %q: contract is resolvable", state)
		}
		if strings.Contains(string(canonical), "p.one") {
			t.Errorf("state %q: contract id is in the canonical document: %s", state, canonical)
		}
		if digest != emptyDigest {
			t.Errorf("state %q: digest = %q, want the empty-document digest %q", state, digest, emptyDigest)
		}
	}
}

func TestBuildDocumentRejectsDuplicateAndTwoActive(t *testing.T) {
	base := emptyBase(t)
	dup := testParameter("p.one", 1)
	if _, _, _, err := BuildDocument(base, []Contract{
		{Parameter: dup, State: ParameterAdmitted},
		{Parameter: dup, State: ParameterDeprecated, ReplacedBy: 2},
	}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate (id, schemaVersion) error = %v, want a duplicate rejection", err)
	}
	if _, _, _, err := BuildDocument(base, []Contract{
		{Parameter: testParameter("p.one", 1), State: ParameterAdmitted},
		{Parameter: testParameter("p.one", 2), State: ParameterAdmitted},
	}); err == nil || !strings.Contains(err.Error(), "more than one active") {
		t.Errorf("two active versions error = %v, want an active-version rejection", err)
	}
}

func TestBuildDocumentRejectsUnknownState(t *testing.T) {
	for _, state := range []string{"", "bogus", "Admitted", ProviderRevoked} {
		_, _, _, err := BuildDocument(emptyBase(t), []Contract{
			{Parameter: testParameter("p.one", 1), State: state},
		})
		if !errors.Is(err, ErrUnknownState) {
			t.Errorf("state %q: error = %v, want ErrUnknownState", state, err)
		}
	}
}

func TestBuildDocumentRequiresBase(t *testing.T) {
	if _, _, _, err := BuildDocument(nil, nil); err == nil {
		t.Fatal("nil base was accepted")
	}
}

func TestBuildDocumentCanonicalRoundTrip(t *testing.T) {
	doc, canonical, digest, err := BuildDocument(emptyBase(t), []Contract{
		{Parameter: testParameter("p.one", 1), State: ParameterDeprecated, ReplacedBy: 2},
		{Parameter: testParameter("p.one", 2), State: ParameterAdmitted},
		{Parameter: testParameter("p.two", 1), State: ParameterAdmitted},
	})
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	reparsed, err := paramcatalog.Parse(canonical)
	if err != nil {
		t.Fatalf("parse canonical document: %v", err)
	}
	recanonical, err := paramcatalog.Canonical(reparsed)
	if err != nil {
		t.Fatalf("re-canonicalize document: %v", err)
	}
	if !bytes.Equal(canonical, recanonical) {
		t.Errorf("canonical bytes do not round-trip\n got: %s\nwant: %s", recanonical, canonical)
	}
	if got := paramcatalog.CanonicalDigest(reparsed); got != digest {
		t.Errorf("round-trip digest = %q, want %q", got, digest)
	}
	if got := paramcatalog.CanonicalDigest(doc); got != digest {
		t.Errorf("returned catalog digest = %q, want %q", got, digest)
	}
}

func TestBuildDocumentCarriesBaseCompatibilityData(t *testing.T) {
	base := &paramcatalog.Catalog{
		SchemaVersion: paramcatalog.SchemaVersionV1,
		Parameters:    []paramcatalog.Parameter{testParameter("p.one", 1)},
		LegacyDims:    []string{"legacy.one"},
		AliasList: []paramcatalog.Alias{
			{From: "legacy.one", To: "p.one", Lifecycle: paramcatalog.AliasLifecycleActive},
		},
	}
	doc, canonical, _, err := BuildDocument(base, []Contract{
		{Parameter: testParameter("p.one", 1), State: ParameterAdmitted},
	})
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	if len(doc.LegacyDims) != 1 || doc.LegacyDims[0] != "legacy.one" {
		t.Errorf("legacyDims = %v, want [legacy.one]", doc.LegacyDims)
	}
	if got := doc.Aliases()["legacy.one"]; got != "p.one" {
		t.Errorf("alias legacy.one = %q, want p.one", got)
	}
	if !doc.KnownDim("legacy.one") {
		t.Error("legacy dim is not known to the built document")
	}
	if !bytes.Contains(canonical, []byte(`"legacyDims":["legacy.one"]`)) {
		t.Errorf("canonical document lost the legacy dims: %s", canonical)
	}
	// The base is not mutated.
	if len(base.Parameters) != 1 || len(base.LegacyDims) != 1 || len(base.AliasList) != 1 {
		t.Errorf("base was mutated: %+v", base)
	}
}

func TestBuildDocumentLifecycleFromState(t *testing.T) {
	stale := testParameter("p.one", 1)
	stale.Lifecycle = paramcatalog.LifecycleRetired
	doc, _, _, err := BuildDocument(emptyBase(t), []Contract{
		{Parameter: stale, State: ParameterAdmitted},
	})
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	got, ok := doc.Lookup("p.one")
	if !ok {
		t.Fatal("admitted contract is absent from the document")
	}
	if got.Lifecycle != paramcatalog.LifecycleActive {
		t.Errorf("lifecycle = %q, want the state-derived %q", got.Lifecycle, paramcatalog.LifecycleActive)
	}
}

// TestSR1BuildDocumentV2 proves the admission projection passes the v2 fields
// through and builds a v2 document from a v2 base. SR3 wires the API; this is
// the pure projection contract.
func TestSR1BuildDocumentV2(t *testing.T) {
	base, err := paramcatalog.Parse([]byte(`{"schemaVersion":2,"parameters":[],"legacyDims":[],"aliases":[]}`))
	if err != nil {
		t.Fatalf("parse v2 base: %v", err)
	}
	min := int64(0)
	p := paramcatalog.Parameter{
		ID:             "sr.admission.v2",
		DisplayName:    "SR1 admission v2",
		Description:    "test v2 contract",
		SchemaVersion:  2,
		DigestVersion:  paramcatalog.DigestVersionV2,
		Type:           paramcatalog.TypeInteger,
		Scope:          paramcatalog.ScopeHost,
		Cardinality:    paramcatalog.CardinalityOne,
		Kind:           paramcatalog.KindObserved,
		Sensitivity:    paramcatalog.SensitivityInternal,
		Owner:          "seat:catalog-owner",
		Freshness:      "1h",
		Lifecycle:      paramcatalog.LifecycleActive,
		WriteAuthority: paramcatalog.WriteAuthorityProbeOnly,
		Constraints:    &paramcatalog.Constraints{Min: &min},
		Unit:           "By",
		ConceptRefs:    []paramcatalog.ConceptRef{{System: "docs", ID: "v2"}},
		Examples:       []any{1},
	}
	doc, canonical, digest, err := BuildDocument(base, []Contract{{Parameter: p, State: ParameterAdmitted}})
	if err != nil {
		t.Fatalf("BuildDocument: %v", err)
	}
	if doc.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("document schemaVersion = %d, want 2", doc.SchemaVersion)
	}
	got, ok := doc.LookupVersion(p.ID, p.SchemaVersion)
	if !ok {
		t.Fatalf("%s@%d missing from built document", p.ID, p.SchemaVersion)
	}
	if got.DigestVersion != paramcatalog.DigestVersionV2 || got.Unit != "By" ||
		got.Constraints == nil || *got.Constraints.Min != 0 {
		t.Fatalf("built v2 contract = %+v", got)
	}
	if !bytes.Contains(canonical, []byte(`"digestVersion":2`)) ||
		!bytes.Contains(canonical, []byte(`"constraints"`)) ||
		!bytes.Contains(canonical, []byte(`"unit":"By"`)) {
		t.Fatalf("canonical document lost v2 fields: %s", canonical)
	}
	if len(digest) != 64 {
		t.Fatalf("document digest = %q, want 64 hex chars", digest)
	}
}

// v2ContractParameter is one valid v2 host-scoped observed contract.
func v2ContractParameter(id string, version int) paramcatalog.Parameter {
	min := int64(0)
	p := testParameter(id, version)
	p.DigestVersion = paramcatalog.DigestVersionV2
	p.Constraints = &paramcatalog.Constraints{Min: &min}
	p.Unit = "By"
	p.ConceptRefs = []paramcatalog.ConceptRef{{System: "docs", ID: "v2"}}
	p.Examples = []any{0}
	return p
}

// TestBuildDocumentV1BaseV2Contract is SR3.1 at the projection level: a v1 base
// plus a v2 contract builds a v2 canonical document (never a v1 document with
// v2 fields), the v2 contract is served, and its digest verifies.
func TestBuildDocumentV1BaseV2Contract(t *testing.T) {
	base := emptyBase(t)
	p := v2ContractParameter("sr3.v2.contract", 1)
	doc, canonical, digest, err := BuildDocument(base, []Contract{{Parameter: p, State: ParameterAdmitted}})
	if err != nil {
		t.Fatalf("BuildDocument(v1 base, v2 contract): %v", err)
	}
	if doc.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("document schemaVersion = %d, want 2", doc.SchemaVersion)
	}
	if !bytes.Contains(canonical, []byte(`"schemaVersion":2`)) {
		t.Fatalf("canonical document is not v2: %s", canonical)
	}
	got, ok := doc.LookupVersion(p.ID, p.SchemaVersion)
	if !ok {
		t.Fatalf("%s@%d missing from the built document", p.ID, p.SchemaVersion)
	}
	if got.DigestVersion != paramcatalog.DigestVersionV2 || got.Unit != "By" ||
		got.Constraints == nil || *got.Constraints.Min != 0 || len(got.Examples) != 1 {
		t.Fatalf("built v2 contract = %+v", got)
	}
	if want := paramcatalog.ContractDigest(p); paramcatalog.ContractDigest(got) != want {
		t.Fatalf("served contract digest moved: got %q want %q", paramcatalog.ContractDigest(got), want)
	}
	if len(digest) != 64 || paramcatalog.CanonicalDigest(doc) != digest {
		t.Fatalf("document digest = %q (parsed %q)", digest, paramcatalog.CanonicalDigest(doc))
	}
	// The base was not mutated.
	if base.SchemaVersion != paramcatalog.SchemaVersionV1 {
		t.Fatalf("base schemaVersion moved to %d", base.SchemaVersion)
	}
}

// TestBuildDocumentV1BaseV1MetadataRaisesV2 proves a v1 contract carrying the
// v2-only metadata still raises the document (a v1 document does not know the
// fields) while its contract digest stays the v1 digest.
func TestBuildDocumentV1BaseV1MetadataRaisesV2(t *testing.T) {
	base := emptyBase(t)
	p := testParameter("sr3.v1.metadata", 1)
	p.ConceptRefs = []paramcatalog.ConceptRef{{System: "docs", ID: "v1"}}
	p.Examples = []any{7}
	doc, canonical, _, err := BuildDocument(base, []Contract{{Parameter: p, State: ParameterAdmitted}})
	if err != nil {
		t.Fatalf("BuildDocument(v1 base, v1 metadata): %v", err)
	}
	if doc.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("document schemaVersion = %d, want 2", doc.SchemaVersion)
	}
	got, ok := doc.LookupVersion(p.ID, p.SchemaVersion)
	if !ok {
		t.Fatalf("%s@%d missing from the built document", p.ID, p.SchemaVersion)
	}
	if got.DigestVersion != 0 {
		t.Fatalf("v1 contract digestVersion = %d, want 0", got.DigestVersion)
	}
	if want := paramcatalog.ContractDigest(p); paramcatalog.ContractDigest(got) != want {
		t.Fatalf("v1 contract digest moved: got %q want %q", paramcatalog.ContractDigest(got), want)
	}
	if !bytes.Contains(canonical, []byte(`"conceptRefs"`)) || !bytes.Contains(canonical, []byte(`"examples"`)) {
		t.Fatalf("canonical document lost the v1 metadata: %s", canonical)
	}
}

// TestBuildDocumentV2BaseStaysV2 proves a v2 base is never downgraded: a
// v1-only contract set still builds a v2 document and keeps the v1 contract
// digest.
func TestBuildDocumentV2BaseStaysV2(t *testing.T) {
	base, err := paramcatalog.Parse([]byte(`{"schemaVersion":2,"parameters":[],"legacyDims":[],"aliases":[]}`))
	if err != nil {
		t.Fatalf("parse v2 base: %v", err)
	}
	p := testParameter("sr3.v2.base", 1)
	doc, canonical, digest, err := BuildDocument(base, []Contract{{Parameter: p, State: ParameterAdmitted}})
	if err != nil {
		t.Fatalf("BuildDocument(v2 base, v1 contract): %v", err)
	}
	if doc.SchemaVersion != paramcatalog.SchemaVersionV2 {
		t.Fatalf("document schemaVersion = %d, want 2", doc.SchemaVersion)
	}
	if !bytes.Contains(canonical, []byte(`"schemaVersion":2`)) {
		t.Fatalf("canonical document downgraded to v1: %s", canonical)
	}
	got, ok := doc.LookupVersion(p.ID, p.SchemaVersion)
	if !ok {
		t.Fatalf("%s@%d missing from the built document", p.ID, p.SchemaVersion)
	}
	if got.DigestVersion != 0 {
		t.Fatalf("v1 contract digestVersion = %d, want 0", got.DigestVersion)
	}
	if want := paramcatalog.ContractDigest(p); paramcatalog.ContractDigest(got) != want {
		t.Fatalf("v1 contract digest moved: got %q want %q", paramcatalog.ContractDigest(got), want)
	}
	if len(digest) != 64 {
		t.Fatalf("document digest = %q, want 64 hex chars", digest)
	}
}

// TestBuildDocumentPendingV2StaysV1 proves a pending (unserved) v2 proposal does
// not flip the served document shape or its digest: only served contracts decide
// the document version.
func TestBuildDocumentPendingV2StaysV1(t *testing.T) {
	base := emptyBase(t)
	_, _, emptyDigest, err := BuildDocument(base, nil)
	if err != nil {
		t.Fatalf("BuildDocument(empty): %v", err)
	}
	pending := v2ContractParameter("sr3.v2.pending", 1)
	doc, canonical, digest, err := BuildDocument(base, []Contract{{Parameter: pending, State: ParameterProposed}})
	if err != nil {
		t.Fatalf("BuildDocument(pending v2): %v", err)
	}
	if doc.SchemaVersion != paramcatalog.SchemaVersionV1 {
		t.Fatalf("pending v2 proposal raised the document to schemaVersion %d, want 1", doc.SchemaVersion)
	}
	if bytes.Contains(canonical, []byte(pending.ID)) {
		t.Fatalf("a pending proposal is served: %s", canonical)
	}
	if digest != emptyDigest {
		t.Fatalf("a pending v2 proposal changed the served digest: got %q want %q", digest, emptyDigest)
	}
}
