package httpserver

// C5/M4 pack proposals and the end-to-end admission chain (A1, A2, A6, A12).
//
// A probe pack proposes an unknown contract plus a provider edge in the same
// transaction as the pack; the edge is inert until the owner admits it. These
// tests need the lab database (DATABASE_URL) and migrations 015/016;
// integrationServer skips without it.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/admission"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

// proposalParameterID returns a unique lowercase dotted id under test.m4., so
// the cleanup (parameter_id LIKE 'test.%') is exact and two runs never share a
// row or a revision digest.
func proposalParameterID(kind string) string {
	return "test.m4." + kind + "." + strings.ReplaceAll(uuid.NewString(), "-", "")
}

// proposalProbeManifestMap is a v2 probe pack whose provides edge carries the
// full proposal shape for an unknown endpoint-scoped observed contract.
func proposalProbeManifestMap(packID, parameterID string) map[string]any {
	return map[string]any{
		"apiVersion":   "relando.ext/v2",
		"id":           packID,
		"rev":          1,
		"kind":         "probe",
		"capabilities": []any{"store_read"},
		"parameters": map[string]any{"provides": []any{map[string]any{
			"id":             parameterID,
			"schemaVersion":  1,
			"type":           "version",
			"scope":          "endpoint",
			"cardinality":    "one",
			"sensitivity":    "internal",
			"freshness":      "1h",
			"writeAuthority": "probe-only",
			"endpointKinds":  []any{"sqlserver"},
		}}},
		"probes": []any{map[string]any{
			"parameter":    parameterID,
			"kind":         "sql_query",
			"endpointKind": "sqlserver",
			"query":        "SELECT SERVERPROPERTY('ProductVersion')",
			"output":       map[string]any{"column": 0, "type": "version"},
			"capabilities": []any{"store_read"},
		}},
	}
}

// publishPackBundleResponse uploads and publishes one pack bundle and returns
// the raw response, so a test can assert both the accepted and the refused
// outcome.
func publishPackBundleResponse(t *testing.T, srv *Server, packID string, rev int, manifest map[string]any, signature *packsig.Signature) (string, int, string) {
	t.Helper()
	bundle := testPackBundle(t, manifest, map[string][]byte{"engines/engine.wasm": testMinimalWasm()})
	hash := uploadTestArtifact(t, srv, bundle, "extension_pack")
	body := map[string]any{"id": packID, "rev": rev, "contentHash": hash, "format": "archive"}
	if signature != nil {
		body["signature"] = signature
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", body)
	return hash, rr.Code, rr.Body.String()
}

// cleanupPackRows removes the pack rows a test created. Audit events are
// append-only and stay.
func cleanupPackRows(t *testing.T, srv *Server, packID string) {
	t.Helper()
	ctx := context.Background()
	t.Cleanup(func() {
		for _, stmt := range []string{
			`DELETE FROM rm.extension_pin WHERE pack_id=$1`,
			`DELETE FROM rm.provider_admission WHERE pack_id=$1`,
			`DELETE FROM rm.extension_manifest WHERE pack_id=$1`,
			`DELETE FROM rm.executor_asset WHERE executor_id=$1`,
		} {
			if _, err := srv.DB.Pool.Exec(ctx, stmt, packID); err != nil {
				t.Logf("cleanup %s: %v", stmt, err)
			}
		}
	})
}

// packRefusal decodes the machine-readable publish refusal body.
type packRefusal struct {
	Code          string   `json:"code"`
	Message       string   `json:"message"`
	ParameterID   string   `json:"parameterId"`
	SchemaVersion int      `json:"schemaVersion"`
	ReplacedBy    int      `json:"replacedBy"`
	MissingFields []string `json:"missingFields"`
}

func decodePackRefusal(t *testing.T, code int, body string) packRefusal {
	t.Helper()
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("publish: code=%d want 422 (body=%s)", code, body)
	}
	var refusal packRefusal
	if err := json.Unmarshal([]byte(body), &refusal); err != nil {
		t.Fatalf("decode publish refusal: %v (body=%s)", err, body)
	}
	return refusal
}

// countAdmissionRows counts the rows of one admission table for a parameter.
func countAdmissionRows(t *testing.T, srv *Server, table, parameterID string) int {
	t.Helper()
	var rows int
	if err := srv.DB.Pool.QueryRow(context.Background(),
		fmt.Sprintf(`SELECT count(*) FROM %s WHERE parameter_id=$1`, table),
		parameterID).Scan(&rows); err != nil {
		t.Fatalf("count %s for %s: %v", table, parameterID, err)
	}
	return rows
}

// TestPackProposal is A1: a probe pack's unknown provides edge publishes as a
// proposed contract plus a proposed provider edge in one transaction, the edge
// is inert, an all-proposed pack cannot be pinned, and admitting the parameter
// and the provider edge makes both the observation and the pin succeed.
func TestPackProposal(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	admin := newLabClient(t, srv, "admin")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	parameterID := proposalParameterID("pack")
	packID := "ext.it.proposal." + uuid.NewString()[:8]
	cleanupPackRows(t, srv, packID)

	_, code, body := publishPackBundleResponse(t, srv, packID, 1, proposalProbeManifestMap(packID, parameterID), nil)
	if code != http.StatusCreated {
		t.Fatalf("publish a proposal pack: code=%d body=%s", code, body)
	}

	// Exactly one proposed contract, with the pack provenance and the semantic
	// contract the manifest declared.
	if got := countAdmissionRows(t, srv, "rm.parameter_admission", parameterID); got != 1 {
		t.Fatalf("parameter admission rows = %d, want 1", got)
	}
	row, found, err := srv.DB.GetParameterAdmission(context.Background(), parameterID, 1)
	if err != nil || !found {
		t.Fatalf("read the proposed contract: found=%t err=%v", found, err)
	}
	if row.State != admission.ParameterProposed {
		t.Fatalf("state=%q want proposed", row.State)
	}
	if row.ProposerKind != store.ProposerKindPack || row.PackID != packID || row.PackRev != 1 {
		t.Fatalf("provenance = kind %q pack %q@%d, want pack/%s@1",
			row.ProposerKind, row.PackID, row.PackRev, packID)
	}
	if row.Proposer == "" || row.Justification != "pack publish" {
		t.Fatalf("proposer/justification = %q/%q", row.Proposer, row.Justification)
	}
	if row.Contract.Kind != paramcatalog.KindObserved || row.Contract.Scope != paramcatalog.ScopeEndpoint ||
		row.Contract.Freshness != "1h" || row.Contract.Owner != "seat:catalog-owner" {
		t.Fatalf("proposed contract = %+v", row.Contract)
	}
	if row.ContractDigest != paramcatalog.ContractDigest(row.Contract) {
		t.Fatalf("contract digest does not match the stored contract")
	}

	// Exactly one proposed provider edge, with the probe risk surface.
	if got := countAdmissionRows(t, srv, "rm.provider_admission", parameterID); got != 1 {
		t.Fatalf("provider admission rows = %d, want 1", got)
	}
	provider, found, err := srv.DB.GetProviderAdmission(context.Background(), parameterID, 1, packID, 1)
	if err != nil || !found {
		t.Fatalf("read the proposed provider edge: found=%t err=%v", found, err)
	}
	if provider.State != admission.ProviderProposed {
		t.Fatalf("provider state=%q want proposed", provider.State)
	}
	if provider.RiskClass != "low" || len(provider.Capabilities) != 1 || provider.Capabilities[0] != "store_read" {
		t.Fatalf("provider edge risk surface = %+v", provider)
	}
	if provider.ContractDigest != row.ContractDigest {
		t.Fatalf("provider contract digest=%q want %q", provider.ContractDigest, row.ContractDigest)
	}

	// A proposal is not served vocabulary: the contract is inert.
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/parameters", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("parameters: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var served parametersResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &served); err != nil {
		t.Fatalf("decode parameters: %v", err)
	}
	for _, param := range served.Parameters {
		if param.ID == parameterID {
			t.Fatalf("a proposed contract is served by /parameters: %+v", param)
		}
	}

	// The pack is pinned but its only edge is proposed: the pin is refused.
	rr = authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin",
		map[string]any{"pinnedRev": 1, "enabled": true, "updatedBy": "integration-test"})
	if rr.Code != http.StatusConflict {
		t.Fatalf("pin an all-proposed pack: code=%d want 409 (body=%s)", rr.Code, rr.Body.String())
	}
	var pinRefusal struct {
		Code     string         `json:"code"`
		Proposed []proposedEdge `json:"proposed"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &pinRefusal); err != nil {
		t.Fatalf("decode pin refusal: %v", err)
	}
	if pinRefusal.Code != "no-admitted-edge" || len(pinRefusal.Proposed) != 1 ||
		pinRefusal.Proposed[0].ParameterID != parameterID {
		t.Fatalf("pin refusal = %+v, want no-admitted-edge for %s", pinRefusal, parameterID)
	}

	hostID := "proposal-obs-" + uuid.NewString()
	putTestState(t, srv, hostID, 5)
	observation := map[string]any{
		"parameterId": parameterID, "schemaVersion": 1, "endpointId": "ep1",
		"value": "16.0.4125.3", "observedAt": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
		"status": supply.StatusOK, "providerRef": packID + "@1",
	}
	out := postAdmissionObservations(t, srv, hostID, observation)
	if out.Accepted != 0 || len(out.Rejected) != 1 || out.Rejected[0].Code != supply.ReasonParameterNotAdmitted {
		t.Fatalf("observation of a proposed contract = %+v, want parameter-not-admitted", out)
	}

	// The owner admits the contract through the M3 surface; the provider edge
	// is still proposed, so the observation now fails with provider-not-admitted.
	transitionTestContract(t, srv, admin, parameterID, 1, map[string]any{"action": "review"})
	admitted := transitionTestContract(t, srv, admin, parameterID, 1, map[string]any{"action": "admit"})
	revisions = append(revisions, admitted.Revision.Digest)
	out = postAdmissionObservations(t, srv, hostID, observation)
	if out.Accepted != 0 || len(out.Rejected) != 1 || out.Rejected[0].Code != supply.ReasonProviderNotAdmitted {
		t.Fatalf("observation with a proposed provider edge = %+v, want provider-not-admitted", out)
	}
	if rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin",
		map[string]any{"pinnedRev": 1, "enabled": true, "updatedBy": "integration-test"}); rr.Code != http.StatusConflict {
		t.Fatalf("pin before provider admission: code=%d want 409 (body=%s)", rr.Code, rr.Body.String())
	}

	rr = admin.do(t, srv, http.MethodPost, providerTransitionPath(parameterID, 1, packID, 1),
		map[string]any{"action": "admit"})
	if rr.Code != http.StatusOK {
		t.Fatalf("admit the provider edge: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin",
		map[string]any{"pinnedRev": 1, "enabled": true, "updatedBy": "integration-test"}); rr.Code != http.StatusOK {
		t.Fatalf("pin with an admitted edge: code=%d want 200 (body=%s)", rr.Code, rr.Body.String())
	}
	out = postAdmissionObservations(t, srv, hostID, observation)
	if out.Accepted != 1 || len(out.Rejected) != 0 {
		t.Fatalf("observation with an admitted provider edge = %+v, want accepted", out)
	}
}

// TestAdmitEndToEnd is A2 (Engine side): after admission + provider admission +
// pin, a host with the matching endpoint gets a /due probe request for the
// admitted contract, carrying the provider ref and the contract digest. The
// Agent execution is M6.
func TestAdmitEndToEnd(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	admin := newLabClient(t, srv, "admin")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	parameterID := proposalParameterID("e2e")
	packID := "ext.it.e2e." + uuid.NewString()[:8]
	cleanupPackRows(t, srv, packID)

	if _, code, body := publishPackBundleResponse(t, srv, packID, 1, proposalProbeManifestMap(packID, parameterID), nil); code != http.StatusCreated {
		t.Fatalf("publish a proposal pack: code=%d body=%s", code, body)
	}
	transitionTestContract(t, srv, admin, parameterID, 1, map[string]any{"action": "review"})
	admitted := transitionTestContract(t, srv, admin, parameterID, 1, map[string]any{"action": "admit"})
	revisions = append(revisions, admitted.Revision.Digest)
	rr := admin.do(t, srv, http.MethodPost, providerTransitionPath(parameterID, 1, packID, 1),
		map[string]any{"action": "admit"})
	if rr.Code != http.StatusOK {
		t.Fatalf("admit the provider edge: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin",
		map[string]any{"pinnedRev": 1, "enabled": true, "updatedBy": "integration-test"}); rr.Code != http.StatusOK {
		t.Fatalf("pin the admitted pack: code=%d want 200 (body=%s)", rr.Code, rr.Body.String())
	}

	// An entry that needs the new contract makes it a collection requirement.
	entryID := "test.m4.entry." + strings.ReplaceAll(uuid.NewString(), "-", "")
	publishCollectionEntry(t, srv, entryID, parameterID, "gte", "15.0")
	openCollectionRelease(t, srv, []string{entryID})
	hostID := "e2e-host-" + uuid.NewString()
	// The host reports the admitted contract as known: v1 has no runtime
	// supplement, so a brand-new parameter reaches the Agent only in an Agent
	// floor build that contains it (C5 M6 / memo §2.3). This test simulates
	// that build for the Engine-side A2 path.
	known := floorKnownParameters(t)
	known.Parameters = append(known.Parameters, supply.KnownParameter{ID: parameterID, SchemaVersion: 1})
	known = supply.NormalizeKnownParameters(known.Parameters)
	putCollectionHostStateWithKnown(t, srv, hostID, known)

	doc := getDueDoc(t, srv, hostID)
	collection := collectionBlock(t, doc)
	if collection["state"] != supply.CollectionCollecting {
		t.Fatalf("collection.state = %v, want collecting (%v)", collection["state"], collection)
	}
	requests := probeRequests(t, doc)
	if len(requests) != 1 {
		t.Fatalf("probe requests = %v, want 1", requests)
	}
	request := requests[0]
	if request["parameterId"] != parameterID || request["schemaVersion"] != float64(1) {
		t.Fatalf("probe request = %v, want %s@1", request, parameterID)
	}
	if request["providerRef"] != packID+"@1" {
		t.Fatalf("probe request provider = %v, want %s@1", request["providerRef"], packID)
	}
	if request["reason"] != supply.CollectionReasonMissing {
		t.Fatalf("probe request reason = %v, want %s", request["reason"], supply.CollectionReasonMissing)
	}
	wantDigest := paramcatalog.ContractDigest(admitted.Admission.Contract)
	if request["contractDigest"] != wantDigest {
		t.Fatalf("probe request contractDigest = %v, want %s", request["contractDigest"], wantDigest)
	}
	if request["endpointId"] != "ep1" {
		t.Fatalf("probe request endpoint = %v, want ep1", request["endpointId"])
	}
	for _, item := range ineligibleItems(t, doc) {
		if item["parameterId"] == parameterID {
			t.Fatalf("an admitted collecting parameter surfaced as ineligible: %v", item)
		}
	}
}

// TestDeprecationPackGate is A6: a new executor pack edge to a deprecated
// version is a 422 parameter-deprecated with replacedBy, an existing lock that
// pins the version still resolves, and its observation is accepted.
func TestDeprecationPackGate(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	pub := newLabClient(t, srv, "publish")
	admin := newLabClient(t, srv, "admin")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	parameterID := proposalParameterID("deprecated")
	_, digest := admitTestContract(t, srv, pub, admin, admissionObservedContract(parameterID, 1))
	revisions = append(revisions, digest)
	// Admitting v2 auto-deprecates v1 with replacedBy 2.
	_, digest = admitTestContract(t, srv, pub, admin, admissionObservedContract(parameterID, 2))
	revisions = append(revisions, digest)

	// A new executor pack requiring v1 is refused with the precise reason.
	executorID := "ext.it.dep." + uuid.NewString()[:8]
	cleanupPackRows(t, srv, executorID)
	manifest := testPackManifest(executorID, 1, []string{"fs_read"}, executorID+":engine", []string{"fs_read"})
	manifest["apiVersion"] = "relando.ext/v2"
	manifest["kind"] = "executor"
	manifest["parameters"] = map[string]any{"requires": []any{map[string]any{
		"id": parameterID, "schemaVersion": 1,
	}}}
	_, code, body := publishPackBundleResponse(t, srv, executorID, 1, manifest, nil)
	refusal := decodePackRefusal(t, code, body)
	if refusal.Code != supply.ReasonParameterDeprecated || refusal.ParameterID != parameterID ||
		refusal.SchemaVersion != 1 || refusal.ReplacedBy != 2 {
		t.Fatalf("executor edge refusal = %+v, want parameter-deprecated %s@1 replacedBy 2", refusal, parameterID)
	}
	var packs int
	if err := srv.DB.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM rm.executor_asset WHERE executor_id=$1`, executorID).Scan(&packs); err != nil {
		t.Fatalf("count the refused pack: %v", err)
	}
	if packs != 0 {
		t.Fatalf("a refused pack wrote %d asset rows; the publish must roll back", packs)
	}

	// An existing lock that pins the deprecated version still resolves: the
	// lock is the compatibility mechanism (M4 decision 6).
	projection, err := srv.DB.AdmissionProjection(context.Background())
	if err != nil {
		t.Fatalf("admission projection: %v", err)
	}
	lock := supply.ReleaseSupplyLock{
		ReleaseID: "test-m4-deprecated-release", PolicyVersion: supply.PolicyVersion,
		Parameters: []supply.LockParameter{{
			ID: parameterID, SchemaVersion: 1, Scope: paramcatalog.ScopeHost, Freshness: "1h",
		}},
	}
	lock.Normalize()
	catalog, found, err := srv.DB.ActiveCatalogRevision(context.Background())
	if err != nil || !found {
		t.Fatalf("active catalog revision: found=%t err=%v", found, err)
	}
	serving, err := paramcatalog.Parse(catalog.DocumentJSON)
	if err != nil {
		t.Fatalf("parse the active catalog: %v", err)
	}
	known := supply.KnownParametersFromCatalog(serving)
	resolution, err := supply.Resolve(supply.ResolverInput{
		ReleaseID: "test-m4-deprecated-release",
		Catalog:   serving,
		Steps:     []supply.StepContract{{EntryID: "test.m4.locked.entry", ExecutorID: "ext.test.track", ExecutorRev: 1}},
		Contracts: map[string]supply.ExecutorContract{"ext.test.track": {
			ID: "ext.test.track", Rev: 1, ContentHash: "hash",
			Requires: []supply.ParameterRequirement{{ID: parameterID, SchemaVersion: 1}},
		}},
		Providers: []supply.ProviderCandidate{{
			ParameterID: parameterID, ProviderRef: "ext.test.pack@1", ContentHash: "hash",
			Trust: "lab", AdmissionState: supply.ProviderStateAdmitted,
		}},
		Host: supply.HostContext{
			HostID: "test-host", ProbeAPI: supply.ProbeAPI,
			VocabularyVersion: matcher.VocabularyVersion,
			KnownParameters:   &known,
		},
		Now:               time.Now().UTC(),
		CurrentVocabulary: matcher.VocabularyVersion,
		ReleaseLock:       &lock,
		Admission:         projection.View(),
	})
	if err != nil {
		t.Fatalf("resolve a lock pinning the deprecated version: %v", err)
	}
	for _, reason := range resolution.Ineligible {
		if reason.ParameterID == parameterID && reason.Code == supply.ReasonParameterDeprecated {
			t.Fatalf("an existing lock was gated by deprecation: %+v", reason)
		}
	}

	// The deprecated version's observation is accepted for diagnosis (M4-B1).
	packID := "ext.it.dep.probe." + uuid.NewString()[:8]
	cleanupPackRows(t, srv, packID)
	seedProbePackFor(t, srv, packID, parameterID, 1)
	admitProbeProvider(t, srv, packID, parameterID, 1)
	hostID := "deprecated-obs-" + uuid.NewString()
	putTestState(t, srv, hostID, 5)
	out := postAdmissionObservations(t, srv, hostID, map[string]any{
		"parameterId": parameterID, "schemaVersion": 1, "value": "x",
		"observedAt": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano),
		"status":     supply.StatusOK, "providerRef": packID + "@1",
	})
	if out.Accepted != 1 || len(out.Rejected) != 0 {
		t.Fatalf("deprecated observation = %+v, want accepted", out)
	}
}

// TestPackProposalNoSecondTrustStore is A12 (pack part): the proposal and pin
// paths consult the pack signature row and the pin store only; the admission
// rows and audit payloads carry no key material.
func TestPackProposalNoSecondTrustStore(t *testing.T) {
	t.Setenv(catalogOwnersEnv, "lab:admin")
	srv, floor := admissionServer(t)
	admin := newLabClient(t, srv, "admin")
	var revisions []string
	t.Cleanup(func() { cleanupAdmissionHTTP(t, srv, floor, revisions) })

	parameterID := proposalParameterID("keys")
	packID := "ext.it.keys." + uuid.NewString()[:8]
	cleanupPackRows(t, srv, packID)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate a pack key: %v", err)
	}
	bundle := testPackBundle(t, proposalProbeManifestMap(packID, parameterID), map[string][]byte{"engines/engine.wasm": testMinimalWasm()})
	hash := uploadTestArtifact(t, srv, bundle, "extension_pack")
	signature := packsig.Sign(priv, packID, 1, hash)
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/executors", map[string]any{
		"id": packID, "rev": 1, "contentHash": hash, "format": "archive", "signature": signature,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish a signed proposal pack: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if signature.KeyID != packsig.KeyID(pub) {
		t.Fatalf("signature key id = %q", signature.KeyID)
	}

	// The signature is stored once, in the manifest index, and nowhere else.
	var manifestSignature string
	if err := srv.DB.Pool.QueryRow(context.Background(), `
		SELECT COALESCE(signature_json::text,''), COALESCE(signing_key_id,'')
		FROM rm.extension_manifest WHERE pack_id=$1 AND rev=1`, packID).
		Scan(&manifestSignature, new(string)); err != nil {
		t.Fatalf("read the manifest signature: %v", err)
	}
	if !strings.Contains(manifestSignature, signature.KeyID) {
		t.Fatalf("the manifest index does not hold the signature: %q", manifestSignature)
	}

	transitionTestContract(t, srv, admin, parameterID, 1, map[string]any{"action": "review"})
	admitted := transitionTestContract(t, srv, admin, parameterID, 1, map[string]any{"action": "admit"})
	revisions = append(revisions, admitted.Revision.Digest)
	if rr := admin.do(t, srv, http.MethodPost, providerTransitionPath(parameterID, 1, packID, 1),
		map[string]any{"action": "admit"}); rr.Code != http.StatusOK {
		t.Fatalf("admit the provider edge: code=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := authedJSON(t, srv, http.MethodPut, "/api/rm/v1/extensions/"+packID+"/pin",
		map[string]any{"pinnedRev": 1, "enabled": true, "updatedBy": "integration-test"}); rr.Code != http.StatusOK {
		t.Fatalf("pin: code=%d want 200 (body=%s)", rr.Code, rr.Body.String())
	}

	// Admission rows and audit payloads hold no key material.
	var documents []string
	collect := func(query string, args ...any) {
		t.Helper()
		rows, err := srv.DB.Pool.Query(context.Background(), query, args...)
		if err != nil {
			t.Fatalf("read admission documents (%s): %v", query, err)
		}
		defer rows.Close()
		for rows.Next() {
			var doc string
			if err := rows.Scan(&doc); err != nil {
				t.Fatalf("scan admission document: %v", err)
			}
			documents = append(documents, doc)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("read admission documents: %v", err)
		}
	}
	collect(`SELECT contract_json::text FROM rm.parameter_admission WHERE parameter_id=$1`, parameterID)
	collect(`SELECT to_jsonb(p)::text FROM rm.provider_admission p WHERE parameter_id=$1`, parameterID)
	collect(`SELECT payload::text FROM rm.audit_event WHERE subject LIKE $1`, parameterID+"@%")
	if len(documents) < 3 {
		t.Fatalf("scanned %d admission documents; expected contract, provider and audit payloads", len(documents))
	}
	for _, doc := range documents {
		var value any
		if err := json.Unmarshal([]byte(doc), &value); err != nil {
			t.Fatalf("parse admission document %q: %v", doc, err)
		}
		assertNoKeyMaterialJSON(t, value, "admission document")
		if strings.Contains(doc, signature.KeyID) || strings.Contains(doc, signature.Value) {
			t.Fatalf("an admission document carries key material: %s", doc)
		}
	}
}

// assertNoKeyMaterialJSON fails on any JSON key that names key material. The
// admission tables must never carry a private key, signature, or secret (I3).
func assertNoKeyMaterialJSON(t *testing.T, value any, where string) {
	t.Helper()
	normalize := strings.NewReplacer("_", "", "-", "")
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			switch strings.ToLower(normalize.Replace(key)) {
			case "privatekey", "signature", "secret", "keymaterial":
				t.Errorf("%s: forbidden JSON key %q", where, key)
			}
			assertNoKeyMaterialJSON(t, child, where+"."+key)
		}
	case []any:
		for i, child := range v {
			assertNoKeyMaterialJSON(t, child, fmt.Sprintf("%s[%d]", where, i))
		}
	}
}
