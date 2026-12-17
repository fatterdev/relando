package httpserver

// Machine-checked R=1 golden parity (A1). The fixture below is deterministic
// (fixed release UUID, entry ids, host ids and dims) and its expected values
// were captured from the `main` engine before this branch changed the read path.
// It pins the one-release contract so a future change to the selection, the
// matcher wiring or the supply/collection projection fails a test instead of
// only the manual 101-host probe.

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

const (
	goldenReleaseID = "11111111-1111-4111-8111-111111111111"
	goldenPackID    = "ext.it.golden"

	goldenPartialEntry    = "golden.partial.step"
	goldenBlockedEntry    = "golden.blocked.step"
	goldenCollectingEntry = "golden.collecting.step"

	goldenAlignedHost    = "golden-aligned"
	goldenPartialHost    = "golden-partial"
	goldenBlockedHost    = "golden-blocked"
	goldenCollectingHost = "golden-collecting"
	goldenMissingHost    = "golden-missing"
)

// goldenDue is the deterministic subset of a /due response A1 pins.
type goldenDue struct {
	releaseID        string
	plan             []string
	planDigest       string
	campaign         []string
	ineligible       []string
	collectionState  string
	collectionDigest string
	supplyLockDigest string
	probePlanDigest  string
}

// goldenExpectations were captured from `main` @ 369dec9 (R=1) and recaptured
// once for the SR4 v2 floor (2026-12-16). planDigest and collectionDigest are
// version-independent and unchanged. The golden probe pack provides no executor
// contract, so the release lock carries no parameters/executors and its digest
// (hence golden-partial's supplyLockDigest) does not move with the floor. The
// other hosts' supplyLockDigest was previously left empty, which skips the
// assertion; SR4 pins the actual release-lock + host-binding digest for every
// host. probePlanDigest moves for the collecting host because the probe request
// pins the v2 contract digest. All values were captured with GOLDEN_KEEP=1
// against a clean migrated database.
var goldenExpectations = map[string]goldenDue{
	goldenAlignedHost: {
		plan:             []string{},
		planDigest:       "",
		campaign:         []string{},
		ineligible:       []string{},
		collectionState:  supply.CollectionReady,
		collectionDigest: "sha256:67714d5198925d2897caedc1786cf878eb27fc3a917b901238a76b5daa858d0a",
		supplyLockDigest: "sha256:8b893f6bf162c89a669d2288c354e24def0ff63f6eac89ac7b07c4ead05ad381",
	},
	goldenPartialHost: {
		plan:             []string{goldenPartialEntry},
		planDigest:       "92d8861ac7a57348ae29476eb7aaca3f325bb56d93d99be6478ee6cfc6ea314f",
		campaign:         []string{goldenPartialEntry, goldenBlockedEntry, goldenCollectingEntry},
		ineligible:       []string{},
		collectionState:  supply.CollectionReady,
		collectionDigest: "sha256:e1d0919c7557930797098146394c0e64186ff6a9388c7fe95c1f81f1c6ae4dc6",
		supplyLockDigest: "sha256:4d1f88841dc8d3bd1b5143788e0daf9457025a55bbec57f56b312577e57d0744",
	},
	goldenBlockedHost: {
		plan:             []string{},
		planDigest:       "",
		campaign:         []string{},
		ineligible:       []string{goldenBlockedEntry + "|requires not satisfied"},
		collectionState:  supply.CollectionReady,
		collectionDigest: "sha256:8f68364ffe43d30243bca41c922d37d95e4e510f2aa16f9dc7bd6f983d2373ea",
		supplyLockDigest: "sha256:e85c816d010333c1223a7216b4f6a267c65750b256ace29bb18dfbdc62977a05",
	},
	goldenCollectingHost: {
		plan:            []string{},
		planDigest:      "",
		campaign:        []string{},
		ineligible:      []string{},
		collectionState: supply.CollectionCollecting,
		// The digest excludes the display-only requirement detail and the
		// vocabulary version (2026-11-18 stabilization); main's value hashed
		// "no observation" and the vocabulary.
		collectionDigest: "sha256:21e5baa27b589fc8d13a4498e9b268fe29197960b4fb6cc8b2f54ea5da3fc39b",
		// SR4 recaptured the probe plan: the request now pins the v2 contract
		// digest. The collection digest above is vocabulary-independent and did
		// not change.
		probePlanDigest:  "sha256:29627b427aefa752a8bcf10c1be3adfff4342244fcba2ea54458f2cdd7d879b9",
		supplyLockDigest: "sha256:bfd57de8317ffa84411b15343bcac1ca77cf0ba4a0dcd0edb7a6b556a0d0710c",
	},
	goldenMissingHost: {
		plan:             []string{},
		planDigest:       "",
		campaign:         []string{},
		ineligible:       []string{},
		collectionState:  supply.CollectionReady,
		collectionDigest: "sha256:ade0604cae79157dbb33c7013b7dc3c97f8ce21aad3efd740503dc32b238505a",
		supplyLockDigest: "sha256:e0b03eec41498567b8cd368ad6c346904e73e4f22b7df96ff116fe41cde31ba1",
	},
}

func goldenStateDoc(dims map[string]any, withEndpoint bool) json.RawMessage {
	catalog, err := paramcatalog.Load()
	if err != nil {
		panic("golden state catalog: " + err.Error())
	}
	known := supply.KnownParametersFromCatalog(catalog)
	doc := map[string]any{
		"reportedAt":        "2026-11-17T00:00:00Z",
		"probeApi":          supply.ProbeAPI,
		"vocabularyVersion": matcher.VocabularyVersion,
		// A probeApi 3 Agent reports its floor known set (C5 M6); the recorded
		// R=1 digests must stay identical to the v2 path for a knowing Agent.
		"knownParameters": known,
		"dimensions":      dims,
	}
	if withEndpoint {
		doc["endpoints"] = []any{map[string]any{"endpointId": "ep1", "kind": "sqlserver", "scope": "instance"}}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic("golden state: " + err.Error())
	}
	return raw
}

// seedGoldenFixture replaces the deterministic golden fixture. It is idempotent:
// a crashed previous run is deleted first. The cleanup is registered before the
// first insert, so a failure mid-seed still removes the fixed release and hosts.
func seedGoldenFixture(t *testing.T, srv *Server) {
	t.Helper()
	ctx := context.Background()
	hosts := []string{goldenAlignedHost, goldenPartialHost, goldenBlockedHost, goldenCollectingHost, goldenMissingHost}
	entryIDs := []string{goldenPartialEntry, goldenBlockedEntry, goldenCollectingEntry}
	var requirementIDs []string
	if os.Getenv("GOLDEN_KEEP") == "" {
		t.Cleanup(func() {
			cleanupCtx := context.Background()
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.release_requires WHERE release_id = $1::uuid`, goldenReleaseID)
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.release WHERE release_id = $1::uuid`, goldenReleaseID)
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.requirement WHERE requirement_id = ANY($1::uuid[])`, requirementIDs)
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, entryIDs)
			for _, hostID := range hosts {
				_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_journal WHERE host_id = $1`, hostID)
				_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.install_job WHERE host_id = $1`, hostID)
				_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.ops_job WHERE host_id = $1`, hostID)
				_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host WHERE host_id = $1`, hostID)
			}
		})
	}
	for _, hostID := range hosts {
		for _, sql := range []string{
			`DELETE FROM rm.host_journal WHERE host_id = $1`,
			`DELETE FROM rm.install_job WHERE host_id = $1`,
			`DELETE FROM rm.ops_job WHERE host_id = $1`,
			`DELETE FROM rm.host WHERE host_id = $1`,
		} {
			if _, err := srv.DB.Pool.Exec(ctx, sql, hostID); err != nil {
				t.Fatalf("reset golden host %s: %v", hostID, err)
			}
		}
	}
	rows, err := srv.DB.Pool.Query(ctx,
		`SELECT requirement_id FROM rm.release_requires WHERE release_id = $1::uuid AND requirement_id IS NOT NULL`,
		goldenReleaseID)
	if err != nil {
		t.Fatalf("read golden requirements: %v", err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			t.Fatalf("scan golden requirement: %v", err)
		}
		requirementIDs = append(requirementIDs, id)
	}
	rows.Close()
	for _, sql := range []string{
		`DELETE FROM rm.release_requires WHERE release_id = $1::uuid`,
		`DELETE FROM rm.release WHERE release_id = $1::uuid`,
	} {
		if _, err := srv.DB.Pool.Exec(ctx, sql, goldenReleaseID); err != nil {
			t.Fatalf("reset golden release: %v", err)
		}
	}
	if len(requirementIDs) > 0 {
		if _, err := srv.DB.Pool.Exec(ctx, `DELETE FROM rm.requirement WHERE requirement_id = ANY($1::uuid[])`, requirementIDs); err != nil {
			t.Fatalf("reset golden requirements: %v", err)
		}
		requirementIDs = nil
	}
	if _, err := srv.DB.Pool.Exec(ctx, `DELETE FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, entryIDs); err != nil {
		t.Fatalf("reset golden entries: %v", err)
	}

	entries := []struct {
		id       string
		when     string
		requires string
		priority int
	}{
		{goldenPartialEntry, `{"all":[{"dim":"sql.shared","op":"eq","value":940}]}`, `{}`, 10},
		{goldenBlockedEntry,
			`{"all":[{"dim":"sql.shared","op":"eq","value":941},{"dim":"agent","op":"lt","value":"8.73"}]}`,
			`{"all":[{"dim":"agent","op":"gte","value":"8.73"}]}`, 11},
		{goldenCollectingEntry,
			`{"all":[{"dim":"sql.shared","op":"eq","value":942},{"dim":"db.engine.version","op":"gte","value":"16.0"}]}`,
			`{}`, 12},
	}
	for _, entry := range entries {
		if _, err := srv.DB.Pool.Exec(ctx, `
			INSERT INTO rm.catalog_entry
			  (entry_id, rev, family, when_doc, requires_doc, advances_doc, offer_mode, start_mode,
			   priority, executor, executor_rev, params_doc, published_by, ownership)
			VALUES ($1,0,'app',$2::jsonb,$3::jsonb,'{}','when_required','unattended',$4,
			        'exec.statement_batch',1,'{}','golden','golden')`,
			entry.id, entry.when, entry.requires, entry.priority); err != nil {
			t.Fatalf("insert golden entry %s: %v", entry.id, err)
		}
	}
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.release (release_id, label, policy_doc, requirement_schema_version, created_by, opened_at)
		VALUES ($1::uuid,'golden-r1','{"canaryPercent":100}',2,'golden','2020-01-01T00:00:00Z')`, goldenReleaseID); err != nil {
		t.Fatalf("insert golden release: %v", err)
	}
	if _, err := srv.DB.Pool.Exec(ctx, `
		INSERT INTO rm.release_requires (release_id, kind, entry_id, entry_rev)
		SELECT $1::uuid, 'entry', e, 0 FROM unnest($2::text[]) AS e`, goldenReleaseID, entryIDs); err != nil {
		t.Fatalf("insert golden release entries: %v", err)
	}

	for hostID, state := range map[string]json.RawMessage{
		goldenAlignedHost:    goldenStateDoc(map[string]any{"sql.shared": 900, "agent": "8.73"}, false),
		goldenPartialHost:    goldenStateDoc(map[string]any{"sql.shared": 940, "agent": "8.73"}, false),
		goldenBlockedHost:    goldenStateDoc(map[string]any{"sql.shared": 941, "agent": "8.60"}, false),
		goldenCollectingHost: goldenStateDoc(map[string]any{"sql.shared": 942, "agent": "8.73"}, true),
	} {
		if err := srv.DB.UpsertHostState(ctx, hostID, state); err != nil {
			t.Fatalf("seed golden host %s: %v", hostID, err)
		}
	}
	if _, err := srv.DB.Pool.Exec(ctx,
		`INSERT INTO rm.host (host_id, display_name) VALUES ($1, $1)`, goldenMissingHost); err != nil {
		t.Fatalf("seed golden missing host: %v", err)
	}

	srv.invalidateFleetCache()
}

// goldenDoc projects a /due response onto the pinned golden shape.
func goldenDoc(t *testing.T, doc map[string]any) goldenDue {
	t.Helper()
	out := goldenDue{
		releaseID:        mrReleaseID(t, doc),
		plan:             planEntryIDs(t, doc),
		campaign:         campaignStrings(t, doc),
		ineligible:       []string{},
		collectionState:  supply.CollectionReady,
		collectionDigest: "",
	}
	out.planDigest, _ = doc["planDigest"].(string)
	out.supplyLockDigest, _ = doc["supplyLockDigest"].(string)
	if collection, ok := doc["collection"].(map[string]any); ok {
		out.collectionState, _ = collection["state"].(string)
		out.collectionDigest, _ = collection["digest"].(string)
	}
	if probePlan, ok := doc["probePlan"].(map[string]any); ok {
		out.probePlanDigest, _ = probePlan["digest"].(string)
	}
	for _, item := range ineligibleItems(t, doc) {
		entryID, _ := item["entryId"].(string)
		reason, _ := item["reason"].(string)
		out.ineligible = append(out.ineligible, entryID+"|"+reason)
	}
	return out
}

func TestGoldenR1Parity(t *testing.T) {
	t.Setenv("ENGINE_FLEET_CACHE_TTL", "60s")
	srv := integrationServer(t)
	// The Engine main seeds the revision, migrates the SR4 v2 floor and
	// backfills the admission rows at startup; the live anchor is self-contained
	// so a dirty lab database cannot capture a v1 control plane.
	ctx := context.Background()
	if _, _, err := srv.DB.SeedEmbeddedCatalogRevision(ctx); err != nil {
		t.Fatalf("seed catalog revision: %v", err)
	}
	if err := srv.DB.ActivateCatalogRevision(ctx, paramcatalog.EmbeddedVersion()); err != nil {
		t.Fatalf("activate the embedded v2 floor: %v", err)
	}
	if _, err := srv.DB.MigrateEmbeddedCatalogFloor(ctx); err != nil {
		t.Fatalf("migrate the catalog floor: %v", err)
	}
	if _, err := srv.DB.BackfillParameterAdmissions(ctx); err != nil {
		t.Fatalf("backfill parameter admissions: %v", err)
	}
	// A fixed pack id keeps the provider identity (and therefore the collection
	// digest) deterministic; drop a previous run's asset rows first.
	for _, sql := range []string{
		`DELETE FROM rm.extension_pin WHERE pack_id = $1`,
		`DELETE FROM rm.extension_manifest WHERE pack_id = $1`,
		`DELETE FROM rm.executor_asset WHERE executor_id = $1`,
	} {
		if _, err := srv.DB.Pool.Exec(context.Background(), sql, goldenPackID); err != nil {
			t.Fatalf("reset golden pack: %v", err)
		}
	}
	if os.Getenv("GOLDEN_KEEP") == "" {
		t.Cleanup(func() {
			ctx := context.Background()
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.extension_pin WHERE pack_id = $1`, goldenPackID)
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.extension_manifest WHERE pack_id = $1`, goldenPackID)
			_, _ = srv.DB.Pool.Exec(ctx, `DELETE FROM rm.executor_asset WHERE executor_id = $1`, goldenPackID)
		})
	}
	seedProbeProvider(t, srv, goldenPackID)
	seedGoldenFixture(t, srv)

	if os.Getenv("GOLDEN_KEEP") != "" {
		for hostID := range goldenExpectations {
			got := goldenDoc(t, dueDoc(t, srv, hostID))
			t.Logf("golden %s plan=%v planDigest=%s campaign=%v ineligible=%v collection=%s/%s supply=%s probe=%s release=%s",
				hostID, got.plan, got.planDigest, got.campaign, got.ineligible,
				got.collectionState, got.collectionDigest, got.supplyLockDigest, got.probePlanDigest, got.releaseID)
		}
		t.Logf("golden fixture kept for capture: %s %s %s %s %s",
			goldenAlignedHost, goldenPartialHost, goldenBlockedHost, goldenCollectingHost, goldenMissingHost)
		return
	}

	for hostID, want := range goldenExpectations {
		doc := dueDoc(t, srv, hostID)
		got := goldenDoc(t, doc)
		if got.planDigest != want.planDigest ||
			!reflect.DeepEqual(got.plan, want.plan) ||
			!reflect.DeepEqual(got.campaign, want.campaign) ||
			!reflect.DeepEqual(got.ineligible, want.ineligible) ||
			got.collectionState != want.collectionState ||
			got.collectionDigest != want.collectionDigest ||
			got.probePlanDigest != want.probePlanDigest {
			t.Fatalf("%s parity drift:\n got %+v\nwant %+v", hostID, got, want)
		}
		if want.supplyLockDigest != "" && got.supplyLockDigest != want.supplyLockDigest {
			t.Fatalf("%s supplyLockDigest = %q, want %q", hostID, got.supplyLockDigest, want.supplyLockDigest)
		}
	}

	// A3 additions (branch-only): a met host keeps the selected release even
	// with an empty plan; a missing host keeps no identity.
	for hostID := range goldenExpectations {
		doc := dueDoc(t, srv, hostID)
		wantRelease := goldenReleaseID
		if hostID == goldenMissingHost {
			wantRelease = ""
		}
		if got := mrReleaseID(t, doc); got != wantRelease {
			t.Fatalf("%s releaseId = %q, want %q", hostID, got, wantRelease)
		}
	}
	// The persisted release lock is the selected release's, with a stable digest.
	lock, found, err := srv.DB.GetReleaseSupplyLock(context.Background(), goldenReleaseID)
	if err != nil {
		t.Fatalf("release lock: %v", err)
	}
	if !found || lock.ReleaseID != goldenReleaseID || lock.Digest == "" {
		t.Fatalf("release lock = %+v found=%v", lock, found)
	}
	if goldenExpectations[goldenPartialHost].supplyLockDigest != "" {
		partial := goldenDoc(t, dueDoc(t, srv, goldenPartialHost))
		if partial.supplyLockDigest == "" {
			t.Fatal("partial host lost its supplyLockDigest")
		}
	}
}

// c5FleetHost is the exported JSON shape of the C5 M0.5 golden file.
type c5FleetHost struct {
	Plan             []string `json:"plan"`
	PlanDigest       string   `json:"planDigest"`
	Campaign         []string `json:"campaign"`
	Ineligible       []string `json:"ineligible"`
	CollectionState  string   `json:"collectionState"`
	CollectionDigest string   `json:"collectionDigest"`
	SupplyLockDigest string   `json:"supplyLockDigest"`
	ProbePlanDigest  string   `json:"probePlanDigest"`
}

type c5FleetGolden struct {
	CapturedFrom string                 `json:"capturedFrom"`
	ReleaseID    string                 `json:"releaseId"`
	Hosts        map[string]c5FleetHost `json:"hosts"`
}

// TestC5BaselineFleetGoldens keeps the recorded R=1 integration goldens in a
// file and proves it cannot drift from the inline expectations the integration
// test uses. It runs without a database; TestGoldenR1Parity is the live anchor.
func TestC5BaselineFleetGoldens(t *testing.T) {
	raw, err := os.ReadFile("testdata/c5_baseline_fleet.json")
	if err != nil {
		t.Fatalf("read C5 fleet goldens: %v", err)
	}
	var file c5FleetGolden
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse C5 fleet goldens: %v", err)
	}
	if file.ReleaseID != goldenReleaseID {
		t.Fatalf("fleet golden releaseId %q != fixture %q", file.ReleaseID, goldenReleaseID)
	}
	if len(file.Hosts) != len(goldenExpectations) {
		t.Fatalf("fleet golden has %d hosts, inline expectations have %d", len(file.Hosts), len(goldenExpectations))
	}
	for hostID, want := range goldenExpectations {
		got, ok := file.Hosts[hostID]
		if !ok {
			t.Fatalf("fleet golden is missing host %q", hostID)
		}
		if !reflect.DeepEqual(got.Plan, want.plan) ||
			got.PlanDigest != want.planDigest ||
			!reflect.DeepEqual(got.Campaign, want.campaign) ||
			!reflect.DeepEqual(got.Ineligible, want.ineligible) ||
			got.CollectionState != want.collectionState ||
			got.CollectionDigest != want.collectionDigest ||
			got.SupplyLockDigest != want.supplyLockDigest ||
			got.ProbePlanDigest != want.probePlanDigest {
			t.Fatalf("%s golden drift:\n got %+v\nwant %+v", hostID, got, want)
		}
	}
}
