package httpserver

// O0 baseline for the fleet operations contract. The private spec marker guard
// is skipped in the public tree.
//
// The fixture is deterministic: fixed release/host/entry ids, fixed dimensions,
// and time-based signals (stale/jobStuck) pinned to 2020 so the booleans are
// stable. The golden file records only stable projections; timestamps, relative
// ages, and UUIDs are masked. TestFleetOpsBaselineGoldens validates the file
// without a database; TestFleetOpsBaselineCapture (DATABASE_URL) seeds the
// fixture and fails on drift.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/nextaction"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

const (
	fleetOpsGoldenFile = "testdata/fleet_ops_baseline.json"

	fleetOpsReleaseID     = "22222222-2222-4222-8222-222222222222"
	fleetOpsRequirementID = "22222222-2222-4222-8222-222222222223"
	fleetOpsPackID        = "ext.it.opsgolden"

	fleetOpsHostSatisfied  = "ops-golden-satisfied"
	fleetOpsHostStale      = "ops-golden-stale"
	fleetOpsHostPartial    = "ops-golden-partial"
	fleetOpsHostBlocked    = "ops-golden-blocked"
	fleetOpsHostCollecting = "ops-golden-collecting"
	fleetOpsHostPending    = "ops-golden-pending"
	fleetOpsHostQueued     = "ops-golden-queued"
	fleetOpsHostInstalling = "ops-golden-installing"
	fleetOpsHostFailed     = "ops-golden-failed"
	fleetOpsHostStuck      = "ops-golden-stuck"
	fleetOpsHostMissing    = "ops-golden-missing"

	fleetOpsEntryPartial    = "ops.golden.partial"
	fleetOpsEntryBlocked    = "ops.golden.blocked"
	fleetOpsEntryCollecting = "ops.golden.collecting"
	fleetOpsEntryPending    = "ops.golden.pending"
	fleetOpsEntryQueued     = "ops.golden.queued"
	fleetOpsEntryInstalling = "ops.golden.installing"
	fleetOpsEntryFailed     = "ops.golden.failed"
	fleetOpsEntryStuck      = "ops.golden.stuck"
)

var fleetOpsHosts = []string{
	fleetOpsHostSatisfied, fleetOpsHostStale, fleetOpsHostPartial,
	fleetOpsHostBlocked, fleetOpsHostCollecting, fleetOpsHostPending,
	fleetOpsHostQueued, fleetOpsHostInstalling, fleetOpsHostFailed,
	fleetOpsHostStuck, fleetOpsHostMissing,
}

var fleetOpsEntries = []string{
	fleetOpsEntryPartial, fleetOpsEntryBlocked, fleetOpsEntryCollecting,
	fleetOpsEntryPending, fleetOpsEntryQueued, fleetOpsEntryInstalling,
	fleetOpsEntryFailed, fleetOpsEntryStuck,
}

type fleetOpsGolden struct {
	CapturedFrom            string                            `json:"capturedFrom"`
	ReleaseID               string                            `json:"releaseId"`
	FixtureHosts            []string                          `json:"fixtureHosts"`
	Fleet                   map[string]fleetOpsFleetRow       `json:"fleet"`
	FleetAfterConfirm       map[string]fleetOpsFleetRow       `json:"fleetAfterConfirm"`
	FleetStreamMatchesFleet bool                              `json:"fleetStreamMatchesFleet"`
	Confirm                 fleetOpsConfirm                   `json:"confirm"`
	History                 map[string]fleetOpsHistory        `json:"history"`
	Parameters              fleetOpsParameters                `json:"parameters"`
	HostParameters          map[string]fleetOpsHostParameters `json:"hostParameters"`
	Digests                 map[string]fleetOpsDigests        `json:"digests"`
}

type fleetOpsFleetRow struct {
	HostID                 string `json:"hostId"`
	ReleaseID              string `json:"releaseId,omitempty"`
	State                  string `json:"state"`
	Reason                 string `json:"reason,omitempty"`
	PlanLen                int    `json:"planLen"`
	PlanDigest             string `json:"planDigest,omitempty"`
	PlanNeedsConfirm       bool   `json:"planNeedsConfirm"`
	Stale                  bool   `json:"stale,omitempty"`
	JobStuck               bool   `json:"jobStuck,omitempty"`
	Collecting             bool   `json:"collecting,omitempty"`
	CollectionState        string `json:"collectionState,omitempty"`
	CollectionRequirements int    `json:"collectionRequirements,omitempty"`
	CollectionDigest       string `json:"collectionDigest,omitempty"`
	CollectingEntries      int    `json:"collectingEntries,omitempty"`
	// O1 additive fields. The age is relative and is not captured; the
	// kind/status/stuck flag are stable.
	OpenActionKind   string `json:"openActionKind,omitempty"`
	OpenActionStatus string `json:"openActionStatus,omitempty"`
	ActionStuck      bool   `json:"actionStuck,omitempty"`
	// O2 nextaction-v1 projection (spec §5). nextActionSince is a timestamp and
	// is masked; the code, human reason, priority and attention set are stable.
	NextAction         string   `json:"nextAction"`
	NextActionReason   string   `json:"nextActionReason"`
	NextActionPriority int      `json:"nextActionPriority"`
	AttentionReasons   []string `json:"attentionReasons,omitempty"`
}

type fleetOpsConfirm struct {
	Request []string                `json:"request"`
	First   fleetOpsConfirmResponse `json:"first"`
	Second  fleetOpsConfirmResponse `json:"second"`
}

type fleetOpsConfirmSkip struct {
	HostID string `json:"hostId"`
	Reason string `json:"reason"`
}

type fleetOpsConfirmResponse struct {
	ConfirmedHosts []string              `json:"confirmedHosts"`
	JobsQueued     int64                 `json:"jobsQueued"`
	Skipped        []fleetOpsConfirmSkip `json:"skipped,omitempty"`
}

type fleetOpsHistory struct {
	InstallJobs []fleetOpsInstallJob `json:"installJobs"`
	OpsJobs     []fleetOpsOpsJob     `json:"opsJobs"`
	Events      []fleetOpsEvent      `json:"events"`
}

type fleetOpsInstallJob struct {
	EntryID       string `json:"entryId"`
	Rev           int    `json:"rev"`
	State         string `json:"state"`
	PlanDigest    string `json:"planDigest,omitempty"`
	RebootPending bool   `json:"rebootPending"`
	ExitCode      *int   `json:"exitCode,omitempty"`
	ErrorMessage  string `json:"errorMessage,omitempty"`
	ConfirmedBy   string `json:"confirmedBy,omitempty"`
}

type fleetOpsOpsJob struct {
	State       string `json:"state"`
	RequestedBy string `json:"requestedBy"`
	Entrypoint  string `json:"entrypoint,omitempty"`
	EvidenceURI string `json:"evidenceUri,omitempty"`
}

type fleetOpsEvent struct {
	Actor       string         `json:"actor"`
	Action      string         `json:"action"`
	SubjectKind string         `json:"subjectKind"`
	Payload     map[string]any `json:"payload"`
}

type fleetOpsParameters struct {
	SchemaVersion     int      `json:"schemaVersion"`
	VocabularyVersion string   `json:"vocabularyVersion"`
	Revision          string   `json:"revision"`
	Source            string   `json:"source"`
	FloorVersion      string   `json:"floorVersion"`
	ParameterCount    int      `json:"parameterCount"`
	LegacyDims        []string `json:"legacyDims"`
	LegacyAliases     []string `json:"legacyAliases"`
}

type fleetOpsHostParameters struct {
	HostID            string              `json:"hostId"`
	ReleaseID         string              `json:"releaseId"`
	ProbeAPI          int                 `json:"probeApi"`
	VocabularyVersion string              `json:"vocabularyVersion"`
	Revision          string              `json:"revision"`
	Source            string              `json:"source"`
	FloorVersion      string              `json:"floorVersion"`
	Parameters        []fleetOpsCoverage  `json:"parameters"`
	Collection        *fleetOpsCollection `json:"collection,omitempty"`
}

type fleetOpsCoverage struct {
	ParameterID string `json:"parameterId"`
	Scope       string `json:"scope"`
	EndpointID  string `json:"endpointId,omitempty"`
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	Freshness   string `json:"freshness,omitempty"`
	Sensitivity string `json:"sensitivity,omitempty"`
	HasValue    bool   `json:"hasValue,omitempty"`
	ProviderRef string `json:"providerRef,omitempty"`
}

type fleetOpsCollection struct {
	State        string                `json:"state"`
	Digest       string                `json:"digest"`
	Requirements []fleetOpsRequirement `json:"requirements"`
	Entries      []string              `json:"entries"`
}

type fleetOpsRequirement struct {
	ID          string   `json:"id"`
	ParameterID string   `json:"parameterId"`
	EndpointID  string   `json:"endpointId,omitempty"`
	ProviderRef string   `json:"providerRef"`
	Reason      string   `json:"reason"`
	Blocks      []string `json:"blocks,omitempty"`
}

type fleetOpsDigests struct {
	ReleaseID        string   `json:"releaseId"`
	Plan             []string `json:"plan"`
	PlanDigest       string   `json:"planDigest"`
	PlanNeedsConfirm bool     `json:"planNeedsConfirm"`
	SupplyLockDigest string   `json:"supplyLockDigest"`
	CollectionState  string   `json:"collectionState"`
	CollectionDigest string   `json:"collectionDigest"`
	ProbePlanDigest  string   `json:"probePlanDigest"`
}

func fleetOpsStateDoc(shared int, agent string, withEndpoint bool) json.RawMessage {
	// The O0 fleet-operations baseline is pinned to the pre-M6 Agent contract
	// (probeApi 2, global vocabulary fence). C5 M6's probeApi 3 / known set has
	// its own tests; changing this fixture would move the recorded baseline.
	doc := map[string]any{
		"reportedAt":        "2026-11-17T00:00:00Z",
		"probeApi":          2,
		"vocabularyVersion": matcher.VocabularyVersion,
		"dimensions":        map[string]any{"sql.shared": shared, "agent": agent},
	}
	if withEndpoint {
		doc["endpoints"] = []any{map[string]any{"endpointId": "ep1", "kind": "sqlserver", "scope": "instance"}}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		panic("fleet ops golden state: " + err.Error())
	}
	return raw
}

func seedFleetOpsFixture(t *testing.T, srv *Server) {
	t.Helper()
	ctx := context.Background()

	// The Engine main seeds the embedded catalog revision, migrates the previous
	// v1 floor and backfills the admission rows at startup. The capture test
	// constructs the server directly, so it performs the same idempotent seed:
	// the parameters identity block must be the control-plane v2 revision, not
	// the pre-seed floor fallback.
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

	exec := func(label, sql string, args ...any) {
		t.Helper()
		if _, err := srv.DB.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	cleanup := func() {
		cleanupCtx := context.Background()
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.release_requires WHERE release_id = $1::uuid`, fleetOpsReleaseID)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.release WHERE release_id = $1::uuid`, fleetOpsReleaseID)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.requirement WHERE requirement_id = $1::uuid`, fleetOpsRequirementID)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, fleetOpsEntries)
		// Audit rows have no foreign key: remove the fixture's history before
		// deleting the jobs/hosts, or repeated runs accumulate events.
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `
			DELETE FROM rm.audit_event
			WHERE subject = ANY($1::text[])
			   OR actor = ANY($1::text[])
			   OR payload->>'hostId' = ANY($1::text[])
			   OR (action = 'operator.action.request' AND payload->'hostIds' ?| $1::text[])
			   OR subject IN (SELECT job_id::text FROM rm.install_job WHERE host_id = ANY($1::text[]))
			   OR subject IN (SELECT ops_id::text FROM rm.ops_job WHERE host_id = ANY($1::text[]))`,
			fleetOpsHosts)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.operator_action WHERE subject_id = ANY($1::text[])`, fleetOpsHosts)
		// Health and due activity are written by the /due calls the capture
		// performs after the Fleet snapshot. They are per-run state, not
		// fixture facts: leaving them behind would make the next run's
		// liveness (and therefore nextAction) depend on the previous run.
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_health WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_supply_lock WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_collection_state WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_state_current WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_state_transition WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		// O4 admission state is per-run too: a retry/backoff row left by a
		// previous capture would make the next setup confirmation skip the
		// failed host before the fixture has even driven its job.
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_retry WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.rollout_start WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_override WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		// O7 attention/notification state is per-run as well: the capture calls
		// /due, so a leftover attention row would suppress the next run's
		// transition and a leftover notification would keep the inbox count
		// dependent on the previous capture.
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_attention WHERE host_id = ANY($1::text[])`, fleetOpsHosts)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.notification WHERE subject_id = ANY($1::text[])`, fleetOpsHosts)
		for _, hostID := range fleetOpsHosts {
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host_journal WHERE host_id = $1`, hostID)
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.install_job WHERE host_id = $1`, hostID)
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.ops_job WHERE host_id = $1`, hostID)
			_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.host WHERE host_id = $1`, hostID)
		}
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.extension_pin WHERE pack_id = $1`, fleetOpsPackID)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.extension_manifest WHERE pack_id = $1`, fleetOpsPackID)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.executor_asset WHERE executor_id = $1`, fleetOpsPackID)
		_, _ = srv.DB.Pool.Exec(cleanupCtx, `DELETE FROM rm.provider_admission WHERE pack_id = $1`, fleetOpsPackID)
	}
	if os.Getenv("FLEET_OPS_GOLDEN_KEEP") == "" {
		t.Cleanup(cleanup)
	}

	// A crashed previous run is removed before the first insert.
	cleanup()

	seedProbeProvider(t, srv, fleetOpsPackID)

	for _, entry := range []struct {
		id       string
		when     string
		requires string
		start    string
		priority int
	}{
		{fleetOpsEntryPartial, `{"all":[{"dim":"sql.shared","op":"eq","value":951}]}`, `{}`, "unattended", 10},
		{fleetOpsEntryBlocked,
			`{"all":[{"dim":"sql.shared","op":"eq","value":952},{"dim":"agent","op":"lt","value":"8.73"}]}`,
			`{"all":[{"dim":"agent","op":"gte","value":"8.73"}]}`, "unattended", 11},
		{fleetOpsEntryCollecting,
			`{"all":[{"dim":"sql.shared","op":"eq","value":953},{"dim":"db.engine.version","op":"gte","value":"16.0"}]}`,
			`{}`, "unattended", 12},
		{fleetOpsEntryPending, `{"all":[{"dim":"sql.shared","op":"eq","value":954}]}`, `{}`, "unattended_after_confirm", 13},
		{fleetOpsEntryQueued, `{"all":[{"dim":"sql.shared","op":"eq","value":955}]}`, `{}`, "unattended_after_confirm", 14},
		{fleetOpsEntryInstalling, `{"all":[{"dim":"sql.shared","op":"eq","value":956}]}`, `{}`, "unattended_after_confirm", 15},
		{fleetOpsEntryFailed, `{"all":[{"dim":"sql.shared","op":"eq","value":957}]}`, `{}`, "unattended_after_confirm", 16},
		{fleetOpsEntryStuck, `{"all":[{"dim":"sql.shared","op":"eq","value":958}]}`, `{}`, "unattended_after_confirm", 17},
	} {
		exec("insert fleet ops entry "+entry.id, `
			INSERT INTO rm.catalog_entry
			  (entry_id, rev, family, when_doc, requires_doc, advances_doc, offer_mode, start_mode,
			   priority, executor, executor_rev, params_doc, published_by, ownership)
			VALUES ($1,0,'app',$2::jsonb,$3::jsonb,'{}','when_required',$4,$5,
			        'exec.statement_batch',1,'{}','golden','golden')`,
			entry.id, entry.when, entry.requires, entry.start, entry.priority)
	}

	exec("insert fleet ops requirement", `
		INSERT INTO rm.requirement (requirement_id, predicate_doc, schema_version)
		VALUES ($1::uuid,'{"all":[{"dim":"sql.shared","op":"gte","value":950},{"dim":"sql.shared","op":"lt","value":960}]}'::jsonb,2)`,
		fleetOpsRequirementID)
	exec("insert fleet ops release", `
		INSERT INTO rm.release (release_id, label, policy_doc, requirement_schema_version, created_by, opened_at)
		VALUES ($1::uuid,'fleet-ops-golden','{"canaryPercent":100}',2,'golden','2019-01-01T00:00:00Z')`,
		fleetOpsReleaseID)
	exec("insert fleet ops requirement link", `
		INSERT INTO rm.release_requires (release_id, kind, requirement_id)
		VALUES ($1::uuid,'requirement',$2::uuid)`, fleetOpsReleaseID, fleetOpsRequirementID)
	exec("insert fleet ops entries link", `
		INSERT INTO rm.release_requires (release_id, kind, entry_id, entry_rev)
		SELECT $1::uuid, 'entry', e, 0 FROM unnest($2::text[]) AS e`, fleetOpsReleaseID, fleetOpsEntries)

	for hostID, state := range map[string]json.RawMessage{
		fleetOpsHostSatisfied:  fleetOpsStateDoc(950, "8.73", false),
		fleetOpsHostStale:      fleetOpsStateDoc(950, "8.73", false),
		fleetOpsHostPartial:    fleetOpsStateDoc(951, "8.73", false),
		fleetOpsHostBlocked:    fleetOpsStateDoc(952, "8.60", false),
		fleetOpsHostCollecting: fleetOpsStateDoc(953, "8.73", true),
		fleetOpsHostPending:    fleetOpsStateDoc(954, "8.73", false),
		fleetOpsHostQueued:     fleetOpsStateDoc(955, "8.73", false),
		fleetOpsHostInstalling: fleetOpsStateDoc(956, "8.73", false),
		fleetOpsHostFailed:     fleetOpsStateDoc(957, "8.73", false),
		fleetOpsHostStuck:      fleetOpsStateDoc(958, "8.73", false),
	} {
		if err := srv.DB.UpsertHostState(ctx, hostID, state); err != nil {
			t.Fatalf("seed fleet ops host %s: %v", hostID, err)
		}
	}
	exec("insert fleet ops missing host", `INSERT INTO rm.host (host_id, display_name) VALUES ($1, $1)`, fleetOpsHostMissing)

	// A stale host has an old ObservedState report; the projection flags it.
	exec("age fleet ops stale host", `UPDATE rm.host SET last_seen_at = '2020-01-01T00:00:00Z' WHERE host_id = $1`, fleetOpsHostStale)

	srv.invalidateFleetCache()
}

// fleetOpsSetupJobs confirms the four activity hosts through the current batch
// endpoint (so the audit trail is the real one) and drives their jobs to the
// queued/installing/failed/stuck shapes. The pending host stays pending.
func fleetOpsSetupJobs(t *testing.T, srv *Server) {
	t.Helper()
	ctx := context.Background()
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{
		"hostIds": []string{fleetOpsHostQueued, fleetOpsHostInstalling, fleetOpsHostFailed, fleetOpsHostStuck},
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("setup fleet confirm: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var setup fleetOpsConfirmResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &setup); err != nil {
		t.Fatalf("setup fleet confirm body: %v", err)
	}
	if len(setup.ConfirmedHosts) != 4 {
		t.Fatalf("setup confirmed hosts = %v, want 4 hosts", setup.ConfirmedHosts)
	}

	jobID := func(hostID, entryID string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := srv.DB.Pool.QueryRow(ctx,
			`SELECT job_id FROM rm.install_job WHERE host_id=$1 AND entry_id=$2 AND state='queued'`,
			hostID, entryID).Scan(&id); err != nil {
			t.Fatalf("job id %s/%s: %v", hostID, entryID, err)
		}
		return id
	}
	transition := func(hostID, entryID, toState string, exitCode *int, errMsg *string) {
		t.Helper()
		body := map[string]any{
			"toState":       toState,
			"transitionId":  uuid.NewString(),
			"rebootPending": false,
		}
		if exitCode != nil {
			body["exitCode"] = *exitCode
		}
		if errMsg != nil {
			body["errorMessage"] = *errMsg
		}
		rr := authedJSON(t, srv, http.MethodPost,
			fmt.Sprintf("/api/rm/v1/hosts/%s/jobs/%s/transitions", hostID, jobID(hostID, entryID).String()), body)
		if rr.Code != http.StatusOK {
			t.Fatalf("transition %s %s -> %s: code=%d body=%s", hostID, entryID, toState, rr.Code, rr.Body.String())
		}
	}

	transition(fleetOpsHostInstalling, fleetOpsEntryInstalling, "installing", nil, nil)
	exitCode := 7
	failure := "golden failure"
	transition(fleetOpsHostFailed, fleetOpsEntryFailed, "failed", &exitCode, &failure)

	// The stuck host keeps a queued job whose updated_at is older than the
	// 7-day jobStuck threshold; the state is queued and jobStuck is true.
	if _, err := srv.DB.Pool.Exec(ctx, `
		UPDATE rm.install_job SET updated_at = '2020-01-01T00:00:00Z'
		WHERE host_id = $1 AND entry_id = $2`, fleetOpsHostStuck, fleetOpsEntryStuck); err != nil {
		t.Fatalf("age fleet ops stuck job: %v", err)
	}

	// An ops job on the failed host exercises the history read model.
	opsID, err := srv.DB.CreateOps(ctx, store.OpsCreate{
		HostID: fleetOpsHostFailed, ArchiveURI: "s3://golden/ops.zip",
		ArchiveHash: "sha256:golden-ops", Entrypoint: "recover.ps1", RequestedBy: "golden-operator",
	})
	if err != nil {
		t.Fatalf("create fleet ops job: %v", err)
	}
	if err := srv.DB.TransitionOps(ctx, opsID, "succeeded", "evidence://golden/ops"); err != nil {
		t.Fatalf("transition fleet ops job: %v", err)
	}
	_ = srv.DB.Audit(ctx, "golden-operator", "ops.create", opsID.String(), map[string]any{
		"hostId": fleetOpsHostFailed, "entrypoint": "recover.ps1", "requestedBy": "golden-operator",
	})
	_ = srv.DB.Audit(ctx, "golden-operator", "ops.transition", opsID.String(), map[string]any{
		"toState": "succeeded", "evidenceUri": "evidence://golden/ops",
	})

	srv.invalidateFleetCache()
}

func getFleetOpsJSON(t *testing.T, srv *Server, path string) map[string]any {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodGet, path, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET %s: code=%d body=%s", path, rr.Code, rr.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
		t.Fatalf("GET %s body: %v", path, err)
	}
	return doc
}

func fleetOpsProjectRow(t *testing.T, raw any) fleetOpsFleetRow {
	t.Helper()
	row, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("fleet row is not an object: %v", raw)
	}
	out := fleetOpsFleetRow{
		HostID:   fmt.Sprint(row["hostId"]),
		State:    fmt.Sprint(row["state"]),
		PlanLen:  int(row["planLen"].(float64)),
		Stale:    row["stale"] == true,
		JobStuck: row["jobStuck"] == true,
	}
	out.ReleaseID, _ = row["releaseId"].(string)
	out.Reason, _ = row["reason"].(string)
	out.PlanDigest, _ = row["planDigest"].(string)
	out.PlanNeedsConfirm = row["planNeedsConfirm"] == true
	out.Collecting = row["collecting"] == true
	out.CollectionState, _ = row["collectionState"].(string)
	out.CollectionDigest, _ = row["collectionDigest"].(string)
	if v, ok := row["collectionRequirements"].(float64); ok {
		out.CollectionRequirements = int(v)
	}
	if v, ok := row["collectingEntries"].(float64); ok {
		out.CollectingEntries = int(v)
	}
	out.OpenActionKind, _ = row["openActionKind"].(string)
	out.OpenActionStatus, _ = row["openActionStatus"].(string)
	out.ActionStuck = row["actionStuck"] == true
	out.NextAction, _ = row["nextAction"].(string)
	out.NextActionReason, _ = row["nextActionReason"].(string)
	if v, ok := row["nextActionPriority"].(float64); ok {
		out.NextActionPriority = int(v)
	}
	if raw, ok := row["attentionReasons"].([]any); ok {
		for _, item := range raw {
			out.AttentionReasons = append(out.AttentionReasons, fmt.Sprint(item))
		}
	}
	return out
}

func fleetOpsProjectFleet(t *testing.T, doc map[string]any) map[string]fleetOpsFleetRow {
	t.Helper()
	rows, ok := doc["hosts"].([]any)
	if !ok {
		t.Fatalf("fleet doc has no hosts array")
	}
	wanted := map[string]struct{}{}
	for _, hostID := range fleetOpsHosts {
		wanted[hostID] = struct{}{}
	}
	out := map[string]fleetOpsFleetRow{}
	for _, raw := range rows {
		row := fleetOpsProjectRow(t, raw)
		if _, ok := wanted[row.HostID]; !ok {
			continue
		}
		out[row.HostID] = row
	}
	if len(out) != len(fleetOpsHosts) {
		t.Fatalf("fleet projection has %d fixture hosts, want %d", len(out), len(fleetOpsHosts))
	}
	return out
}

// fleetOpsStreamFirstFrame reads the first SSE frame and proves the stream is
// the same snapshot projection as GET /fleet (timestamps aside).
func fleetOpsStreamFirstFrame(t *testing.T, srv *Server) map[string]any {
	t.Helper()
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/ticket", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("fleet ticket: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var ticket struct {
		Ticket string `json:"ticket"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &ticket); err != nil || ticket.Ticket == "" {
		t.Fatalf("fleet ticket body: %v %q", err, rr.Body.String())
	}

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(ts.URL + "/api/rm/v1/fleet/stream?ticket=" + url.QueryEscape(ticket.Ticket))
	if err != nil {
		t.Fatalf("fleet stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("fleet stream: code=%d body=%s", resp.StatusCode, body)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil {
		t.Fatalf("fleet stream first frame: %v", err)
	}
	line = strings.TrimPrefix(strings.TrimSpace(line), "data:")
	var doc map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &doc); err != nil {
		t.Fatalf("fleet stream frame: %v (%q)", err, line)
	}
	return doc
}

func fleetOpsProjectHistory(t *testing.T, doc map[string]any) fleetOpsHistory {
	t.Helper()
	out := fleetOpsHistory{InstallJobs: []fleetOpsInstallJob{}, OpsJobs: []fleetOpsOpsJob{}, Events: []fleetOpsEvent{}}
	for _, raw := range doc["installJobs"].([]any) {
		row := raw.(map[string]any)
		job := fleetOpsInstallJob{
			EntryID:       fmt.Sprint(row["entryId"]),
			Rev:           int(row["rev"].(float64)),
			State:         fmt.Sprint(row["state"]),
			RebootPending: row["rebootPending"] == true,
		}
		job.PlanDigest, _ = row["planDigest"].(string)
		job.ErrorMessage, _ = row["errorMessage"].(string)
		job.ConfirmedBy, _ = row["confirmedBy"].(string)
		if v, ok := row["exitCode"].(float64); ok {
			n := int(v)
			job.ExitCode = &n
		}
		out.InstallJobs = append(out.InstallJobs, job)
	}
	for _, raw := range doc["opsJobs"].([]any) {
		row := raw.(map[string]any)
		job := fleetOpsOpsJob{
			State:       fmt.Sprint(row["state"]),
			RequestedBy: fmt.Sprint(row["requestedBy"]),
		}
		job.Entrypoint, _ = row["entrypoint"].(string)
		job.EvidenceURI, _ = row["evidenceUri"].(string)
		out.OpsJobs = append(out.OpsJobs, job)
	}
	for _, raw := range doc["events"].([]any) {
		row := raw.(map[string]any)
		event := fleetOpsEvent{
			Actor:  fmt.Sprint(row["actor"]),
			Action: fmt.Sprint(row["action"]),
		}
		subject, _ := row["subject"].(string)
		event.SubjectKind = fleetOpsSubjectKind(subject)
		payload, _ := row["payloadDoc"].(map[string]any)
		event.Payload = fleetOpsCanonicalPayload(payload)
		out.Events = append(out.Events, event)
	}
	sort.Slice(out.InstallJobs, func(i, j int) bool {
		if out.InstallJobs[i].EntryID != out.InstallJobs[j].EntryID {
			return out.InstallJobs[i].EntryID < out.InstallJobs[j].EntryID
		}
		return out.InstallJobs[i].State < out.InstallJobs[j].State
	})
	sort.Slice(out.OpsJobs, func(i, j int) bool {
		if out.OpsJobs[i].State != out.OpsJobs[j].State {
			return out.OpsJobs[i].State < out.OpsJobs[j].State
		}
		return out.OpsJobs[i].Entrypoint < out.OpsJobs[j].Entrypoint
	})
	sort.Slice(out.Events, func(i, j int) bool {
		if out.Events[i].Action != out.Events[j].Action {
			return out.Events[i].Action < out.Events[j].Action
		}
		left, _ := json.Marshal(out.Events[i].Payload)
		right, _ := json.Marshal(out.Events[j].Payload)
		return string(left) < string(right)
	})
	return out
}

func fleetOpsSubjectKind(subject string) string {
	if _, err := uuid.Parse(subject); err != nil {
		return "host"
	}
	return "object"
}

// fleetOpsCanonicalPayload keeps stable audit fields and masks UUIDs. Audit
// timestamps never enter the payload (the table has its own `at` column).
func fleetOpsCanonicalPayload(payload map[string]any) map[string]any {
	out := map[string]any{}
	for key, value := range payload {
		switch typed := value.(type) {
		case string:
			if _, err := uuid.Parse(typed); err == nil {
				out[key] = "<uuid>"
				continue
			}
			out[key] = typed
		case nil:
			// Omit nil fields: a request body's absent optional field is not
			// part of the contract.
		default:
			out[key] = typed
		}
	}
	return out
}

func fleetOpsProjectParameters(t *testing.T, doc map[string]any) fleetOpsParameters {
	t.Helper()
	out := fleetOpsParameters{
		SchemaVersion:     int(doc["schemaVersion"].(float64)),
		VocabularyVersion: fmt.Sprint(doc["vocabularyVersion"]),
		Revision:          fmt.Sprint(doc["revision"]),
		Source:            fmt.Sprint(doc["source"]),
		FloorVersion:      fmt.Sprint(doc["floorVersion"]),
		ParameterCount:    len(doc["parameters"].([]any)),
	}
	for _, raw := range doc["legacyDims"].([]any) {
		out.LegacyDims = append(out.LegacyDims, fmt.Sprint(raw))
	}
	if aliases, ok := doc["legacyAliases"].([]any); ok {
		for _, raw := range aliases {
			out.LegacyAliases = append(out.LegacyAliases, fmt.Sprint(raw))
		}
	}
	if out.LegacyDims == nil {
		out.LegacyDims = []string{}
	}
	if out.LegacyAliases == nil {
		out.LegacyAliases = []string{}
	}
	return out
}

func fleetOpsProjectHostParameters(t *testing.T, doc map[string]any) fleetOpsHostParameters {
	t.Helper()
	out := fleetOpsHostParameters{
		HostID:            fmt.Sprint(doc["hostId"]),
		ReleaseID:         fmt.Sprint(doc["releaseId"]),
		ProbeAPI:          int(doc["probeApi"].(float64)),
		VocabularyVersion: fmt.Sprint(doc["vocabularyVersion"]),
		Revision:          fmt.Sprint(doc["revision"]),
		Source:            fmt.Sprint(doc["source"]),
		FloorVersion:      fmt.Sprint(doc["floorVersion"]),
		Parameters:        []fleetOpsCoverage{},
	}
	for _, raw := range doc["parameters"].([]any) {
		row := raw.(map[string]any)
		cov := fleetOpsCoverage{
			ParameterID: fmt.Sprint(row["parameterId"]),
			Scope:       fmt.Sprint(row["scope"]),
			Status:      fmt.Sprint(row["status"]),
		}
		cov.EndpointID, _ = row["endpointId"].(string)
		cov.Reason, _ = row["reason"].(string)
		cov.Freshness, _ = row["freshness"].(string)
		cov.Sensitivity, _ = row["sensitivity"].(string)
		cov.ProviderRef, _ = row["providerRef"].(string)
		cov.HasValue = row["value"] != nil
		out.Parameters = append(out.Parameters, cov)
	}
	if raw, ok := doc["collection"].(map[string]any); ok {
		col := &fleetOpsCollection{
			State:        fmt.Sprint(raw["state"]),
			Digest:       fmt.Sprint(raw["digest"]),
			Requirements: []fleetOpsRequirement{},
			Entries:      []string{},
		}
		if reqs, ok := raw["requirements"].([]any); ok {
			for _, rraw := range reqs {
				req := rraw.(map[string]any)
				row := fleetOpsRequirement{
					ID:          fmt.Sprint(req["id"]),
					ParameterID: fmt.Sprint(req["parameterId"]),
					ProviderRef: fmt.Sprint(req["providerRef"]),
					Reason:      fmt.Sprint(req["reason"]),
				}
				row.EndpointID, _ = req["endpointId"].(string)
				if blocks, ok := req["blocks"].([]any); ok {
					for _, block := range blocks {
						row.Blocks = append(row.Blocks, fmt.Sprint(block))
					}
				}
				col.Requirements = append(col.Requirements, row)
			}
		}
		if entries, ok := raw["entries"].([]any); ok {
			for _, eraw := range entries {
				entry := eraw.(map[string]any)
				col.Entries = append(col.Entries, fmt.Sprint(entry["entryId"])+":"+fmt.Sprint(entry["status"]))
			}
		}
		out.Collection = col
	}
	return out
}

func fleetOpsProjectDigests(t *testing.T, doc map[string]any) fleetOpsDigests {
	t.Helper()
	out := fleetOpsDigests{
		ReleaseID:        mrReleaseID(t, doc),
		Plan:             planEntryIDs(t, doc),
		CollectionState:  supply.CollectionReady,
		PlanNeedsConfirm: doc["planNeedsConfirm"] == true,
	}
	out.PlanDigest, _ = doc["planDigest"].(string)
	out.SupplyLockDigest, _ = doc["supplyLockDigest"].(string)
	if collection, ok := doc["collection"].(map[string]any); ok {
		out.CollectionState, _ = collection["state"].(string)
		out.CollectionDigest, _ = collection["digest"].(string)
	}
	if probePlan, ok := doc["probePlan"].(map[string]any); ok {
		out.ProbePlanDigest, _ = probePlan["digest"].(string)
	}
	return out
}

func captureFleetOps(t *testing.T, srv *Server) fleetOpsGolden {
	t.Helper()
	golden := fleetOpsGolden{
		CapturedFrom: "O0 baseline captured 2026-11-19 against the product lab at 8a5f143 + C6b/C6c; " +
			"recaptured for the SR4 v2 floor (2026-12-16); deterministic ops-golden fixture; " +
			"stable projections only (timestamps, relative ages, and UUIDs masked). " +
			"Recapture only for an intended change.",
		ReleaseID:         fleetOpsReleaseID,
		FixtureHosts:      append([]string{}, fleetOpsHosts...),
		Fleet:             map[string]fleetOpsFleetRow{},
		FleetAfterConfirm: map[string]fleetOpsFleetRow{},
		History:           map[string]fleetOpsHistory{},
		HostParameters:    map[string]fleetOpsHostParameters{},
		Digests:           map[string]fleetOpsDigests{},
	}

	// The fixture is seeded by the caller; drive the activity jobs first.
	fleetOpsSetupJobs(t, srv)

	golden.Fleet = fleetOpsProjectFleet(t, getFleetOpsJSON(t, srv, "/api/rm/v1/fleet"))
	streamDoc := fleetOpsStreamFirstFrame(t, srv)
	streamFleet := fleetOpsProjectFleet(t, streamDoc)
	golden.FleetStreamMatchesFleet = reflect.DeepEqual(streamFleet, golden.Fleet)

	// Mixed batch: the pending host is confirmed; satisfied, missing,
	// ineligible, and collecting hosts are skipped with explicit reasons. The
	// repeat call is an `already-confirmed` skip (O1), never a silent re-queue.
	request := []string{fleetOpsHostPending, fleetOpsHostSatisfied, fleetOpsHostMissing, fleetOpsHostBlocked, fleetOpsHostCollecting}
	golden.Confirm.Request = request
	confirm := func() fleetOpsConfirmResponse {
		t.Helper()
		rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/fleet/confirm", map[string]any{"hostIds": request})
		if rr.Code != http.StatusOK {
			t.Fatalf("fleet confirm: code=%d body=%s", rr.Code, rr.Body.String())
		}
		var out fleetOpsConfirmResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("fleet confirm body: %v", err)
		}
		return out
	}
	golden.Confirm.First = confirm()
	golden.Confirm.Second = confirm()
	golden.FleetAfterConfirm = fleetOpsProjectFleet(t, getFleetOpsJSON(t, srv, "/api/rm/v1/fleet"))

	history := getFleetOpsJSON(t, srv, "/api/rm/v1/hosts/"+fleetOpsHostFailed+"/history")
	golden.History[fleetOpsHostFailed] = fleetOpsProjectHistory(t, history)

	golden.Parameters = fleetOpsProjectParameters(t, getFleetOpsJSON(t, srv, "/api/rm/v1/parameters"))
	hostParameters := getFleetOpsJSON(t, srv, "/api/rm/v1/hosts/"+fleetOpsHostCollecting+"/parameters")
	golden.HostParameters[fleetOpsHostCollecting] = fleetOpsProjectHostParameters(t, hostParameters)

	for _, hostID := range fleetOpsHosts {
		first := fleetOpsProjectDigests(t, dueDoc(t, srv, hostID))
		second := fleetOpsProjectDigests(t, dueDoc(t, srv, hostID))
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("%s /due digest drift between two calls:\n first %+v\nsecond %+v", hostID, first, second)
		}
		golden.Digests[hostID] = first
	}
	return golden
}

func readFleetOpsGolden(t *testing.T) (fleetOpsGolden, []byte) {
	t.Helper()
	raw, err := os.ReadFile(fleetOpsGoldenFile)
	if err != nil {
		t.Fatalf("read %s: %v", fleetOpsGoldenFile, err)
	}
	var golden fleetOpsGolden
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatalf("parse %s: %v", fleetOpsGoldenFile, err)
	}
	return golden, raw
}

// TestFleetOpsBaselineGoldens runs without a database. It proves the committed
// file covers every required state and is canonical JSON (no timestamps/ages).
func TestFleetOpsBaselineGoldens(t *testing.T) {
	golden, raw := readFleetOpsGolden(t)

	if golden.ReleaseID != fleetOpsReleaseID {
		t.Fatalf("golden releaseId = %q, want %q", golden.ReleaseID, fleetOpsReleaseID)
	}
	if !reflect.DeepEqual(golden.FixtureHosts, fleetOpsHosts) {
		t.Fatalf("golden fixture hosts = %v, want %v", golden.FixtureHosts, fleetOpsHosts)
	}
	required := map[string]bool{
		"satisfied": false, "partial": false, "missing": false,
		"pending-confirm": false, "queued": false, "installing": false,
		"failed": false, "ineligible": false, "collecting": false,
	}
	for hostID, row := range golden.Fleet {
		if _, ok := required[row.State]; ok {
			required[row.State] = true
		}
		if hostID == fleetOpsHostStale && !row.Stale {
			t.Fatalf("stale fixture host is not flagged stale")
		}
		if hostID == fleetOpsHostStuck && !row.JobStuck {
			t.Fatalf("stuck fixture host is not flagged jobStuck")
		}
	}
	for state, seen := range required {
		if !seen {
			t.Fatalf("golden does not cover fleet state %q", state)
		}
	}
	if !golden.FleetStreamMatchesFleet {
		t.Fatal("golden says the stream does not match /fleet")
	}
	if len(golden.Confirm.First.ConfirmedHosts) != 1 ||
		golden.Confirm.First.ConfirmedHosts[0] != fleetOpsHostPending {
		t.Fatalf("golden first confirm = %+v, want only the pending host", golden.Confirm.First)
	}
	if golden.Confirm.First.JobsQueued != 1 {
		t.Fatalf("golden first confirm jobsQueued = %d, want 1", golden.Confirm.First.JobsQueued)
	}
	// O1 makes every skip explicit. The first mixed batch skips the satisfied,
	// missing, blocked and collecting hosts with `no-plan`; the repeat call is
	// an `already-confirmed` skip, never a silent re-queue.
	firstSkips := map[string]string{}
	for _, skip := range golden.Confirm.First.Skipped {
		firstSkips[skip.HostID] = skip.Reason
	}
	for _, hostID := range []string{fleetOpsHostSatisfied, fleetOpsHostMissing, fleetOpsHostBlocked, fleetOpsHostCollecting} {
		if firstSkips[hostID] != "no-plan" {
			t.Fatalf("golden first confirm skip %s = %q, want no-plan (%+v)", hostID, firstSkips[hostID], golden.Confirm.First.Skipped)
		}
	}
	if len(golden.Confirm.Second.ConfirmedHosts) != 0 || golden.Confirm.Second.JobsQueued != 0 {
		t.Fatalf("golden second confirm = %+v, want no host re-queued", golden.Confirm.Second)
	}
	secondSkips := map[string]string{}
	for _, skip := range golden.Confirm.Second.Skipped {
		secondSkips[skip.HostID] = skip.Reason
	}
	if secondSkips[fleetOpsHostPending] != "already-confirmed" {
		t.Fatalf("golden second confirm pending skip = %q, want already-confirmed", secondSkips[fleetOpsHostPending])
	}
	if got := golden.FleetAfterConfirm[fleetOpsHostPending].State; got != "queued" {
		t.Fatalf("pending host after confirm = %q, want queued", got)
	}
	if got := golden.FleetAfterConfirm[fleetOpsHostPending].OpenActionKind; got != "plan.confirm" {
		t.Fatalf("pending host open action kind = %q, want plan.confirm", got)
	}
	if got := golden.FleetAfterConfirm[fleetOpsHostQueued].OpenActionStatus; got != "acknowledged" {
		t.Fatalf("queued host open action status = %q, want acknowledged", got)
	}
	if golden.Fleet[fleetOpsHostQueued].ActionStuck {
		t.Fatal("freshly acknowledged intent must not be actionStuck")
	}
	// O2: the nextaction-v1 projection (spec §5.2/§5.3). The codes, priorities
	// and attention sets are binding; the golden records the human reason too.
	nextActions := []struct {
		host      string
		code      string
		priority  int
		attention []string
	}{
		{fleetOpsHostFailed, string(nextaction.CodeReviewFailure), 90, []string{"failed", "policy", "unknown"}},
		{fleetOpsHostStale, string(nextaction.CodeInvestigateStale), 80, []string{"stale"}},
		{fleetOpsHostPartial, string(nextaction.CodeNone), 0, []string{"unknown"}},
		{fleetOpsHostBlocked, string(nextaction.CodeFixEligibility), 50, []string{"ineligible", "unknown"}},
		{fleetOpsHostCollecting, string(nextaction.CodeCollectInputs), 60, []string{"collecting", "unknown"}},
		{fleetOpsHostPending, string(nextaction.CodeConfirmPlan), 70, []string{"unknown"}},
		{fleetOpsHostQueued, string(nextaction.CodeWaitAgent), 20, []string{"openAction", "unknown"}},
		{fleetOpsHostInstalling, string(nextaction.CodeWaitAgent), 20, []string{"openAction", "unknown"}},
		{fleetOpsHostStuck, string(nextaction.CodeWaitAgent), 30, []string{"jobStuck", "progressStuck", "openAction", "unknown"}},
		{fleetOpsHostMissing, string(nextaction.CodeInvestigateStale), 80, nil},
		{fleetOpsHostSatisfied, string(nextaction.CodeNone), 0, []string{"unknown"}},
	}
	for _, want := range nextActions {
		row := golden.Fleet[want.host]
		if row.NextAction != want.code || row.NextActionPriority != want.priority {
			t.Fatalf("%s nextAction = (%q, %d), want (%q, %d)",
				want.host, row.NextAction, row.NextActionPriority, want.code, want.priority)
		}
		if !reflect.DeepEqual(row.AttentionReasons, want.attention) {
			t.Fatalf("%s attention = %v, want %v", want.host, row.AttentionReasons, want.attention)
		}
		if row.NextActionReason == "" {
			t.Fatalf("%s nextActionReason is empty", want.host)
		}
	}
	if got := golden.FleetAfterConfirm[fleetOpsHostPending]; got.NextAction != string(nextaction.CodeWaitAgent) ||
		!reflect.DeepEqual(got.AttentionReasons, []string{"openAction", "unknown"}) {
		t.Fatalf("confirmed pending host = (%q, %v), want wait-agent + openAction",
			got.NextAction, got.AttentionReasons)
	}
	if len(golden.History[fleetOpsHostFailed].InstallJobs) == 0 ||
		len(golden.History[fleetOpsHostFailed].OpsJobs) == 0 ||
		len(golden.History[fleetOpsHostFailed].Events) == 0 {
		t.Fatal("failed-host history golden is incomplete")
	}
	var sawCompletion bool
	for _, event := range golden.History[fleetOpsHostFailed].Events {
		if event.Action == "operator.action.complete" {
			sawCompletion = true
			if event.Payload["outcome"] != "failed" {
				t.Fatalf("failed-host operator completion outcome = %v, want failed", event.Payload["outcome"])
			}
		}
	}
	if !sawCompletion {
		t.Fatal("failed-host history golden is missing the operator.action.complete event")
	}
	if golden.Parameters.Revision == "" || golden.Parameters.Source == "" ||
		golden.Parameters.FloorVersion == "" {
		t.Fatalf("parameters identity is incomplete: %+v", golden.Parameters)
	}
	if golden.Digests[fleetOpsHostPartial].PlanDigest == "" ||
		golden.Digests[fleetOpsHostCollecting].ProbePlanDigest == "" {
		t.Fatal("digest golden is missing the plan/probe digests")
	}

	// Canonical form: the file must be deterministic JSON with no dynamic
	// fields (timestamps or relative ages). Re-marshalling is idempotent.
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("golden is not valid JSON: %v", err)
	}
	canonical, err := json.MarshalIndent(generic, "", "  ")
	if err != nil {
		t.Fatalf("canonicalize golden: %v", err)
	}
	var again any
	if err := json.Unmarshal(canonical, &again); err != nil {
		t.Fatalf("re-parse canonical golden: %v", err)
	}
	second, err := json.MarshalIndent(again, "", "  ")
	if err != nil || string(second) != string(canonical) {
		t.Fatalf("golden JSON is not canonical (err=%v)", err)
	}
	for _, dynamic := range []string{
		`"lastSeenAt"`, `"staleForSeconds"`, `"oldestJobAgeSeconds"`,
		`"updatedAt"`, `"createdAt"`, `"confirmedAt"`, `"observedAt"`,
		`"nextActionSince"`,
	} {
		if strings.Contains(string(raw), dynamic) {
			t.Fatalf("golden contains dynamic field %s; mask it in the projection", dynamic)
		}
	}

	// The spec must exist and carry the binding decisions. The spec is
	// private-only: the public tree skips this private guard instead of failing.
	spec, err := os.ReadFile("../../../../docs/superpowers/specs/2026-11-18-fleet-operations-contract.md")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("fleet operations spec is private-only; marker checks run in the private tree")
	}
	if err != nil {
		t.Fatalf("read fleet operations spec: %v", err)
	}
	for _, marker := range []string{"D1", "D10", "nextaction-v1", "polling-only", "retry-exhausted", "L0"} {
		if !strings.Contains(string(spec), marker) {
			t.Fatalf("fleet operations spec is missing %q", marker)
		}
	}
}

// TestFleetOpsBaselineCapture is the live anchor. It is skipped without a
// database; FLEET_OPS_GOLDEN_UPDATE=1 rewrites the golden for an intended
// change.
func TestFleetOpsBaselineCapture(t *testing.T) {
	srv := integrationServer(t)
	seedFleetOpsFixture(t, srv)
	got := captureFleetOps(t, srv)

	raw, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatalf("marshal capture: %v", err)
	}
	raw = append(raw, '\n')
	if os.Getenv("FLEET_OPS_GOLDEN_UPDATE") != "" {
		if err := os.WriteFile(fleetOpsGoldenFile, raw, 0o644); err != nil {
			t.Fatalf("write %s: %v", fleetOpsGoldenFile, err)
		}
		t.Logf("updated %s", fleetOpsGoldenFile)
		return
	}
	_, wantRaw := readFleetOpsGolden(t)
	if string(raw) != string(wantRaw) {
		t.Fatalf("fleet operations baseline drift; run FLEET_OPS_GOLDEN_UPDATE=1 and review the diff\n"+
			"got:\n%s\nwant:\n%s", raw, wantRaw)
	}
}
