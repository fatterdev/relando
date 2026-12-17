package main

// Fixture definition and direct-SQL seeding for the fleet-scale load harness.
//
// The harness is fixture-only: it writes deterministic, prefixed rows straight
// into the lab Postgres so a run does not depend on the publish API and is
// repeatable. Everything it owns is removed on exit (children before parents),
// and nothing outside the prefix/fixture ids is ever deleted.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// fixturePackID is the shared probe pack. It is deliberately not prefixed:
	// the Extension Gallery pin is fleet-wide, so every harness run pins the
	// same fixture pack at rev 1.
	fixturePackID  = "ext.load.probes"
	fixturePackRev = 1
	// fixtureReleaseID is the fixed id of the first fixture release (plan L2).
	// Additional releases (-releases N) use the following ids so every run owns
	// a deterministic, collision-free set.
	fixtureReleaseID = "1ab7e100-0000-4000-8000-00000000f001"
	// fixtureMaxReleases bounds -releases and fixes the deterministic release /
	// entry id set the harness owns: cleanup always removes every id up to this
	// bound, so a crashed or -keep run cannot leave a foreign release behind for
	// a later smaller run.
	fixtureMaxReleases = 8
	// fixtureEndpointID is the single SQL Server endpoint every fixture host
	// reports, so db.engine.version binds deterministically.
	fixtureEndpointID = "sql-main"

	hostTierDue = iota
	hostTierAligned
	hostTierLowAgent
)

// fixtureReleaseIDFor returns the deterministic id of the index-th fixture
// release (0-based, oldest first). Index 0 is fixtureReleaseID.
func fixtureReleaseIDFor(index int) string {
	return fmt.Sprintf("1ab7e100-0000-4000-8000-00000000f%03x", index+1)
}

// fixtureReleaseIDs returns every release id owned by one run (oldest first).
func fixtureReleaseIDs(releases int) []string {
	out := make([]string, 0, releases)
	for index := 0; index < releases; index++ {
		out = append(out, fixtureReleaseIDFor(index))
	}
	return out
}

// fixtureCohortJournalBase is the sql.shared journal value the multi-release
// fixture cohorts on: release k matches the hosts whose sql.shared is
// base+k. sql.shared is a vocabulary dim (an arbitrary label would be rejected
// by the matcher fail-closed) and no fixture entry uses it, so the cohort is
// inert for entry predicates. The single-release fixture keeps the recorded 52.
const fixtureCohortJournalBase = 52

func fixtureProviderRef() string {
	return fmt.Sprintf("%s@%d", fixturePackID, fixturePackRev)
}

// fixturePackContentHash is the content-addressed asset hash for the fixture
// pack. Observations must echo it or the provider filter ignores them.
func fixturePackContentHash() string {
	sum := sha256.Sum256([]byte("relando fleetload probe pack fixture v1"))
	return hex.EncodeToString(sum[:])
}

// fixtureBaseEntryIDs returns the prefixed entry ids of the first (oldest)
// fixture release.
func fixtureBaseEntryIDs(prefix string) []string {
	return []string{
		prefix + ".app.counter",
		prefix + ".app.line",
		prefix + ".db.engine",
		prefix + ".os.build",
		prefix + ".never",
		prefix + ".agent.floor",
	}
}

// fixtureCohortEntryIDs returns the entries owned by the index-th additional
// release (1-based): one due step and one agent-floor fence, disjoint from every
// other release's set.
func fixtureCohortEntryIDs(prefix string, index int) []string {
	return []string{
		fmt.Sprintf("%s.r%d.os.build", prefix, index),
		fmt.Sprintf("%s.r%d.agent.floor", prefix, index),
	}
}

// fixtureEntryIDs returns the prefixed catalog entry ids owned by one run.
func fixtureEntryIDs(prefix string, releases int) []string {
	ids := fixtureBaseEntryIDs(prefix)
	for index := 1; index < releases; index++ {
		ids = append(ids, fixtureCohortEntryIDs(prefix, index)...)
	}
	return ids
}

// hostID formats a fixture host id, e.g. lt-0001.
func hostID(prefix string, index int) string {
	return fmt.Sprintf("%s-%04d", prefix, index)
}

// hostIDPattern is the LIKE pattern for every host owned by the prefix.
func hostIDPattern(prefix string) string {
	return prefix + "-%"
}

// buildProvides renders the pack provides index with the exact
// store.ProbeDecl field names the Engine reads at /due.
func buildProvides() store.PackProvides {
	const host = "host"
	return store.PackProvides{
		Handlers:  []store.HandlerDecl{},
		Ops:       []store.OpDecl{},
		Executors: []store.ExecutorDecl{},
		Probes: []store.ProbeDecl{
			{Parameter: "app.config.counter", Kind: packmanifest.ProbeKindFileRead, Capabilities: []string{"fs_read"}, Placement: host},
			{Parameter: "app.version.line", Kind: packmanifest.ProbeKindFileRead, Capabilities: []string{"fs_read"}, Placement: host},
			{Parameter: "os.build", Kind: packmanifest.ProbeKindWMIQuery, Capabilities: []string{"os_read"}, Platforms: []string{"windows"}, Placement: host},
			{Parameter: "os.hostname", Kind: packmanifest.ProbeKindWMIQuery, Capabilities: []string{"os_read"}, Platforms: []string{"windows"}, Placement: host},
			{Parameter: "app.registry.build", Kind: packmanifest.ProbeKindRegistryRead, Capabilities: []string{"os_read"}, Platforms: []string{"windows"}, Placement: host},
			{Parameter: "db.engine.version", Kind: packmanifest.ProbeKindSQLQuery, EndpointKind: "sqlserver", Capabilities: []string{"store_read"}, Placement: host},
		},
	}
}

// buildManifest renders a plausible relando.ext/v2 probe manifest for the
// gallery index. Reads only depend on provides_json; the manifest is kept
// faithful so the fixture does not look synthetic in the Portal.
func buildManifest() (json.RawMessage, error) {
	doc := map[string]any{
		"id":           fixturePackID,
		"rev":          fixturePackRev,
		"apiVersion":   "relando.ext/v2",
		"kind":         "probe",
		"capabilities": []string{"fs_read", "os_read", "store_read"},
		// The provides contracts pin each probe's (id, schemaVersion); the
		// admission projection keys a provider edge by that version, and a
		// probe declaration carries none of its own (C5 M4).
		"parameters": map[string]any{
			"provides": []map[string]any{
				{"id": "app.config.counter", "schemaVersion": 2},
				{"id": "app.version.line", "schemaVersion": 2},
				{"id": "os.build", "schemaVersion": 2},
				{"id": "os.hostname", "schemaVersion": 2},
				{"id": "app.registry.build", "schemaVersion": 2},
				{"id": "db.engine.version", "schemaVersion": 2},
			},
		},
		"probes": []map[string]any{
			{
				"parameter": "app.config.counter", "kind": "file_read",
				"path":         `C:\ProgramData\relando\load\counter.json`,
				"output":       map[string]any{"selector": "json", "pointer": "/counter", "type": "integer"},
				"capabilities": []string{"fs_read"}, "placement": "host",
			},
			{
				"parameter": "app.version.line", "kind": "file_read",
				"path":         `C:\ProgramData\relando\load\app.version`,
				"output":       map[string]any{"selector": "version", "type": "version"},
				"capabilities": []string{"fs_read"}, "placement": "host",
			},
			{
				"parameter": "os.build", "kind": "wmi_query",
				"namespace":    `root\cimv2`,
				"query":        "SELECT Version FROM Win32_OperatingSystem",
				"output":       map[string]any{"column": 0, "type": "string"},
				"capabilities": []string{"os_read"}, "platforms": []string{"windows"}, "placement": "host",
			},
			{
				"parameter": "os.hostname", "kind": "wmi_query",
				"namespace":    `root\cimv2`,
				"query":        "SELECT Name FROM Win32_ComputerSystem",
				"output":       map[string]any{"column": 0, "type": "string"},
				"capabilities": []string{"os_read"}, "platforms": []string{"windows"}, "placement": "host",
			},
			{
				"parameter": "app.registry.build", "kind": "registry_read",
				"hive":         "HKLM",
				"key":          `SOFTWARE\Microsoft\Windows NT\CurrentVersion`,
				"value":        "CurrentBuild",
				"output":       map[string]any{"selector": "text", "type": "string"},
				"capabilities": []string{"os_read"}, "platforms": []string{"windows"}, "placement": "host",
			},
			{
				"parameter": "db.engine.version", "kind": "sql_query",
				"endpointKind": "sqlserver",
				"query":        "SELECT SERVERPROPERTY('ProductVersion')",
				"output":       map[string]any{"column": 0, "type": "version"},
				"capabilities": []string{"store_read"}, "placement": "host",
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("fixture manifest: %w", err)
	}
	return raw, nil
}

// catalogFixture is one seeded rm.catalog_entry row.
type catalogFixture struct {
	EntryID     string
	Family      string
	WhenDoc     json.RawMessage
	RequiresDoc json.RawMessage
	AdvancesDoc json.RawMessage
	OfferMode   string
	StartMode   string
	Priority    int
	ExecutorID  string
	ExecutorRev int
	ParamsDoc   json.RawMessage
	PublishedBy string
	Ownership   string
}

// buildCatalogFixtures renders the fixture entries. Release 0 owns the six
// baseline entries (four due steps, one already-false pruning predicate, one
// agent-floor fence); every additional release owns a disjoint two-entry set
// (one due step, one agent-floor fence) so cross-release leakage is observable.
func buildCatalogFixtures(prefix string, releases int) []catalogFixture {
	when := func(dim, op string, value any) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"all": []map[string]any{{"dim": dim, "op": op, "value": value}}})
		if err != nil {
			panic("fleetload fixture predicate: " + err.Error())
		}
		return raw
	}
	advances := func(kv map[string]any) json.RawMessage {
		raw, err := json.Marshal(kv)
		if err != nil {
			panic("fleetload fixture advances: " + err.Error())
		}
		return raw
	}
	const (
		whenRequired = "when_required"
		unattended   = "unattended"
		executorID   = "exec.statement_batch"
		executorRev  = 1
	)
	params := func(note string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"note": note})
		if err != nil {
			panic("fleetload fixture params: " + err.Error())
		}
		return raw
	}
	base := catalogFixture{
		OfferMode:   whenRequired,
		StartMode:   unattended,
		ExecutorID:  executorID,
		ExecutorRev: executorRev,
		PublishedBy: "fleetload",
		Ownership:   "loadtest",
	}
	entry := func(entryID, family string, whenDoc, requiresDoc, advancesDoc json.RawMessage, priority int, note string) catalogFixture {
		f := base
		f.EntryID = entryID
		f.Family = family
		f.WhenDoc = whenDoc
		f.RequiresDoc = requiresDoc
		f.AdvancesDoc = advancesDoc
		f.Priority = priority
		f.ParamsDoc = params(note)
		return f
	}
	out := []catalogFixture{
		entry(prefix+".app.counter", "app", when("app.config.counter", "lt", 7), json.RawMessage(`{}`),
			advances(map[string]any{"app.config.counter": 7}), 20, "load fixture: host counter step"),
		entry(prefix+".app.line", "app", when("app.version.line", "lt", "7.7"), json.RawMessage(`{}`),
			advances(map[string]any{"app.version.line": "7.7"}), 21, "load fixture: application version line"),
		entry(prefix+".db.engine", "sql", when("db.engine.version", "lt", "16.0"), json.RawMessage(`{}`),
			advances(map[string]any{"db.engine.version": "16.0.4305.5"}), 22, "load fixture: endpoint-scoped engine step"),
		entry(prefix+".os.build", "os", when("os.build", "lt", "10.0.22631"), json.RawMessage(`{}`),
			advances(map[string]any{"os.build": "10.0.22631"}), 23, "load fixture: operating system build step"),
		entry(prefix+".never", "app", when("net.shared", "lt", 0), json.RawMessage(`{}`),
			json.RawMessage(`{}`), 24, "load fixture: predicate already false (pruning path)"),
		// The fence is true exactly where its requires clause is false, so
		// below-floor hosts surface the ineligible reason while hosts at or
		// above the floor are pruned and never receive a no-op plan step.
		entry(prefix+".agent.floor", "agent", when("agent", "lt", "8.73"),
			when("agent", "gte", "8.73"), json.RawMessage(`{}`), 30,
			"load fixture: legacy agent floor fence"),
	}
	for index := 1; index < releases; index++ {
		ids := fixtureCohortEntryIDs(prefix, index)
		out = append(out,
			entry(ids[0], "os", when("os.build", "lt", "10.0.22631"), json.RawMessage(`{}`),
				advances(map[string]any{"os.build": "10.0.22631"}), 40+index*10,
				fmt.Sprintf("load fixture: release %d operating system build step", index+1)),
			entry(ids[1], "agent", when("agent", "lt", "8.73"),
				when("agent", "gte", "8.73"), json.RawMessage(`{}`), 50+index*10,
				fmt.Sprintf("load fixture: release %d legacy agent floor fence", index+1)),
		)
	}
	return out
}

// fixtureStateDoc is the host ObservedState shape the Engine reads.
type fixtureStateDoc struct {
	ReportedAt        string                  `json:"reportedAt"`
	Dimensions        map[string]any          `json:"dimensions"`
	Platform          string                  `json:"platform"`
	ProbeAPI          int                     `json:"probeApi"`
	VocabularyVersion string                  `json:"vocabularyVersion"`
	KnownParameters   *supply.KnownParameters `json:"knownParameters,omitempty"`
	Endpoints         []stateEndpoint         `json:"endpoints"`
	DatabaseIdentity  string                  `json:"databaseIdentity"`
	ProductsInstalled []string                `json:"productsInstalled"`
}

type stateEndpoint struct {
	EndpointID string `json:"endpointId"`
	Kind       string `json:"kind"`
	Address    string `json:"address"`
}

// fixtureObservation is one seeded rm.parameter_observation row.
type fixtureObservation struct {
	ParameterID         string
	EndpointID          string
	SchemaVersion       int
	ValueJSON           json.RawMessage
	Status              string
	ObservedAt          time.Time
	ProviderRef         string
	ProviderVersion     string
	ProviderContentHash string
	ErrorCode           string
}

// fixtureApplied is one seeded rm.host_journal applied row.
type fixtureApplied struct {
	EntryID   string
	Rev       int
	AppliedAt time.Time
}

// fixtureHost is one seeded host with its observations and journal rows. Tier
// is the deterministic host class (due / aligned / below the agent floor) the
// warm-up uses to assert per-tier /due invariants.
type fixtureHost struct {
	HostID       string
	DisplayName  string
	LastSeenAt   time.Time
	Tier         int
	StateDoc     json.RawMessage
	Observations []fixtureObservation
	Applied      []fixtureApplied
}

// releaseIDsOf returns the fixture release ids for the report.
func releaseIDsOf(set fixtureSet) []string {
	out := make([]string, 0, len(set.Releases))
	for _, release := range set.Releases {
		out = append(out, release.ID)
	}
	return out
}

// fixtureSet is the complete deterministic fixture for one run.
type fixtureSet struct {
	Prefix          string
	Hosts           []fixtureHost
	Entries         []catalogFixture
	Releases        []fixtureRelease
	PackID          string
	PackRev         int
	PackContentHash string
	ManifestJSON    json.RawMessage
	ManifestHash    string
	ProvidesJSON    json.RawMessage
	Observations    int
	JournalRows     int
	DueHosts        int
	AlignedHosts    int
	LowAgentHosts   int
}

// fixtureRelease is one seeded open release.
type fixtureRelease struct {
	ID         string
	Label      string
	Policy     json.RawMessage
	EntryIDs   []string
	Predicates []json.RawMessage
}

// hostTier classifies one 1-based host index: 75% due, 20% aligned, 5% below
// the agent floor.
func hostTier(index int) int {
	switch rem := index % 100; {
	case rem < 75:
		return hostTierDue
	case rem < 95:
		return hostTierAligned
	default:
		return hostTierLowAgent
	}
}

func agentVersion(tier int) string {
	if tier == hostTierLowAgent {
		return "8.60"
	}
	return "8.73"
}

func counterValue(tier int) int {
	if tier == hostTierDue {
		return 6
	}
	return 7
}

func appLineValue(tier int) string {
	if tier == hostTierDue {
		return "7.6"
	}
	return "7.7"
}

func dbEngineValue(tier int) string {
	if tier == hostTierDue {
		return "15.0.2000.5"
	}
	return "16.0.4305.5"
}

func osBuildValue(tier int) string {
	if tier == hostTierDue {
		return "10.0.19045"
	}
	return "10.0.22631"
}

func registryBuildValue(tier int) string {
	if tier == hostTierDue {
		return "19045"
	}
	return "22631"
}

// buildStateDoc renders the deterministic host state document. When more than
// one release is seeded, the host's sql.shared journal carries its cohort
// (base+k), which the release predicates select on; the single-release fixture
// keeps the recorded 52 and stays byte-compatible with the baseline.
func buildStateDoc(id string, tier, cohort, releases int, now time.Time, known supply.KnownParameters) (json.RawMessage, error) {
	journal := fixtureCohortJournalBase
	if releases > 1 {
		journal += cohort
	}
	dims := map[string]any{
		"agent":      agentVersion(tier),
		"net.shared": 7.7,
		"sql.shared": journal,
		// The legacy Windows dimension is fixed by the plan; the observed
		// os.build parameter below carries the per-host build.
		"windowsVersion": "10.0.22631",
	}
	doc := fixtureStateDoc{
		ReportedAt:        now.UTC().Format(time.RFC3339),
		Dimensions:        dims,
		Platform:          "windows",
		ProbeAPI:          supply.ProbeAPI,
		VocabularyVersion: matcher.VocabularyVersion,
		KnownParameters:   &known,
		Endpoints: []stateEndpoint{
			{EndpointID: fixtureEndpointID, Kind: "sqlserver", Address: "sql-main.lab"},
		},
		DatabaseIdentity:  "load-db-" + id,
		ProductsInstalled: []string{"load.app", "load.agent"},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("host %s state: %w", id, err)
	}
	return raw, nil
}

// buildFixtureSet renders the whole fixture deterministically from the prefix,
// host count, release count and seed time. It performs no I/O, so the fixture
// shape is unit tested without Postgres.
func buildFixtureSet(prefix string, hosts, releases int, now time.Time) (fixtureSet, error) {
	if hosts <= 0 {
		return fixtureSet{}, fmt.Errorf("fixture hosts must be > 0")
	}
	if releases <= 0 || releases > fixtureMaxReleases {
		return fixtureSet{}, fmt.Errorf("fixture releases must be between 1 and %d (got %d)", fixtureMaxReleases, releases)
	}
	provides := buildProvides()
	providesJSON, err := json.Marshal(provides)
	if err != nil {
		return fixtureSet{}, fmt.Errorf("fixture provides: %w", err)
	}
	manifestJSON, err := buildManifest()
	if err != nil {
		return fixtureSet{}, err
	}
	manifestHash := sha256.Sum256(manifestJSON)
	releasePolicy, err := json.Marshal(map[string]any{"canaryPercent": 100})
	if err != nil {
		return fixtureSet{}, fmt.Errorf("fixture release policy: %w", err)
	}
	catalog, err := paramcatalog.Load()
	if err != nil {
		return fixtureSet{}, fmt.Errorf("fixture catalog: %w", err)
	}
	known := supply.KnownParametersFromCatalog(catalog)
	set := fixtureSet{
		Prefix:          prefix,
		Entries:         buildCatalogFixtures(prefix, releases),
		PackID:          fixturePackID,
		PackRev:         fixturePackRev,
		PackContentHash: fixturePackContentHash(),
		ManifestJSON:    manifestJSON,
		ManifestHash:    hex.EncodeToString(manifestHash[:]),
		ProvidesJSON:    providesJSON,
	}
	for index := 0; index < releases; index++ {
		entryIDs := fixtureBaseEntryIDs(prefix)
		label := fmt.Sprintf("%s-fleet-load", prefix)
		if releases > 1 {
			label = fmt.Sprintf("%s-fleet-load-%d", prefix, index+1)
		}
		rel := fixtureRelease{
			ID:       fixtureReleaseIDFor(index),
			Label:    label,
			Policy:   releasePolicy,
			EntryIDs: entryIDs,
		}
		if index > 0 {
			rel.EntryIDs = fixtureCohortEntryIDs(prefix, index)
		}
		if releases > 1 {
			predicate, err := json.Marshal(map[string]any{
				"all": []map[string]any{{"dim": "sql.shared", "op": "eq", "value": fixtureCohortJournalBase + index}},
			})
			if err != nil {
				return fixtureSet{}, fmt.Errorf("fixture release predicate: %w", err)
			}
			rel.Predicates = []json.RawMessage{predicate}
		}
		set.Releases = append(set.Releases, rel)
	}
	providerRef := fixtureProviderRef()
	for i := 1; i <= hosts; i++ {
		id := hostID(prefix, i)
		tier := hostTier(i)
		stateDoc, err := buildStateDoc(id, tier, (i-1)%releases, releases, now, known)
		if err != nil {
			return fixtureSet{}, err
		}
		host := fixtureHost{
			HostID:      id,
			DisplayName: "Load Host " + id[len(prefix)+1:],
			LastSeenAt:  now,
			Tier:        tier,
			StateDoc:    stateDoc,
		}
		switch tier {
		case hostTierDue:
			set.DueHosts++
		case hostTierAligned:
			set.AlignedHosts++
		default:
			set.LowAgentHosts++
		}

		// 10% of the fleet reports app.config.counter stale (freshness 5m);
		// 2% reports a probe error. The split is disjoint and deterministic.
		counterAt := now
		counterStatus := supply.StatusOK
		counterValueJSON := json.RawMessage(fmt.Sprintf("%d", counterValue(tier)))
		counterError := ""
		if i%10 == 0 {
			counterAt = now.Add(-2 * time.Hour)
		}
		if i%50 == 1 {
			counterStatus = supply.StatusError
			counterValueJSON = nil
			counterError = "probe-failed"
		}
		host.Observations = []fixtureObservation{
			{
				ParameterID: "app.config.counter", SchemaVersion: 2, ValueJSON: counterValueJSON,
				Status: counterStatus, ObservedAt: counterAt, ProviderRef: providerRef,
				ProviderVersion: "1", ProviderContentHash: set.PackContentHash, ErrorCode: counterError,
			},
			{
				ParameterID: "app.version.line", SchemaVersion: 2,
				ValueJSON: json.RawMessage(fmt.Sprintf("%q", appLineValue(tier))),
				Status:    supply.StatusOK, ObservedAt: now, ProviderRef: providerRef,
				ProviderVersion: "1", ProviderContentHash: set.PackContentHash,
			},
			{
				ParameterID: "os.build", SchemaVersion: 2,
				ValueJSON: json.RawMessage(fmt.Sprintf("%q", osBuildValue(tier))),
				Status:    supply.StatusOK, ObservedAt: now, ProviderRef: providerRef,
				ProviderVersion: "1", ProviderContentHash: set.PackContentHash,
			},
			{
				ParameterID: "os.hostname", SchemaVersion: 2,
				ValueJSON: json.RawMessage(fmt.Sprintf("%q", id)),
				Status:    supply.StatusOK, ObservedAt: now, ProviderRef: providerRef,
				ProviderVersion: "1", ProviderContentHash: set.PackContentHash,
			},
			{
				ParameterID: "app.registry.build", SchemaVersion: 2,
				ValueJSON: json.RawMessage(fmt.Sprintf("%q", registryBuildValue(tier))),
				Status:    supply.StatusOK, ObservedAt: now, ProviderRef: providerRef,
				ProviderVersion: "1", ProviderContentHash: set.PackContentHash,
			},
			{
				ParameterID: "db.engine.version", EndpointID: fixtureEndpointID, SchemaVersion: 2,
				ValueJSON: json.RawMessage(fmt.Sprintf("%q", dbEngineValue(tier))),
				Status:    supply.StatusOK, ObservedAt: now, ProviderRef: providerRef,
				ProviderVersion: "1", ProviderContentHash: set.PackContentHash,
			},
		}
		// 30% of the fleet already applied the app line step: ListAppliedEntriesByHost
		// and the release wave pool get real work.
		if i%10 < 3 {
			host.Applied = []fixtureApplied{{
				EntryID:   prefix + ".app.line",
				Rev:       0,
				AppliedAt: now.Add(-30 * time.Minute),
			}}
		}
		set.Observations += len(host.Observations)
		set.JournalRows += len(host.Applied)
		set.Hosts = append(set.Hosts, host)
	}
	return set, nil
}

// execer is the shared subset of pgx.Tx and pgxpool.Pool used by fixture SQL.
type execer interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// deleteFixtureRows removes every row owned by one run. Children are deleted
// before parents; only prefixed hosts/entries, the fixture release ids, the
// fixture requirements and the fixture pack id are touched.
func deleteFixtureRows(ctx context.Context, db execer, prefix string, releaseIDs []string, packID string, entryIDs []string) error {
	// The standalone release predicates are requirement rows referenced by the
	// fixture releases; collect them before the join rows are removed so only
	// the fixture's own requirements are deleted (the FK is restrictive).
	rows, err := db.Query(ctx, `
		SELECT requirement_id FROM rm.release_requires
		WHERE release_id = ANY($1::uuid[]) AND requirement_id IS NOT NULL`, releaseIDs)
	if err != nil {
		return fmt.Errorf("read fixture requirement ids: %w", err)
	}
	var requirementIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return fmt.Errorf("scan fixture requirement id: %w", err)
		}
		requirementIDs = append(requirementIDs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read fixture requirement ids: %w", err)
	}

	steps := []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM rm.host_journal WHERE host_id LIKE $1`, []any{hostIDPattern(prefix)}},
		{`DELETE FROM rm.install_job WHERE host_id LIKE $1`, []any{hostIDPattern(prefix)}},
		{`DELETE FROM rm.ops_job WHERE host_id LIKE $1`, []any{hostIDPattern(prefix)}},
		{`DELETE FROM rm.host WHERE host_id LIKE $1`, []any{hostIDPattern(prefix)}},
		{`DELETE FROM rm.release_requires WHERE release_id = ANY($1::uuid[])`, []any{releaseIDs}},
		{`DELETE FROM rm.release WHERE release_id = ANY($1::uuid[])`, []any{releaseIDs}},
		{`DELETE FROM rm.requirement WHERE requirement_id = ANY($1::uuid[])`, []any{requirementIDs}},
		{`DELETE FROM rm.extension_pin WHERE pack_id = $1`, []any{packID}},
		{`DELETE FROM rm.provider_admission WHERE pack_id = $1`, []any{packID}},
		{`DELETE FROM rm.extension_manifest WHERE pack_id = $1`, []any{packID}},
		{`DELETE FROM rm.executor_asset WHERE executor_id = $1`, []any{packID}},
		{`DELETE FROM rm.catalog_entry WHERE entry_id = ANY($1::text[])`, []any{entryIDs}},
	}
	for _, step := range steps {
		if _, err := db.Exec(ctx, step.sql, step.args...); err != nil {
			return fmt.Errorf("delete fixture rows (%s): %w", step.sql, err)
		}
	}
	return nil
}

// seedProviderAdmissions admits the fixture pack's read-class provider edges.
// The load fixture is a control-plane fixture: without these rows the C5/M4
// observation filter ignores its probe observations and the due-tier plan is
// empty. The contract digests are the floor's; no new trust path is involved.
func seedProviderAdmissions(ctx context.Context, tx pgx.Tx, set fixtureSet) error {
	catalog, err := paramcatalog.Load()
	if err != nil {
		return fmt.Errorf("fixture admissions: %w", err)
	}
	edges := []struct {
		parameter    string
		capabilities []string
	}{
		{"app.config.counter", []string{"fs_read"}},
		{"app.version.line", []string{"fs_read"}},
		{"os.build", []string{"os_read"}},
		{"os.hostname", []string{"os_read"}},
		{"app.registry.build", []string{"os_read"}},
		{"db.engine.version", []string{"store_read"}},
	}
	for _, edge := range edges {
		contract, ok := catalog.Lookup(edge.parameter)
		if !ok {
			return fmt.Errorf("fixture admissions: parameter %s is not in the floor catalog", edge.parameter)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.provider_admission (
				parameter_id, schema_version, pack_id, rev, state, contract_digest,
				capabilities, risk_class, proposed_by, decision_by, decided_at
			) VALUES ($1,$2,$3,$4,'admitted',$5,$6,'low','system:fleetload','system:fleetload',now())
			ON CONFLICT (parameter_id, schema_version, pack_id, rev) DO NOTHING`,
			edge.parameter, contract.SchemaVersion, set.PackID, set.PackRev,
			paramcatalog.ContractDigest(contract), edge.capabilities); err != nil {
			return fmt.Errorf("seed provider admission %s: %w", edge.parameter, err)
		}
	}
	return nil
}

// seedFixtures writes the fixture inside one transaction. It first removes any
// leftover rows from a previous run with the same prefix, which makes the seed
// idempotent.
func seedFixtures(ctx context.Context, pool *pgxpool.Pool, set fixtureSet) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin seed transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The harness owns every deterministic fixture id up to the fixed bound, not
	// only the ones this run seeds: a crashed or -keep R=3 run must not leave
	// f002/f003 (or their entries) behind for a later -releases 1 run.
	if err := deleteFixtureRows(ctx, tx, set.Prefix,
		fixtureReleaseIDs(fixtureMaxReleases), set.PackID,
		fixtureEntryIDs(set.Prefix, fixtureMaxReleases)); err != nil {
		return err
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.executor_asset (executor_id, rev, content_hash, format, params_schema)
		VALUES ($1,$2,$3,'archive','{}')`, set.PackID, set.PackRev, set.PackContentHash); err != nil {
		return fmt.Errorf("seed pack asset: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.extension_manifest (pack_id, rev, manifest_hash, manifest_json, provides_json)
		VALUES ($1,$2,$3,$4,$5)`, set.PackID, set.PackRev, set.ManifestHash, set.ManifestJSON, set.ProvidesJSON); err != nil {
		return fmt.Errorf("seed pack manifest: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO rm.extension_pin (pack_id, pinned_rev, enabled, updated_by)
		VALUES ($1,$2,true,'fleetload')`, set.PackID, set.PackRev); err != nil {
		return fmt.Errorf("seed pack pin: %w", err)
	}
	// C5/M4: the fixture probe pack's provider edges must be admitted, or the
	// observation ingress ignores them and every probe-dependent entry is
	// ineligible (the load fixture is a control-plane fixture, not an
	// admission exercise). The contract digests come from the embedded floor.
	if err := seedProviderAdmissions(ctx, tx, set); err != nil {
		return err
	}

	for _, entry := range set.Entries {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.catalog_entry
			  (entry_id, rev, family, when_doc, requires_doc, advances_doc, offer_mode, start_mode,
			   priority, executor, executor_rev, params_doc, published_by, ownership)
			VALUES ($1,0,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
			entry.EntryID, entry.Family, entry.WhenDoc, entry.RequiresDoc, entry.AdvancesDoc,
			entry.OfferMode, entry.StartMode, entry.Priority, entry.ExecutorID, entry.ExecutorRev,
			entry.ParamsDoc, entry.PublishedBy, entry.Ownership); err != nil {
			return fmt.Errorf("seed catalog entry %s: %w", entry.EntryID, err)
		}
	}

	for _, release := range set.Releases {
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.release (release_id, label, policy_doc, requirement_schema_version, created_by)
			VALUES ($1::uuid,$2,$3,$4,'fleetload')`,
			release.ID, release.Label, release.Policy, matcher.PredicateSchemaVersion); err != nil {
			return fmt.Errorf("seed release %s: %w", release.ID, err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO rm.release_requires (release_id, kind, entry_id, entry_rev)
			SELECT $1::uuid, 'entry', e, 0 FROM unnest($2::text[]) AS e`, release.ID, release.EntryIDs); err != nil {
			return fmt.Errorf("seed release %s entries: %w", release.ID, err)
		}
		for _, predicate := range release.Predicates {
			var requirementID string
			if err := tx.QueryRow(ctx, `
				INSERT INTO rm.requirement (requirement_id, predicate_doc, schema_version)
				VALUES (gen_random_uuid(), $1, $2) RETURNING requirement_id`,
				predicate, matcher.PredicateSchemaVersion).Scan(&requirementID); err != nil {
				return fmt.Errorf("seed release %s predicate: %w", release.ID, err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO rm.release_requires (release_id, kind, requirement_id)
				VALUES ($1::uuid, 'requirement', $2::uuid)`, release.ID, requirementID); err != nil {
				return fmt.Errorf("seed release %s predicate requirement: %w", release.ID, err)
			}
		}
	}

	hostRows := make([][]any, 0, len(set.Hosts))
	obsRows := make([][]any, 0, set.Observations)
	journalRows := make([][]any, 0, set.JournalRows)
	for _, host := range set.Hosts {
		hostRows = append(hostRows, []any{host.HostID, host.DisplayName, host.LastSeenAt, host.StateDoc})
		for _, obs := range host.Observations {
			obsRows = append(obsRows, []any{
				host.HostID, obs.EndpointID, obs.ParameterID, obs.SchemaVersion, obs.ValueJSON,
				obs.Status, obs.ObservedAt, obs.ProviderRef, obs.ProviderVersion,
				obs.ProviderContentHash, nullIfEmpty(obs.ErrorCode),
			})
		}
		for _, applied := range host.Applied {
			journalRows = append(journalRows, []any{
				host.HostID, applied.EntryID, applied.Rev, "applied", applied.AppliedAt, "fleetload",
			})
		}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"rm", "host"},
		[]string{"host_id", "display_name", "last_seen_at", "state_doc"},
		pgx.CopyFromRows(hostRows)); err != nil {
		return fmt.Errorf("seed hosts: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"rm", "parameter_observation"},
		[]string{"host_id", "endpoint_id", "parameter_id", "schema_version", "value_json", "status",
			"observed_at", "provider_ref", "provider_version", "provider_content_hash", "error_code"},
		pgx.CopyFromRows(obsRows)); err != nil {
		return fmt.Errorf("seed observations: %w", err)
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"rm", "host_journal"},
		[]string{"host_id", "entry_id", "rev", "status", "applied_at", "source"},
		pgx.CopyFromRows(journalRows)); err != nil {
		return fmt.Errorf("seed journal: %w", err)
	}
	return tx.Commit(ctx)
}

// controlPlaneCounts is the lab state that shapes every /due evaluation. Fleet
// evaluation scans the whole rm.host table and every open release, so a dirty
// lab must be visible in the evidence, not silently mixed in. Fixture rows are
// identified by the exact fixture release id, the exact fixture entry ids and
// the host prefix.
type controlPlaneCounts struct {
	TotalHosts      int
	ForeignHosts    int
	CatalogEntries  int
	ForeignEntries  int
	OpenReleases    int
	ForeignReleases int
}

// countControlPlane reads the fleet/catalog/release cardinality after seeding.
func countControlPlane(ctx context.Context, pool *pgxpool.Pool, prefix string) (controlPlaneCounts, error) {
	var c controlPlaneCounts
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM rm.host`).Scan(&c.TotalHosts); err != nil {
		return c, fmt.Errorf("count hosts: %w", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM rm.host WHERE host_id NOT LIKE $1`,
		hostIDPattern(prefix)).Scan(&c.ForeignHosts); err != nil {
		return c, fmt.Errorf("count non-prefixed hosts: %w", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM rm.catalog_entry WHERE is_disabled = false`).
		Scan(&c.CatalogEntries); err != nil {
		return c, fmt.Errorf("count catalog entries: %w", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM rm.catalog_entry
		WHERE is_disabled = false AND entry_id <> ALL($1::text[])`,
		fixtureEntryIDs(prefix, fixtureMaxReleases)).Scan(&c.ForeignEntries); err != nil {
		return c, fmt.Errorf("count non-fixture catalog entries: %w", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM rm.release WHERE closed_at IS NULL`).
		Scan(&c.OpenReleases); err != nil {
		return c, fmt.Errorf("count open releases: %w", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM rm.release
		WHERE closed_at IS NULL AND release_id <> ALL($1::uuid[])`,
		fixtureReleaseIDs(fixtureMaxReleases)).Scan(&c.ForeignReleases); err != nil {
		return c, fmt.Errorf("count non-fixture open releases: %w", err)
	}
	return c, nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
