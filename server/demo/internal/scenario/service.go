package scenario

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/demo/internal/engine"
)

const (
	entryID      = "sqlserver.baseline"
	parameterID  = "db.engine.version"
	endpointID   = "sql-main"
	providerRef  = packID + "@1"
	releaseLabel = "db-baseline"
)

// Service owns the demo setup and the single active cycle.
type Service struct {
	Engine *engine.Client

	mu       sync.Mutex
	cycle    *Cycle
	seq      int
	baseRev  int
	artifact engine.Artifact
	known    engine.KnownParameters
	ready    bool
	setupErr string
	started  time.Time
}

// New returns a service for one Engine.
func New(client *engine.Client) *Service {
	return &Service{Engine: client, started: time.Now().UTC()}
}

// Ready reports whether the one-time pack/artifact setup completed.
func (s *Service) Ready() (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ready, s.setupErr
}

// RunSetup prepares the pack, artifact and known-parameter set. It retries the
// Engine until ctx ends; failures are surfaced through Ready.
func (s *Service) RunSetup(ctx context.Context) {
	// Wait for the Engine. The Render service starts the Engine as a child.
	for {
		if err := s.Engine.Health(ctx); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
	if err := s.setup(ctx); err != nil {
		log.Printf("demo setup: %v", err)
		s.mu.Lock()
		s.setupErr = err.Error()
		s.mu.Unlock()
		return
	}
	s.mu.Lock()
	s.ready = true
	s.setupErr = ""
	s.mu.Unlock()
	log.Printf("demo setup ready")
}

func (s *Service) setup(ctx context.Context) error {
	if err := s.Engine.Login(ctx, "admin"); err != nil {
		return fmt.Errorf("lab login: %w", err)
	}
	s.closeStaleReleases(ctx)

	pack, err := buildPack()
	if err != nil {
		return fmt.Errorf("pack: %w", err)
	}
	packArt, err := s.Engine.UploadArtifact(ctx, "extension_pack", pack)
	if err != nil {
		return fmt.Errorf("pack artifact: %w", err)
	}
	if err := s.Engine.PublishExecutor(ctx, packID, packRev, packArt.ContentHash); err != nil {
		return fmt.Errorf("publish pack: %w", err)
	}
	if err := s.pinPack(ctx); err != nil {
		return fmt.Errorf("pin pack: %w", err)
	}

	art, err := s.Engine.UploadArtifact(ctx, "delivery", []byte(baselineSQL))
	if err != nil {
		return fmt.Errorf("baseline artifact: %w", err)
	}

	rows, err := s.Engine.ListCatalog(ctx)
	if err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	base := 0
	for _, row := range rows {
		if row.EntryID == entryID && row.Rev > base {
			base = row.Rev
		}
	}

	catalog, err := paramcatalog.Load()
	if err != nil {
		return fmt.Errorf("parameter catalog: %w", err)
	}
	known := supply.KnownParametersFromCatalog(catalog)

	s.mu.Lock()
	s.artifact = art
	s.baseRev = base
	s.known = engine.KnownParameters{Parameters: make([]engine.KnownParameter, 0, len(known.Parameters)), Truncated: known.Truncated}
	for _, p := range known.Parameters {
		s.known.Parameters = append(s.known.Parameters, engine.KnownParameter{ID: p.ID, SchemaVersion: p.SchemaVersion})
	}
	s.mu.Unlock()
	return nil
}

// closeStaleReleases closes demo releases left open by a previous process.
// The per-cycle entry predicate keeps hosts isolated, but an open stale
// release would still consume release-selection and policy slots.
func (s *Service) closeStaleReleases(ctx context.Context) {
	releases, err := s.Engine.ListReleases(ctx)
	if err != nil {
		log.Printf("demo: list releases: %v", err)
		return
	}
	for _, release := range releases {
		if release.ClosedAt == "" && strings.HasPrefix(release.Label, releaseLabel+"-") {
			if err := s.Engine.CloseRelease(ctx, release.ReleaseID); err != nil {
				log.Printf("demo: close stale release %s: %v", release.ReleaseID, err)
			}
		}
	}
}

func (s *Service) pinPack(ctx context.Context) error {
	err := s.Engine.PinPack(ctx, packID, packRev)
	if err == nil {
		return nil
	}
	edges := engine.ProposedEdges(err)
	if len(edges) == 0 {
		return err
	}
	for _, edge := range edges {
		if err := s.Engine.AdmitProvider(ctx, edge.ParameterID, edge.SchemaVersion, packID, packRev); err != nil {
			return fmt.Errorf("admit %s@%d: %w", edge.ParameterID, edge.SchemaVersion, err)
		}
	}
	return s.Engine.PinPack(ctx, packID, packRev)
}

// Start closes any active cycle and opens a fresh release + fleet for a session.
func (s *Service) Start(ctx context.Context) (StartResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ready {
		return StartResult{}, fmt.Errorf("demo setup is not ready")
	}
	s.stopLocked()

	s.seq++
	rev := s.baseRev + s.seq
	suffix := 1000 + s.seq%9000
	build := fmt.Sprintf("16.0.4315.%d", suffix)
	prefix := "demo-" + randomHex(6) + "-"
	label := fmt.Sprintf("%s-%s", releaseLabel, build)

	cycle := &Cycle{
		ID:        randomHex(12),
		Prefix:    prefix,
		Build:     build,
		EntryRev:  rev,
		Label:     label,
		StartedAt: time.Now().UTC(),
	}
	for _, spec := range hostSpecs(build) {
		cycle.Hosts = append(cycle.Hosts, &Host{
			Spec:    spec,
			ID:      prefix + spec.Name,
			Version: spec.Version,
		})
	}

	if err := s.publishEntry(ctx, cycle); err != nil {
		return StartResult{}, fmt.Errorf("publish entry: %w", err)
	}
	releasePredicate, _ := jsonRaw(map[string]any{
		"all": []map[string]any{{
			"dim": parameterID, "op": "eq", "value": build,
		}},
	})
	releaseID, err := s.Engine.OpenRelease(ctx, engine.ReleaseCreate{
		Label:     label,
		CreatedBy: "relando-demo",
		PolicyDoc: map[string]any{"canaryPercent": 10, "fleetCap": 4},
		Requirements: []engine.ReleaseRequirement{
			{CatalogEntryID: strPtr(entryID)},
			{PredicateDoc: releasePredicate, Label: "SQL Server 2022 baseline build"},
		},
	})
	if err != nil {
		return StartResult{}, fmt.Errorf("open release: %w", err)
	}
	cycle.ReleaseID = releaseID
	cycle.Append(Event{Actor: "engine", Kind: "release.open", Title: "Release opened",
		Detail: label, Payload: map[string]any{"releaseId": releaseID, "entryRev": rev, "build": build}})

	// Seed the fleet. The late failure host joins only after the canary succeeds
	// so the demo always shows a successful canary followed by a diagnosed
	// failure, never a canary that blocks the whole release.
	for _, h := range cycle.Hosts {
		if h.Spec.Late {
			continue
		}
		if err := s.reportState(ctx, cycle, h); err != nil {
			return StartResult{}, fmt.Errorf("seed %s: %w", h.ID, err)
		}
		h.Mark(nil, nil, boolPtr(true), nil)
		if h.Spec.Collecting {
			cycle.Append(Event{Actor: "engine", Kind: "host.collecting", HostID: h.ID,
				Title: "Collection required", Detail: parameterID + " is missing on " + h.Spec.Name})
			continue
		}
		if err := s.reportObservation(ctx, cycle, h, nil); err != nil {
			return StartResult{}, fmt.Errorf("observe %s: %w", h.ID, err)
		}
		if h.Spec.Ineligible {
			cycle.Append(Event{Actor: "engine", Kind: "host.ineligible", HostID: h.ID,
				Title: "Ineligible", Detail: h.Spec.Name + " reports " + h.Version + " (release targets " + build + ")"})
		}
	}

	runCtx, cancel := context.WithCancel(context.Background())
	cycle.cancel = cancel
	s.cycle = cycle

	for _, h := range cycle.Hosts {
		if h.Spec.Late {
			continue
		}
		go s.runHost(runCtx, cycle, h)
	}
	go s.runCanaryGate(runCtx, cycle)

	cycle.Append(Event{Actor: "demo", Kind: "fleet.seeded", Title: "Fleet seeded",
		Detail: "12 hosts · 10 SQL Server 2022 · 2 SQL Server 2019"})
	return StartResult{CycleID: cycle.ID, ReleaseID: releaseID, Build: build, EntryRev: rev}, nil
}

// Stop ends the active cycle and closes its release.
func (s *Service) Stop(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *Service) stopLocked() {
	if s.cycle == nil {
		return
	}
	if s.cycle.cancel != nil {
		s.cycle.cancel()
	}
	if s.cycle.ReleaseID != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := s.Engine.CloseRelease(ctx, s.cycle.ReleaseID); err != nil {
			log.Printf("demo: close release %s: %v", s.cycle.ReleaseID, err)
		}
		cancel()
	}
	s.cycle = nil
}

// Reset ends the active cycle and starts a new one.
func (s *Service) Reset(ctx context.Context) (StartResult, error) {
	s.Stop(ctx)
	return s.Start(ctx)
}

func (s *Service) publishEntry(ctx context.Context, cycle *Cycle) error {
	when, _ := jsonRaw(map[string]any{
		"all": []map[string]any{
			{"dim": parameterID, "op": "eq", "value": cycle.Build},
			// The baseline is idempotent: once the host journal records this
			// entry, the plan converges to empty. Without the negative
			// entryApplied clause the unchanged build dimension would keep
			// planning the same revision forever.
			{"dim": "entryApplied", "op": "neq", "value": entryID},
		},
	})
	params, _ := jsonRaw(map[string]any{"baseline": "2026.12", "build": cycle.Build})
	return s.Engine.PublishEntry(ctx, engine.CatalogEntry{
		EntryID:       entryID,
		Rev:           cycle.EntryRev,
		Family:        "sqlserver",
		WhenDoc:       when,
		SchemaVersion: 2,
		OfferMode:     "always",
		StartMode:     "unattended_after_confirm",
		Priority:      10,
		ExecutorRef:   engine.ExecutorRef{ID: "exec.statement_batch", Rev: 1},
		ParamsDoc:     params,
		ArtifactURI:   s.artifact.StorageURI,
		ContentHash:   s.artifact.ContentHash,
		PublishedBy:   "relando-demo",
	})
}

func hostSpecs(build string) []HostSpec {
	buildSuffix := build[strings.LastIndex(build, ".")+1:]
	v2022 := build
	v2019 := "15.0.4385." + buildSuffix
	return []HostSpec{
		{Name: "sql-ams-01", Version: v2022},
		{Name: "sql-ams-02", Version: v2022},
		{Name: "sql-ams-03", Version: v2022},
		{Name: "sql-fra-01", Version: v2022},
		{Name: "sql-fra-02", Version: v2022},
		{Name: "sql-fra-03", Version: v2022, Collecting: true},
		{Name: "sql-lon-01", Version: v2022},
		{Name: "sql-lon-02", Version: v2022},
		{Name: "sql-lon-03", Version: v2022},
		{Name: "sql-lon-04", Version: v2022, Fail: true, Late: true},
		{Name: "sql-nyc-01", Version: v2019, Ineligible: true},
		{Name: "sql-nyc-02", Version: v2019, Ineligible: true},
	}
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())[:n]
	}
	return hex.EncodeToString(buf)
}

func strPtr(s string) *string { return &s }

func jsonRaw(v any) ([]byte, error) {
	return json.Marshal(v)
}
