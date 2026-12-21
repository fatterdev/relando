package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fatterdev/relando/agent/internal/agentkey"
	"github.com/fatterdev/relando/agent/internal/bridge"
	capnet "github.com/fatterdev/relando/agent/internal/capability/net"
	capstore "github.com/fatterdev/relando/agent/internal/capability/store"
	"github.com/fatterdev/relando/agent/internal/collect"
	"github.com/fatterdev/relando/agent/internal/config"
	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/executor"
	"github.com/fatterdev/relando/agent/internal/handlerhost"
	"github.com/fatterdev/relando/agent/internal/health"
	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/agent/internal/planlocal"
	"github.com/fatterdev/relando/agent/internal/proberuntime"
	"github.com/fatterdev/relando/agent/internal/store"
	"github.com/fatterdev/relando/agent/internal/vocabulary"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/supply"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("relando-agent: ")
	// pack verify is a standalone, read-only verification command: it must not
	// require a full Agent configuration (no Engine URL, host id or database).
	if len(os.Args) > 2 && os.Args[1] == "pack" && os.Args[2] == "verify" {
		runPackVerify(os.Args[3:])
		return
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if v := strings.TrimSpace(os.Getenv("AGENT_VERSION")); v != "" {
		health.Version = v
	}
	if len(os.Args) > 2 && os.Args[1] == "vocabulary" && os.Args[2] == "import" {
		runVocabularyImport(cfg, os.Args[3:])
		return
	}
	grants := cfg.HandlerProfile.EffectiveGrants()
	log.Printf("handler profile: grants=%v packHandlers=%t", grants, cfg.PackHandlersEnabled)
	for _, grant := range grants {
		if packmanifest.IsHighRisk(grant) {
			log.Printf("handler profile: high-risk grant %s enabled (security review required)", grant)
		}
	}
	// Handler isolation (ADR-0010 isolation review §4): inprocess (default),
	// subprocess, or auto per high-risk capability/import or unsigned pack.
	// Invalid configuration and AGENT_REQUIRE_HANDLER_ISOLATION violations
	// fail startup closed; a high-risk or unsigned profile running in process
	// logs a warning.
	isolation, err := handlerhost.LoadConfigFromEnv()
	if err != nil {
		log.Fatalf("handler isolation: %v", err)
	}
	if err := isolation.CheckStartup(cfg.HandlerProfile); err != nil {
		log.Fatalf("handler isolation: %v", err)
	}
	log.Printf("handler isolation: mode=%s hostPath=%q memoryLimitMiB=%d require=%t sandbox=%s",
		isolation.Mode, isolation.HostPath, isolation.MemoryLimitMB, isolation.RequireIsolation, isolation.SandboxPolicy)
	metrics.SetLabel("handler_isolation", string(isolation.Mode))
	if handlerhost.ProfileHasHighRiskGrant(cfg.HandlerProfile) {
		if mode, _ := isolation.Resolve(true, false); mode != handlerhost.ModeSubprocess {
			log.Printf("handler isolation: WARNING high-risk grants are active in %s mode; production requires the subprocess handler host (security review §16)", isolation.Mode)
		}
	}
	if strings.TrimSpace(os.Getenv("AGENT_PACK_TRUST")) == "" && isolation.Mode == handlerhost.ModeInProcess {
		log.Printf("handler isolation: WARNING AGENT_PACK_TRUST is unset (unsigned packs) in inprocess mode; production requires auto/subprocess and AGENT_REQUIRE_HANDLER_ISOLATION=1")
	}
	// Pack capability implementations are process-wide registrations: store
	// profiles (postgres/mysql/sqlserver/sqlite) and the network transports.
	// They stay inert until the host profile grants the capability.
	capstore.Register()
	capnet.RegisterHTTP()
	capnet.RegisterTCP()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer func() { _ = wasmrun.CloseCompilationCache(context.Background()) }()
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("sqlite: %v", err)
	}
	defer st.Close()
	client, err := newEngineClient(cfg)
	if err != nil {
		log.Fatalf("agent key: %v", err)
	}
	// O6: a restarted Agent reports the self-update outcome exactly once.
	if os.Getenv("AGENT_SELF_UPDATE") == "1" {
		if err := executor.ReportPendingSelfUpdate(ctx, client, executor.SelfUpdateStatePath()); err != nil {
			log.Printf("self-update report: %v", err)
		}
	}
	// C5b/M7: the signed vocabulary supplement (floor ∪ verified revisions).
	vocabManager := newVocabularyManager(st, client)
	if path := strings.TrimSpace(os.Getenv("AGENT_VOCABULARY_IMPORT")); path != "" {
		if digest, err := vocabManager.ImportFile(ctx, path); err != nil {
			log.Printf("vocabulary import %s: %v (floor stays; fail-closed)", path, err)
		} else {
			log.Printf("vocabulary imported revision=%s", digest)
		}
	}
	vocabManager.Start(ctx)
	defer vocabManager.Stop()
	// O6: the updater probes this local endpoint after starting the new Agent.
	stopHealthServer := func() {}
	if listen := strings.TrimSpace(os.Getenv("AGENT_HEALTH_LISTEN")); listen != "" {
		stopHealthServer, err = startHealthServer(ctx, listen)
		if err != nil {
			log.Fatalf("agent health listen: %v", err)
		}
	}
	defer stopHealthServer()
	col := &collect.Collector{Store: st, Cfg: cfg, Bridge: bridge.FromEnv(), Endpoints: cfg.EndpointReports()}
	col.CatalogProvider = vocabManager.Catalog
	run := &executor.Runner{
		Store:          st,
		Client:         client,
		HostID:         cfg.HostID,
		ArtifactsDir:   os.Getenv("AGENT_ARTIFACTS_DIR"),
		HandlerProfile: cfg.HandlerProfile,
		Isolation:      isolation,
	}
	// O5 health: a dedicated control goroutine sends the heartbeat and the
	// step-level progress. AGENT_HEALTH=0 is the lab rollback kill-switch; the
	// execution path never waits on it.
	tracker := health.New(health.Version, cfg.HealthInterval, cfg.ProgressInterval)
	tracker.SetSQLiteOK(true)
	tracker.SetCapabilities(agentCapabilities(cfg, vocabManager))
	run.Progress = tracker
	stopHealth := func() {}
	if cfg.HealthEnabled {
		stopHealth = tracker.Start(ctx, cfg.HostID, client)
	}
	defer stopHealth()

	if err := oneTick(ctx, cfg, st, client, col, run, tracker, vocabManager); err != nil {
		tracker.SetLastError(err)
		writeMetrics()
		log.Fatalf("tick: %v", err)
	}
	tracker.SetLastError(nil)
	writeMetrics()
	if cfg.Once {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			// Graceful shutdown: the current tick has already returned and the
			// SQLite journal/plan cache are durable. No forced thread kill.
			log.Printf("shutdown requested; exiting after the current tick")
			return
		case <-ticker.C:
			if err := oneTick(ctx, cfg, st, client, col, run, tracker, vocabManager); err != nil {
				tracker.SetLastError(err)
				log.Printf("tick error: %v", err)
			} else {
				tracker.SetLastError(nil)
			}
			writeMetrics()
		}
	}
}

// agentCapabilities is the bounded health capability document (O5 §8.2). It
// describes what this build can do; unknown features are simply absent.
func agentCapabilities(cfg config.Config, vocab *vocabulary.Manager) json.RawMessage {
	features := []string{"health", "progress", "vocabulary-supplement"}
	if os.Getenv("AGENT_SELF_UPDATE") == "1" {
		features = append(features, "self-update")
	}
	revision := matcher.VocabularyVersion
	source := "floor"
	if vocab != nil {
		revision, source = vocab.Current()
	}
	doc := map[string]any{
		"probeApi":           supply.ProbeAPI,
		"vocabularyVersion":  matcher.VocabularyVersion,
		"vocabularyRevision": revision,
		"vocabularySource":   source,
		"executors":          []string{"exec.statement_batch@1", "exec.demo.wasm@1"},
		"ops":                []string{"exec.statement_batch"},
		"features":           features,
	}
	raw, _ := json.Marshal(doc)
	return raw
}

// newVocabularyManager builds the C5b supplement manager with the existing
// pack trust store. A missing/invalid trust configuration leaves the manager
// with no trust: fetch and import fail closed, the floor keeps working.
func newVocabularyManager(st *store.Store, client *engineclient.Client) *vocabulary.Manager {
	var trust packsig.TrustStore
	if raw := strings.TrimSpace(os.Getenv("AGENT_PACK_TRUST")); raw != "" {
		parsed, err := packsig.ParseTrust(raw)
		if err != nil {
			log.Printf("vocabulary trust: %v (supplements fail closed; floor stays)", err)
		} else {
			trust = parsed
		}
	}
	var fetch vocabulary.Fetcher
	if client != nil {
		fetch = client
	}
	return vocabulary.New(st, trust, fetch)
}

// runVocabularyImport is the air-gapped `relando-agent vocabulary import
// --file <document+signature>` mode. It verifies with AGENT_PACK_TRUST and
// stores the same digest the Engine export carries; no network is used.
func runVocabularyImport(cfg config.Config, args []string) {
	fs := flag.NewFlagSet("vocabulary import", flag.ExitOnError)
	file := fs.String("file", "", "signed vocabulary document (Engine export)")
	if err := fs.Parse(args); err != nil {
		log.Fatalf("vocabulary import: %v", err)
	}
	if strings.TrimSpace(*file) == "" {
		log.Fatalf("vocabulary import: --file is required (fail-closed)")
	}
	rawTrust := strings.TrimSpace(os.Getenv("AGENT_PACK_TRUST"))
	if rawTrust == "" {
		log.Fatalf("vocabulary import requires AGENT_PACK_TRUST (fail-closed)")
	}
	trust, err := packsig.ParseTrust(rawTrust)
	if err != nil {
		log.Fatalf("vocabulary import trust: %v", err)
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("vocabulary import sqlite: %v", err)
	}
	defer st.Close()
	manager := vocabulary.New(st, trust, nil)
	digest, err := manager.ImportFile(context.Background(), *file)
	if err != nil {
		log.Fatalf("vocabulary import: %v", err)
	}
	fmt.Printf("imported vocabulary revision=%s\n", digest)
}

func newEngineClient(cfg config.Config) (*engineclient.Client, error) {
	token := strings.TrimSpace(cfg.AgentKey)
	if token == "" && cfg.AgentKeyFile != "" {
		k, err := agentkey.Load(cfg.AgentKeyFile)
		switch {
		case err == nil:
			if k.HostID != "" && k.HostID != cfg.HostID {
				return nil, fmt.Errorf("key file host %q does not match HOST_ID %q", k.HostID, cfg.HostID)
			}
			token = k.Token
		case errors.Is(err, os.ErrNotExist):
			// No file yet: fall through to the shared lab key, if any.
		default:
			return nil, err
		}
	}
	if token == "" {
		token = cfg.EngineAPIKey
	}
	if cfg.AgentKey != "" && cfg.AgentKeyFile != "" && cfg.KeyRotateDays > 0 {
		if _, err := agentkey.Load(cfg.AgentKeyFile); errors.Is(err, os.ErrNotExist) {
			if saveErr := agentkey.Save(cfg.AgentKeyFile, agentkey.Key{
				Token: cfg.AgentKey, HostID: cfg.HostID, CreatedAt: time.Now().UTC(),
			}); saveErr != nil {
				return nil, fmt.Errorf("seed key file: %w", saveErr)
			}
		}
	}
	return engineclient.New(cfg.EngineURL, token), nil
}

func maybeRotateKey(ctx context.Context, cfg config.Config, client *engineclient.Client) error {
	if cfg.KeyRotateDays <= 0 || cfg.AgentKeyFile == "" {
		return nil
	}
	current, err := agentkey.Load(cfg.AgentKeyFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	threshold := time.Duration(cfg.KeyRotateDays) * 24 * time.Hour
	if current.Age(time.Now()) < threshold {
		return nil
	}
	rotated, err := client.RotateHostKey(ctx, cfg.HostID, 300)
	if err != nil {
		return err
	}
	next := agentkey.Key{
		KeyID:     rotated.KeyID,
		Token:     rotated.Token,
		HostID:    cfg.HostID,
		CreatedAt: rotated.CreatedAt,
	}
	if next.CreatedAt.IsZero() {
		next.CreatedAt = time.Now().UTC()
	}
	if err := agentkey.Save(cfg.AgentKeyFile, next); err != nil {
		return fmt.Errorf("persist rotated key: %w", err)
	}
	client.SetAPIKey(next.Token)
	log.Printf("rotated host key id=%s retired=%v", next.KeyID, rotated.RetiredKeyIDs)
	return nil
}

func oneTick(ctx context.Context, cfg config.Config, st *store.Store, client *engineclient.Client, col *collect.Collector, run *executor.Runner, tracker *health.Tracker, vocab *vocabulary.Manager) error {
	metrics.Inc("relando_agent_ticks_total")
	tracker.Tick()
	defer func() {
		depth := 0
		if items, err := st.ListQueue(ctx, "queued"); err == nil {
			depth = len(items)
		}
		lease := "free"
		if held, err := st.LeaseHeld(ctx); err == nil && held {
			lease = "held"
		}
		tracker.RecordTick(depth, lease)
	}()
	if err := maybeRotateKey(ctx, cfg, client); err != nil {
		// The old key remains valid during the Engine grace window; retry next tick.
		log.Printf("key rotation: %v", err)
	}
	obs, err := col.Collect(ctx)
	if err != nil {
		return fmt.Errorf("collect: %w", err)
	}
	obsJSON, _ := json.Marshal(obs)
	if err := st.SaveObserved(ctx, obsJSON); err != nil {
		return err
	}
	log.Printf("host=%s dims=%v", cfg.HostID, obs.Dimensions)
	if err := client.PutState(ctx, cfg.HostID, obs); err != nil {
		return fmt.Errorf("put state: %w", err)
	}
	catalogRows, err := client.ListCatalog(ctx, "")
	if err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	entries, err := engineclient.ToMatcherEntries(catalogRows)
	if err != nil {
		return err
	}
	due, err := client.GetDue(ctx, cfg.HostID)
	if err != nil {
		return fmt.Errorf("due: %w", err)
	}
	if due.Vocabulary != nil {
		vocab.Trigger(due.Vocabulary.Digest)
	}
	tracker.SetCapabilities(agentCapabilities(cfg, vocab))

	// Extension packs load lazily per-step rather than blocking unrelated plan
	// steps or OpsJobs on broken pins (Extension Pack Fault Isolation).
	duePacks := make([]execasset.PackRef, 0, len(due.EnabledPacks))
	packHashes := map[string]string{}
	for _, p := range due.EnabledPacks {
		duePacks = append(duePacks, execasset.PackRef{ID: p.ID, Rev: p.Rev, ContentHash: p.ContentHash})
		id := strings.TrimSpace(p.ID)
		if id != "" && p.ContentHash != "" {
			rev := p.Rev
			if rev == 0 {
				rev = 1
			}
			packHashes[fmt.Sprintf("%s@%d", id, rev)] = p.ContentHash
			packHashes[id] = p.ContentHash
		}
	}
	run.HostID = cfg.HostID
	run.EnabledPacks = execasset.ResolveEnabledPacks(duePacks, os.Getenv("AGENT_ENABLED_PACKS"))
	run.ExpectedPackHashes = packHashes
	run.DueJobs = indexInstallJobs(due.InstallJobs)
	// Handler index is rebuilt each tick from the /due pins. A broken index must
	// not block unrelated native/legacy steps; handler-backed ops fail closed.
	if err := run.PrepareHandlerRuntime(ctx, due.EnabledPacks); err != nil {
		log.Printf("handler runtime unavailable; handler-backed ops fail closed: %v", err)
	}

	// D6 two-phase tick: probe, report observations, then ask /due again.
	// A probe failure is isolated to the probe-dependent steps: the Engine's
	// first /due plan already excludes them, so unrelated steps and OpsJobs
	// still run. The next tick retries the probe.
	if due.ProbePlan != nil && len(due.ProbePlan.Requests) > 0 {
		probe := &proberuntime.Engine{
			HostID:    cfg.HostID,
			Endpoints: probeEndpoints(cfg),
			Profile:   run.HandlerProfile,
			Loader:    run.HandlerLoader,
			Catalog:   vocab.Catalog(),
		}
		report, err := probe.Run(ctx, *due.ProbePlan)
		if err != nil {
			tracker.SetProbeHealth(false, len(due.ProbePlan.Requests), err.Error())
			log.Printf("probe plan failed (probe-dependent steps stay blocked): %v", err)
		} else if response, err := client.PostObservations(ctx, cfg.HostID, report); err != nil {
			tracker.SetProbeHealth(false, len(due.ProbePlan.Requests), err.Error())
			log.Printf("post observations failed (probe-dependent steps stay blocked): %v", err)
		} else {
			tracker.SetProbeHealth(true, 0, "")
			if err := storeAcceptedProbeObservations(ctx, st, report, response); err != nil {
				log.Printf("cache probe observations: %v", err)
			}
			obs, err = col.Collect(ctx)
			if err != nil {
				return fmt.Errorf("collect after probe: %w", err)
			}
			due, err = client.GetDue(ctx, cfg.HostID)
			if err != nil {
				return fmt.Errorf("due after observations: %w", err)
			}
			if due.Vocabulary != nil {
				vocab.Trigger(due.Vocabulary.Digest)
			}
			run.DueJobs = indexInstallJobs(due.InstallJobs)
		}
	} else {
		tracker.SetProbeHealth(true, 0, "")
	}

	if due.Collection != nil {
		log.Printf("collection state=%s requirements=%d entries=%d digest=%s",
			due.Collection.State, len(due.Collection.Requirements), len(due.Collection.Entries), due.Collection.Digest)
	}
	logVocabularyRevision(due.Vocabulary)
	recon := planlocal.BuildAndReconcileVocab(vocab.Vocabulary(), obs.Dimensions, entries, cfg.CampaignEntryIDs, due)
	log.Printf("plan %s", planlocal.Summarize(recon))
	if recon.Mismatch && os.Getenv("AGENT_ALLOW_PLAN_MISMATCH") != "1" {
		return fmt.Errorf("plan parity check failed (P13 fail-closed): %s", recon.MismatchDetail)
	}

	plan := recon.Preferred
	planJSON, _ := json.Marshal(plan.Steps)

	confirmed := !plan.PlanNeedsConfirm
	if plan.PlanNeedsConfirm {
		supplyOK := due.SupplyLockDigest == "" ||
			(due.ConfirmedSupplyDigest != nil && *due.ConfirmedSupplyDigest == due.SupplyLockDigest)
		if plan.PlanDigest != "" && due.ConfirmedPlanDigest != nil && *due.ConfirmedPlanDigest == plan.PlanDigest && supplyOK {
			confirmed = true
		} else if due.SupplyLockDigest == "" {
			// Legacy path without a supply lock: keep the local cache fallback.
			if cached, _ := st.GetPlan(ctx); cached != nil && cached.Confirmed && cached.PlanDigest != "" && cached.PlanDigest == plan.PlanDigest {
				confirmed = true
			}
		}
	}
	if cfg.AutoConfirm && plan.PlanNeedsConfirm {
		confirmed = false
		if plan.PlanDigest != "" {
			if err := client.ConfirmPlan(ctx, cfg.HostID, plan.PlanDigest); err != nil {
				log.Printf("engine confirm plan %s: %v", plan.PlanDigest, err)
			} else {
				confirmed = true
			}
		}
	}
	if err := st.SavePlanWithDigest(ctx, planJSON, plan.PlanDigest, plan.PlanNeedsConfirm, confirmed); err != nil {
		return err
	}
	if err := executor.EnqueuePlan(ctx, st, plan.Steps, confirmed); err != nil {
		return err
	}
	if err := run.ExecutePlan(ctx, plan.Steps, confirmed); err != nil {
		return err
	}

	// OpsJobs run independently when the host lease is free (including while a plan
	// waits in pending-confirm under P7).
	ops := executor.ParseOpsJobs(due.OpsJobs)
	if len(ops) > 0 {
		log.Printf("ops pending=%d", len(ops))
		if err := run.ExecuteOps(ctx, ops); err != nil {
			return fmt.Errorf("ops: %w", err)
		}
	}
	obs2, err := col.Collect(ctx)
	if err != nil {
		return err
	}
	obs2JSON, _ := json.Marshal(obs2)
	_ = st.SaveObserved(ctx, obs2JSON)
	if err := client.PutState(ctx, cfg.HostID, obs2); err != nil {
		return fmt.Errorf("put state after exec: %w", err)
	}
	log.Printf("done; journal dims=%v", obs2.Dimensions)
	return nil
}

// writeMetrics writes the optional AGENT_METRICS_FILE snapshot. Instrumentation
// must never fail an apply tick, so errors are logged and ignored.
func writeMetrics() {
	path := strings.TrimSpace(os.Getenv(metrics.EnvFile))
	if path == "" {
		return
	}
	if err := metrics.WriteFile(path); err != nil {
		log.Printf("metrics: %v", err)
	}
}

func indexInstallJobs(jobs []map[string]any) map[string]string {
	out := map[string]string{}
	for _, j := range jobs {
		jobID, _ := j["jobId"].(string)
		entryID, _ := j["entryId"].(string)
		state, _ := j["state"].(string)
		if jobID == "" || entryID == "" {
			continue
		}
		if state == "succeeded" || state == "failed" || state == "cancelled" {
			continue
		}
		rev := 0
		switch v := j["entryRev"].(type) {
		case float64:
			rev = int(v)
		case int:
			rev = v
		}
		if rev > 0 {
			out[fmt.Sprintf("%s@%d", entryID, rev)] = jobID
		}
		out[entryID] = jobID
	}
	return out
}

// lastVocabularyRevision de-duplicates the informational /due vocabulary log:
// the tick loop is single-threaded, so a plain variable is enough.
var lastVocabularyRevision string

// logVocabularyRevision logs the serving catalog revision when it changes. The
// block is informational (C5 M6): the Agent's contract verification uses the
// embedded floor and each probe request's contractDigest.
func logVocabularyRevision(info *engineclient.VocabularyInfo) {
	if info == nil || info.Revision == "" || info.Revision == lastVocabularyRevision {
		return
	}
	lastVocabularyRevision = info.Revision
	log.Printf("vocabulary revision=%s source=%s floor=%s", info.Revision, info.Source, info.FloorVersion)
}

// startHealthServer exposes a local-only readiness endpoint for the self-update
// updater (O6). It is not the Engine heartbeat and is never exposed unless
// AGENT_HEALTH_LISTEN is set.
func startHealthServer(ctx context.Context, listen string) (func(), error) {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"version": health.Version})
	})
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	return func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}, nil
}

func probeEndpoints(cfg config.Config) []proberuntime.Endpoint {
	out := make([]proberuntime.Endpoint, 0, len(cfg.Endpoints))
	for _, endpoint := range cfg.Endpoints {
		out = append(out, proberuntime.Endpoint{
			EndpointID: endpoint.EndpointID, Kind: endpoint.Kind, StoreProfile: endpoint.StoreProfile,
		})
	}
	return out
}

// storeAcceptedProbeObservations caches only observations the Engine accepted.
// The cache is merged by collect on every tick, so the local P13 plan sees the
// same probe values as the Engine.
func storeAcceptedProbeObservations(ctx context.Context, st *store.Store, report supply.ObservationReport, response supply.ObservationReportResponse) error {
	rejected := make(map[string]struct{}, len(response.Rejected))
	for _, item := range response.Rejected {
		rejected[item.ParameterID+"\x00"+item.EndpointID] = struct{}{}
	}
	accepted := make([]supply.Observation, 0, len(report.Observations))
	for _, observation := range report.Observations {
		if observation.Status != supply.StatusOK {
			continue
		}
		if _, bad := rejected[observation.ParameterID+"\x00"+observation.EndpointID]; bad {
			continue
		}
		accepted = append(accepted, observation)
	}
	return st.UpsertProbeObservations(ctx, accepted)
}
