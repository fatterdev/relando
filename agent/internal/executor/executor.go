package executor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/handlerhost"
	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/agent/internal/store"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/opcatalog"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/packsig"
)

type Runner struct {
	Store              *store.Store
	Client             *engineclient.Client // optional; required for artifact download / remote executors
	HostID             string               // host identity used for InstallJob transition reporting
	DueJobs            map[string]string    // "entryId@rev" or "entryId" -> jobId from GET /due
	ArtifactsDir       string               // optional local cache directory
	ExecCacheDir       string               // optional executor asset cache
	Secrets            map[string]string
	HostParams         map[string]any
	EnabledPacks       map[string]struct{}
	ExpectedPackHashes map[string]string // optional "packId@rev" or "packId" -> sha256

	// Handler runtime (ADR-0010 §3, §7). HandlerProfile is the host capability
	// policy; HandlerIndex is built from /due enabledPack provides each tick;
	// HandlerLoader resolves pinned pack bundles. A nil index keeps native and
	// legacy steps running while handler-backed ops fail closed.
	HandlerProfile *capability.Profile
	HandlerIndex   *packruntime.Index
	HandlerLoader  *packruntime.Loader
	// HandlerRuntimeErr keeps a failed host trust configuration fail-closed:
	// no lazy loader may silently downgrade to unsigned bundles.
	HandlerRuntimeErr error

	// Isolation is the resolved handler isolation configuration (ADR-0010
	// isolation review §4). The zero value routes everything in process.
	Isolation handlerhost.Config
	// Progress receives step-level progress boundaries (O5). It must not
	// block: the health tracker only updates memory and signals its own
	// goroutine. Nil disables progress.
	Progress StepProgressReporter
	// HandlerHost is a test seam; nil builds the default subprocess host from
	// Isolation when a route selects it.
	HandlerHost handlerhost.Runner

	hostRunner handlerhost.Runner
}

// StepProgressReporter is the O5 step boundary sink implemented by
// agent/internal/health.Tracker.
type StepProgressReporter interface {
	BeginStep(jobID string, stepIndex, stepTotal int, label string)
	EndStep(jobID string, stepIndex, stepTotal int, label string)
}

// handlerLeaseMargin keeps the install lease valid beyond the guest timeout
// (ADR-0010 §7: lease TTL ≥ guest timeout + margin).
const handlerLeaseMargin = 5 * time.Minute

// LeaseTTL returns the install lease duration: the guest timeout
// (AGENT_EXECUTOR_WASM_TIMEOUT, default 10m) plus a safety margin.
func LeaseTTL() time.Duration {
	timeout := wasmrun.DefaultTimeout
	if raw := strings.TrimSpace(os.Getenv(wasmrun.EnvTimeout)); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			timeout = parsed
		}
	}
	return timeout + handlerLeaseMargin
}

// maxWasmAssetBytes caps a wasm executor asset before any runtime touches it.
const maxWasmAssetBytes = 16 << 20

// validateWasmAsset is the hardened load path (ADR-0007 Runtime v1): the
// asset must carry the wasm magic and stay within the size cap, and the
// runtime stays gated behind AGENT_EXECUTOR_WASM.
func validateWasmAsset(execID string, execRev int, bytes []byte) error {
	if len(bytes) < 4 || string(bytes[:4]) != "\x00asm" {
		return fmt.Errorf("wasm executor %s@%d: missing wasm magic (fail-closed)", execID, execRev)
	}
	if len(bytes) > maxWasmAssetBytes {
		return fmt.Errorf("wasm executor %s@%d: %d bytes exceeds cap %d (fail-closed)", execID, execRev, len(bytes), maxWasmAssetBytes)
	}
	if os.Getenv("AGENT_EXECUTOR_WASM") != "1" {
		return fmt.Errorf("wasm executor %s@%d disabled (set AGENT_EXECUTOR_WASM=1 to opt in; fail-closed)", execID, execRev)
	}
	return nil
}

func anyStepRequiresConfirm(steps []matcher.Entry) bool {
	for _, s := range steps {
		if s.Start == "interactive" || s.Start == "unattended_after_confirm" {
			return true
		}
	}
	return false
}

func planContains(steps []matcher.Entry, id string) bool {
	for _, s := range steps {
		if s.ID == id {
			return true
		}
	}
	return false
}

func validatePlanStartModes(steps []matcher.Entry) error {
	for _, s := range steps {
		if err := matcher.ValidateStartMode(s.Start); err != nil {
			return fmt.Errorf("executor: unsupported startMode %q for %s (fail-closed): %w", s.Start, s.ID, err)
		}
	}
	return nil
}

func (r *Runner) ExecutePlan(ctx context.Context, steps []matcher.Entry, planConfirmed bool) error {
	metrics.Add("relando_agent_plan_steps_total", int64(len(steps)))
	if err := validatePlanStartModes(steps); err != nil {
		return err
	}
	pending, checkpointID, err := r.Store.GetRebootCheckpoint(ctx)
	if err != nil {
		return err
	}
	resume := false
	if pending {
		if checkpointID == "" {
			if err := r.Store.ClearRebootCheckpoint(ctx); err != nil {
				return err
			}
		} else if !planContains(steps, checkpointID) {
			// Stale checkpoint: the recomputed plan no longer contains the
			// checkpointed entry (superseded or removed). Clear it instead of
			// spinning forever on a plan that will never resume.
			if err := r.Store.ClearRebootCheckpoint(ctx); err != nil {
				return err
			}
			log.Printf("executor: cleared stale reboot checkpoint %s (entry no longer in plan)", checkpointID)
		} else {
			resume = true
			log.Printf("executor: reboot resume after entry=%s", checkpointID)
		}
	}

	// Strict P14 / P7 upfront plan confirmation gate:
	// If any step in the plan requires confirmation and the plan has not been
	// confirmed for the current planDigest, the entire plan blocks upfront
	// before step 0 without holding the installing lease. This applies also on
	// reboot resume: a recomputed gated plan must be confirmed against its own
	// planDigest before any step — including steps after the checkpoint — runs.
	if anyStepRequiresConfirm(steps) && !planConfirmed {
		log.Printf("executor: plan has %d step(s) and requires operator confirmation before execution (P14); waiting without lease", len(steps))
		return nil
	}

	loader := r.loader()

	for i, step := range steps {
		if resume {
			if step.ID != checkpointID {
				continue
			}
			// Checkpoint step already applied advances before reboot; clear and continue after it.
			if err := r.Store.ClearRebootCheckpoint(ctx); err != nil {
				return err
			}
			resume = false
			log.Printf("executor: cleared reboot checkpoint %s; continuing plan", step.ID)
			continue
		}

		ok, err := r.Store.TryAcquireLease(ctx, "step:"+step.ID, LeaseTTL())
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("install lease held; cannot run %s", step.ID)
		}
		execID := step.ExecutorID
		if execID == "" {
			execID = "exec.statement_batch"
		}
		execRev := step.ExecutorRev
		if execRev == 0 {
			execRev = 1
		}
		jobID := r.jobIDForStep(step)
		if r.Progress != nil {
			r.Progress.BeginStep(jobID, i+1, len(steps), step.ID)
		}
		if r.Client != nil && r.HostID != "" && jobID != "" {
			_ = r.Client.TransitionJob(ctx, r.HostID, jobID, newTransitionID(), "installing", nil, false, "")
		}
		log.Printf("executor: run entry=%s family=%s executor=%s@%d start=%s advances=%v",
			step.ID, step.Family, execID, execRev, step.Start, step.Advances)

		artifactPath, err := r.prepareArtifact(ctx, step)
		if err != nil {
			_ = r.Store.ReleaseLease(ctx)
			r.finishStepProgress(jobID, i+1, len(steps), step.ID)
			r.reportStepFailure(ctx, jobID, step, err)
			return err
		}
		if err := r.applyStep(ctx, loader, step, execID, execRev, artifactPath); err != nil {
			_ = r.Store.ReleaseLease(ctx)
			r.finishStepProgress(jobID, i+1, len(steps), step.ID)
			r.reportStepFailure(ctx, jobID, step, err)
			return err
		}
		if err := r.Store.ReleaseLease(ctx); err != nil {
			return err
		}
		r.finishStepProgress(jobID, i+1, len(steps), step.ID)
		reboot := wantsReboot(step)
		if r.Client != nil && r.HostID != "" && jobID != "" {
			exitZero := 0
			_ = r.Client.TransitionJob(ctx, r.HostID, jobID, newTransitionID(), "succeeded", &exitZero, reboot, "")
		}
		if reboot {
			if err := r.Store.SetRebootCheckpoint(ctx, step.ID); err != nil {
				return err
			}
			log.Printf("executor: reboot pending after %s; remaining steps wait for resume", step.ID)
			return nil
		}
	}
	return nil
}

func (r *Runner) finishStepProgress(jobID string, index, total int, label string) {
	if r.Progress != nil {
		r.Progress.EndStep(jobID, index, total, label)
	}
}

func (r *Runner) jobIDForStep(step matcher.Entry) string {
	if len(r.DueJobs) == 0 {
		return ""
	}
	if id := r.DueJobs[fmt.Sprintf("%s@%d", step.ID, step.Rev)]; id != "" {
		return id
	}
	return r.DueJobs[step.ID]
}

func (r *Runner) reportStepFailure(ctx context.Context, jobID string, step matcher.Entry, stepErr error) {
	if r.Client == nil || r.HostID == "" || jobID == "" || stepErr == nil {
		return
	}
	compStatus, evidenceURI := r.runCompensation(ctx, step, stepErr)
	exitOne := 1
	_ = r.Client.TransitionJobWithCompensation(ctx, r.HostID, jobID, newTransitionID(), "failed", &exitOne, false, stepErr.Error(), compStatus, evidenceURI)
}

// runCompensation executes the declared recovery executor as a normal step
// (O6 D7): no new job state, no arbitrary shell, and the same pack/trust gate
// as any other step. An entry without a declaration fails with
// manual-recovery and an evidence note.
func (r *Runner) runCompensation(ctx context.Context, step matcher.Entry, stepErr error) (string, string) {
	status := "manual-recovery"
	var compErr error
	if step.Compensation != nil && strings.TrimSpace(step.Compensation.ExecutorID) != "" {
		compStep := matcher.Entry{
			ID:          "ops:compensation:" + step.ID,
			Family:      step.Family,
			ExecutorID:  step.Compensation.ExecutorID,
			ExecutorRev: step.Compensation.ExecutorRev,
			Params:      step.Compensation.Params,
		}
		compErr = r.applyStep(ctx, r.loader(), compStep, compStep.ExecutorID, compStep.ExecutorRev, "")
		status = "applied"
		if compErr != nil {
			status = "failed"
		}
	}
	return status, r.uploadCompensationEvidence(ctx, step, stepErr, compErr, status)
}

func (r *Runner) uploadCompensationEvidence(ctx context.Context, step matcher.Entry, stepErr, compErr error, status string) string {
	if r.Client == nil {
		return ""
	}
	doc := map[string]any{
		"stepId":            step.ID,
		"status":            status,
		"error":             stepErr.Error(),
		"compensationRef":   nil,
		"compensationError": nil,
		"at":                time.Now().UTC(),
	}
	if step.Compensation != nil {
		doc["compensationRef"] = map[string]any{
			"id": step.Compensation.ExecutorID, "rev": step.Compensation.ExecutorRev,
		}
	}
	if compErr != nil {
		doc["compensationError"] = compErr.Error()
	}
	raw, err := json.Marshal(doc)
	if err != nil || len(raw) > 8<<10 {
		return ""
	}
	uri, err := r.Client.UploadEvidence(ctx, raw)
	if err != nil {
		log.Printf("executor: compensation evidence upload failed: %v", err)
		return ""
	}
	return uri
}

func (r *Runner) resolvedPacks() map[string]struct{} {
	if r.EnabledPacks != nil {
		return r.EnabledPacks
	}
	return execasset.ParseEnabledPacks(os.Getenv("AGENT_ENABLED_PACKS"))
}

func (r *Runner) loader() *execasset.Loader {
	cache := r.ExecCacheDir
	if cache == "" {
		cache = os.Getenv("AGENT_EXEC_CACHE")
	}
	if cache == "" && r.ArtifactsDir != "" {
		cache = filepath.Join(r.ArtifactsDir, "executors")
	}
	var fetch execasset.Fetcher
	if r.Client != nil {
		fetch = engineFetch{c: r.Client}
	}
	return &execasset.Loader{
		CacheDir:        cache,
		Fetch:           fetch,
		EnforcePackGate: true,
		EnabledPacks:    r.resolvedPacks(),
		ExpectedHashes:  r.ExpectedPackHashes,
	}
}

type engineFetch struct{ c *engineclient.Client }

func (f engineFetch) GetExecutor(ctx context.Context, id string, rev int) (execasset.ExecutorMeta, error) {
	m, err := f.c.GetExecutor(ctx, id, rev)
	if err != nil {
		return execasset.ExecutorMeta{}, err
	}
	return execasset.ExecutorMeta{ID: m.ID, Rev: m.Rev, ContentHash: m.ContentHash, Format: m.Format}, nil
}

func (f engineFetch) GetArtifactBytes(ctx context.Context, contentHash string) ([]byte, error) {
	return f.c.GetArtifactBytes(ctx, contentHash)
}

func (r *Runner) applyStep(ctx context.Context, loader *execasset.Loader, step matcher.Entry, execID string, execRev int, artifactPath string) error {
	// Bundle engine refs (ext.<pack>:<engineId>) resolve through the pack
	// bundle, not the executor registry row, which is keyed by pack id.
	if packID, _, ok := strings.Cut(execID, ":"); ok {
		if !strings.HasPrefix(packID, "ext.") {
			return fmt.Errorf("executor %s@%d: bundle engine refs must be ext.<pack>:<engineId> (fail-closed)", execID, execRev)
		}
		return r.applyBundleEngine(ctx, step, execID, execRev, artifactPath)
	}
	if execID == selfUpdateExecutorID {
		return r.applySelfUpdate(ctx, step, artifactPath)
	}

	asset, err := loader.Resolve(ctx, execID, execRev)
	if err != nil {
		return fmt.Errorf("load executor %s@%d: %w", execID, execRev, err)
	}
	log.Printf("executor: loaded %s@%d source=%s hash=%s", execID, execRev, asset.Source, asset.ContentHash)

	// AGENT_PACK_TRUST makes signed archive packs the only executable ext.*
	// form. A legacy manifest/wasm ext.* asset has no signature surface, so a
	// control-plane format downgrade must not bypass the trust requirement.
	if strings.HasPrefix(execID, "ext.") && packTrustConfigured() && asset.Format != "archive" {
		return fmt.Errorf("executor %s@%d: AGENT_PACK_TRUST requires a signed archive pack; legacy format %q is rejected (fail-closed)",
			execID, execRev, asset.Format)
	}

	switch asset.Format {
	case "archive":
		if !strings.HasPrefix(execID, "ext.") {
			return fmt.Errorf("executor %s@%d: archive assets are only supported for ext.* packs (fail-closed)", execID, execRev)
		}
		return fmt.Errorf("executor %s@%d: bundle requires engine id (use %s:<engineId>; fail-closed)", execID, execRev, execID)
	case "manifest", "":
		prog, err := execasset.ParseProgram(asset.Bytes)
		if err != nil {
			return err
		}
		secrets := r.Secrets
		if secrets == nil {
			secrets = execasset.SecretsFromEnv()
		}
		host := r.HostParams
		if host == nil {
			host = execasset.HostParamsFromEnv()
		}
		params, rawParams, err := mergeProgramParams(prog, step, host, secrets)
		if err != nil {
			return err
		}
		if err := r.preflightProgram(ctx, prog, rawParams); err != nil {
			return err
		}
		stepCtx := execasset.StepContext{
			EntryID:         step.ID,
			EntryRev:        step.Rev,
			ContentHash:     step.ContentHash,
			ArtifactPath:    artifactPath,
			Params:          params,
			RawParams:       rawParams,
			EnabledPacks:    r.resolvedPacks(),
			InteractiveHost: step.Start == "interactive",
			Tools:           r,
			Evidence:        r,
		}
		if wasmrun.HandlerExecutionEnabled() {
			stepCtx.Handler = r
		}
		if err := execasset.RunProgram(ctx, prog, stepCtx); err != nil {
			return err
		}
		return applyAdvances(ctx, r.Store, step)
	case "wasm":
		if err := validateWasmAsset(execID, execRev, asset.Bytes); err != nil {
			return err
		}
		secrets := r.Secrets
		if secrets == nil {
			secrets = execasset.SecretsFromEnv()
		}
		host := r.HostParams
		if host == nil {
			host = execasset.HostParamsFromEnv()
		}
		params, err := execasset.MergeParams(map[string]any{}, step.Params, host, secrets)
		if err != nil {
			return fmt.Errorf("params: %w", err)
		}
		pj, err := json.Marshal(params)
		if err != nil {
			return fmt.Errorf("params encode: %w", err)
		}
		if err := wasmrun.Run(ctx, execID, execRev, asset.Bytes, pj); err != nil {
			return err
		}
		return applyAdvances(ctx, r.Store, step)
	default:
		return fmt.Errorf("unsupported executor format %q for %s@%d", asset.Format, execID, execRev)
	}
}

func (r *Runner) applyBundleEngine(ctx context.Context, step matcher.Entry, execID string, execRev int, artifactPath string) (err error) {
	metrics.Inc("relando_agent_bundle_engine_invocations_total")
	defer func() {
		if err != nil {
			metrics.Inc("relando_agent_bundle_engine_failures_total")
		}
	}()
	packID, localID, ok := strings.Cut(execID, ":")
	if !ok || packID == "" || localID == "" || strings.Contains(localID, ":") {
		return fmt.Errorf("executor %s@%d: bundle requires engine id (use ext.<pack>:<engineId>; fail-closed)", execID, execRev)
	}
	packRev := r.pinnedPackRev(packID)
	if packRev == 0 {
		packRev = execRev
	}
	if packRev == 0 {
		packRev = 1
	}

	// The handler loader carries the host-local pack trust store and the /due
	// signatures registered by BuildIndex; a fresh untrusted loader here would
	// bypass AGENT_PACK_TRUST (ADR-0010 §10, F3).
	loader, err := r.handlerLoader()
	if err != nil {
		return fmt.Errorf("load bundle engine %s: %w", execID, err)
	}
	bundle, err := loader.Load(ctx, packID, packRev)
	if err != nil {
		return fmt.Errorf("load bundle engine %s: %w", execID, err)
	}
	log.Printf("executor: loaded bundle engine %s pack=%s@%d hash=%s", execID, bundle.Manifest.ID, bundle.Manifest.Rev, bundle.Hash)
	engine, err := packruntime.ResolveEngine(bundle, execID)
	if err != nil {
		return err
	}

	secrets := r.Secrets
	if secrets == nil {
		secrets = execasset.SecretsFromEnv()
	}
	host := r.HostParams
	if host == nil {
		host = execasset.HostParamsFromEnv()
	}

	if engine.IsProgram {
		prog, err := execasset.ParseProgram(engine.Bytes)
		if err != nil {
			return fmt.Errorf("bundle engine %s: %w", execID, err)
		}
		params, rawParams, err := mergeProgramParams(prog, step, host, secrets)
		if err != nil {
			return err
		}
		if err := r.preflightProgram(ctx, prog, rawParams); err != nil {
			return err
		}
		stepCtx := execasset.StepContext{
			EntryID:         step.ID,
			EntryRev:        step.Rev,
			ContentHash:     step.ContentHash,
			ArtifactPath:    artifactPath,
			Params:          params,
			RawParams:       rawParams,
			EnabledPacks:    r.resolvedPacks(),
			InteractiveHost: step.Start == "interactive",
			Tools:           r,
			Evidence:        r,
		}
		if wasmrun.HandlerExecutionEnabled() {
			stepCtx.Handler = r
		}
		if err := execasset.RunProgram(ctx, prog, stepCtx); err != nil {
			return err
		}
		return applyAdvances(ctx, r.Store, step)
	}

	if err := validateWasmAsset(execID, bundle.Manifest.Rev, engine.Bytes); err != nil {
		return err
	}
	params, err := execasset.MergeParams(map[string]any{}, step.Params, host, secrets)
	if err != nil {
		return fmt.Errorf("params: %w", err)
	}
	payload, err := packruntime.BuildEngineEnvelope(bundle, engine, packruntime.EntryRef{
		ID:          step.ID,
		Rev:         step.Rev,
		ContentHash: step.ContentHash,
	}, params, packruntime.CurrentHostInfo())
	if err != nil {
		return err
	}
	imports, err := bundleModuleImports(bundle.Manifest, engine.Module, engine.Capabilities)
	if err != nil {
		return fmt.Errorf("bundle engine %s: %w", execID, err)
	}
	broker := capability.NewBroker(capability.BrokerOptions{
		Profile: r.handlerProfile(),
		Entry: capability.Entry{
			ID:           engine.ID,
			Op:           engine.ID,
			PackRef:      fmt.Sprintf("%s@%d", bundle.Manifest.ID, bundle.Manifest.Rev),
			Capabilities: engine.Capabilities,
			Params:       params,
		},
		Secrets:  r.secrets(),
		Evidence: capability.NewEvidenceStore(capability.DefaultEvidenceDir()),
	})
	out, err := r.invokePackWasm(ctx, wasmrun.Invocation{
		ExecID:     engine.ID,
		ExecRev:    bundle.Manifest.Rev,
		Entrypoint: engine.Export,
		Code:       engine.Bytes,
		Params:     payload,
		Imports:    imports,
		Broker:     broker,
	}, invocationHighRisk(engine.Capabilities, imports), !r.HandlerIndex.PackSigned(bundle.Manifest.ID))
	if err != nil {
		return fmt.Errorf("bundle engine %s: %w", execID, err)
	}
	log.Printf("executor: bundle engine %s ok logs=%d resultHash=%s", engine.ID, len(out.Logs), sha256Hex(out.Result))
	return applyAdvances(ctx, r.Store, step)
}

// packTrustWarning keeps the unsigned-mode notice to one line per process.
var packTrustWarning sync.Once

// packTrustConfigured reports whether AGENT_PACK_TRUST is set. The value is
// parsed by PrepareHandlerRuntime; this guard only closes the legacy ext.*
// whole-executor path when trust mode is requested.
func packTrustConfigured() bool {
	return strings.TrimSpace(os.Getenv("AGENT_PACK_TRUST")) != ""
}

// PrepareHandlerRuntime builds the handler binding index from /due enabled
// packs (ADR-0010 §3, §7). A build failure is logged and leaves HandlerIndex
// nil: unrelated native and legacy steps keep running, while handler-backed
// ops fail closed with a clear "no handler index" error.
//
// AGENT_PACK_TRUST enables host-local pack signature enforcement (ADR-0010
// §10, F3): archive bundles must carry a valid /due signature. Unset keeps
// legacy behavior and logs a one-time warning.
func (r *Runner) PrepareHandlerRuntime(ctx context.Context, packs []engineclient.EnabledPack) error {
	profile := r.HandlerProfile
	if profile == nil {
		loaded, err := capability.LoadProfileFromEnv()
		if err != nil {
			r.HandlerIndex = nil
			return fmt.Errorf("handler profile: %w", err)
		}
		profile = loaded
		r.HandlerProfile = profile
	}
	assets := r.loader()
	var loader *packruntime.Loader
	if rawTrust := strings.TrimSpace(os.Getenv("AGENT_PACK_TRUST")); rawTrust == "" {
		packTrustWarning.Do(func() {
			log.Printf("executor: AGENT_PACK_TRUST is unset; pack signatures are not enforced (legacy/lab behavior)")
		})
		loader = packruntime.NewLoader(assets)
	} else {
		trust, err := packsig.ParseTrust(rawTrust)
		if err != nil {
			r.HandlerIndex = nil
			r.HandlerLoader = nil
			r.HandlerRuntimeErr = fmt.Errorf("AGENT_PACK_TRUST: %w", err)
			log.Printf("executor: invalid AGENT_PACK_TRUST; pack handlers and bundle engines fail closed: %v", r.HandlerRuntimeErr)
			return r.HandlerRuntimeErr
		}
		loader = packruntime.NewLoaderWithTrust(assets, trust, true)
	}
	r.HandlerRuntimeErr = nil
	r.HandlerLoader = loader
	metrics.SetGauge("relando_agent_handler_packs", int64(len(packs)))
	if strings.TrimSpace(os.Getenv("AGENT_PACK_TRUST")) == "" {
		metrics.SetLabel("pack_trust", "optional")
	} else {
		metrics.SetLabel("pack_trust", "required")
	}
	index, err := packruntime.BuildIndex(ctx, packs, loader)
	if err != nil {
		r.HandlerIndex = nil
		log.Printf("executor: handler index build failed (handler-backed ops fail closed): %v", err)
		return err
	}
	r.HandlerIndex = index
	if len(packs) > 0 {
		log.Printf("executor: handler index ready packs=%d", len(packs))
	}
	return nil
}

func (r *Runner) handlerProfile() *capability.Profile {
	if r.HandlerProfile != nil {
		return r.HandlerProfile
	}
	profile, err := capability.LoadProfileFromEnv()
	if err != nil {
		log.Printf("executor: handler profile load failed (default deny): %v", err)
		return &capability.Profile{}
	}
	r.HandlerProfile = profile
	return profile
}

func (r *Runner) secrets() map[string]string {
	if r.Secrets != nil {
		return r.Secrets
	}
	return execasset.SecretsFromEnv()
}

func (r *Runner) handlerLoader() (*packruntime.Loader, error) {
	if r.HandlerRuntimeErr != nil {
		return nil, r.HandlerRuntimeErr
	}
	if r.HandlerLoader != nil {
		return r.HandlerLoader, nil
	}
	if packTrustConfigured() {
		return nil, fmt.Errorf("AGENT_PACK_TRUST is configured but the handler runtime is not prepared (fail-closed)")
	}
	r.HandlerLoader = packruntime.NewLoader(r.loader())
	return r.HandlerLoader, nil
}

// invocationHighRisk implements the isolation routing trigger (ADR-0010
// isolation review §4): entry capabilities or module imports intersect
// {tool_run, store_exec, net_http, net_tcp}.
func invocationHighRisk(caps []packmanifest.Capability, imports []packmanifest.Capability) bool {
	return handlerhost.HighRiskCaps(caps) || handlerhost.HighRiskCaps(imports)
}

// unsignedIsolationWarning keeps the unsigned-mode notice to one line per
// process.
var unsignedIsolationWarning sync.Once

// invokePackWasm runs one handler/bundle-engine invocation through the
// resolved isolation route: in-process wazero (default) or the subprocess
// handler host. Unsigned packs and high-risk capabilities/imports route to the
// child in auto mode. Missing child binaries and invalid isolation
// configuration fail closed; the AGENT_PACK_HANDLERS gate stays the outer
// feature gate.
func (r *Runner) invokePackWasm(ctx context.Context, inv wasmrun.Invocation, highRisk, unsigned bool) (wasmrun.Outcome, error) {
	if err := wasmrun.RequireHandlerExecution(); err != nil {
		metrics.Inc("relando_agent_wasm_failures_total")
		return wasmrun.Outcome{}, err
	}
	mode, err := r.Isolation.Resolve(highRisk, unsigned)
	if err != nil {
		metrics.Inc("relando_agent_wasm_failures_total")
		metrics.Inc("relando_agent_handler_isolation_failures_total")
		return wasmrun.Outcome{}, fmt.Errorf("handler isolation: %w", err)
	}
	// High-risk and unsigned routes require the full platform OS sandbox: the
	// AppContainer + job object on Windows, and user/mount/net namespaces +
	// minimal chroot + seccomp + cgroup v2 on Linux. The child host fails
	// closed when a required facility cannot be applied.
	inv.RequireOSLimits = highRisk || unsigned
	if mode != handlerhost.ModeSubprocess {
		if unsigned {
			unsignedIsolationWarning.Do(func() {
				log.Printf("handler isolation: WARNING unsigned pack %s runs in-process (AGENT_HANDLER_ISOLATION=inprocess lab override; production requires auto/subprocess)", inv.ExecID)
			})
		}
		return wasmrun.Invoke(ctx, inv)
	}
	metrics.Inc("relando_agent_handler_subprocess_invocations_total")
	runner, err := r.subprocessRunner()
	if err != nil {
		metrics.Inc("relando_agent_wasm_failures_total")
		metrics.Inc("relando_agent_handler_isolation_failures_total")
		return wasmrun.Outcome{}, err
	}
	return runner.Run(ctx, inv)
}

// subprocessRunner returns the injected or lazily built handler host.
func (r *Runner) subprocessRunner() (handlerhost.Runner, error) {
	if r.HandlerHost != nil {
		return r.HandlerHost, nil
	}
	if r.hostRunner == nil {
		path := strings.TrimSpace(r.Isolation.HostPath)
		if path == "" {
			return nil, fmt.Errorf("handler isolation subprocess selected but %s is not configured (fail-closed)", handlerhost.EnvHostPath)
		}
		r.hostRunner = &handlerhost.Host{Path: path, MemoryLimitMB: r.Isolation.MemoryLimitMB, SandboxPolicy: r.Isolation.SandboxPolicy}
	}
	return r.hostRunner, nil
}

// childPreflight routes module compilation to the subprocess host for
// handlers the isolation config selects (review §5): the Agent performs
// structural checks only and never compiles untrusted modules itself.
func (r *Runner) childPreflight(handler packruntime.HandlerRef, imports []packmanifest.Capability) (packruntime.ModulePreflight, error) {
	mode, err := r.Isolation.Resolve(invocationHighRisk(handler.Capabilities, imports), !handler.PackSigned)
	if err != nil {
		return nil, fmt.Errorf("handler isolation: %w", err)
	}
	if mode != handlerhost.ModeSubprocess {
		return nil, nil
	}
	runner, err := r.subprocessRunner()
	if err != nil {
		return nil, err
	}
	return runner, nil
}

// mergeProgramParams builds the resolved legacy param set and the unresolved
// handler param set. A program that routes ops to pack handlers must not fail
// the whole step because the Agent cannot resolve a secretRef: the guest
// resolves it lazily through env.secret_get (ADR-0010 §6). Legacy programs
// without handler ops keep the resolved fail-closed behavior.
func mergeProgramParams(prog execasset.Program, step matcher.Entry, host map[string]any, secrets map[string]string) (map[string]any, map[string]any, error) {
	raw := execasset.MergeRawParams(prog.Params, step.Params, nil)
	resolved, err := execasset.MergeParams(prog.Params, step.Params, host, secrets)
	if err != nil {
		if !wasmrun.HandlerExecutionEnabled() || !programNeedsHandlers(prog) {
			return nil, nil, fmt.Errorf("params: %w", err)
		}
		log.Printf("executor: handler program carries unresolved secretRef params; guest resolves them via env.secret_get: %v", err)
		return raw, raw, nil
	}
	return resolved, raw, nil
}

func programNeedsHandlers(prog execasset.Program) bool {
	for _, statement := range prog.Statements {
		op := strings.TrimSpace(statement.Op)
		if strings.HasPrefix(op, "ext.") {
			return true
		}
		if core, ok := opcatalog.Lookup(op); ok && core.Class == opcatalog.ClassHandlerBacked {
			return true
		}
	}
	return false
}

// preflightProgram resolves every handler-backed statement and verifies every
// required bundle module before statement 0 (ADR-0010 §7). When the handler
// feature gate is off the legacy stubs run unchanged, so preflight is skipped.
func (r *Runner) preflightProgram(ctx context.Context, prog execasset.Program, baseParams map[string]any) error {
	if !wasmrun.HandlerExecutionEnabled() {
		return nil
	}
	loader, err := r.handlerLoader()
	if err != nil {
		return err
	}
	return packruntime.PreflightProgram(ctx, prog, packruntime.PreflightOptions{
		BaseParams:     baseParams,
		Index:          r.HandlerIndex,
		Checker:        r.handlerProfile(),
		Loader:         loader,
		ChildPreflight: r.childPreflight,
	})
}

// handlerEnvelope is the ADR-0010 §4 payload for pack handler invocations.
type handlerEnvelope struct {
	ABI     int                  `json:"abi"`
	Kind    string               `json:"kind"`
	Op      string               `json:"op"`
	Handler handlerInfo          `json:"handler"`
	Entry   packruntime.EntryRef `json:"entry"`
	Params  map[string]any       `json:"params"`
	Host    packruntime.HostInfo `json:"host"`
}

type handlerInfo struct {
	ID       string `json:"id"`
	PackID   string `json:"packId"`
	PackRev  int    `json:"packRev"`
	PackHash string `json:"packHash"`
}

func buildHandlerEnvelope(op string, handler packruntime.HandlerRef, bundle *packmanifest.Bundle, entry packruntime.EntryRef, params map[string]any) ([]byte, error) {
	if bundle == nil {
		return nil, fmt.Errorf("handler %s: nil bundle (fail-closed)", handler)
	}
	if params == nil {
		params = map[string]any{}
	}
	envelope := handlerEnvelope{
		ABI:  packmanifest.SupportedGuestABI,
		Kind: "handler",
		Op:   op,
		Handler: handlerInfo{
			ID:       handler.HandlerID,
			PackID:   handler.PackID,
			PackRev:  handler.PackRev,
			PackHash: bundle.Hash,
		},
		Entry:  entry,
		Params: params,
		Host:   packruntime.CurrentHostInfo(),
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("handler %s: marshal envelope: %w", handler, err)
	}
	return data, nil
}

// RunHandler implements execasset.HandlerRunner: it resolves the effective
// handler, loads and verifies its bundle module, and invokes the guest ABI
// behind the AGENT_PACK_HANDLERS gate and capability broker (ADR-0010 §3–§7).
func (r *Runner) RunHandler(ctx context.Context, op string, params map[string]any, step execasset.StepContext) (err error) {
	metrics.Inc("relando_agent_handler_invocations_total")
	defer func() {
		if err != nil {
			metrics.Inc("relando_agent_handler_failures_total")
		}
	}()
	if err := wasmrun.RequireHandlerExecution(); err != nil {
		return err
	}
	if r.HandlerIndex == nil {
		return fmt.Errorf("op %q: handler runtime not prepared (no handler index; fail-closed)", op)
	}
	profile := r.handlerProfile()
	handler, err := r.HandlerIndex.Resolve(op, params, profile)
	if err != nil {
		return err
	}
	// A stale index must not resurrect a pack that /due no longer pins: the
	// enabled set is authoritative for the current tick (ADR-0010 §7).
	if _, enabled := r.resolvedPacks()[handler.PackID]; !enabled {
		return fmt.Errorf("handler %s: pack %q not enabled (fail-closed)", handler, handler.PackID)
	}
	loader, err := r.handlerLoader()
	if err != nil {
		return fmt.Errorf("handler %s: %w", handler, err)
	}
	bundle, err := loader.Load(ctx, handler.PackID, handler.PackRev)
	if err != nil {
		return fmt.Errorf("handler %s: load bundle: %w", handler, err)
	}
	if handler.PackHash != "" && !strings.EqualFold(handler.PackHash, bundle.Hash) {
		return fmt.Errorf("handler %s: bundle hash %s disagrees with provides pin %s (fail-closed)", handler, bundle.Hash, handler.PackHash)
	}
	declared, ok := findBundleHandler(bundle.Manifest, handler.HandlerID)
	if !ok {
		return fmt.Errorf("handler %s: provides declares it but the bundle manifest does not (fail-closed)", handler)
	}
	if declared.Op != handler.Op {
		return fmt.Errorf("handler %s: provides op %q disagrees with manifest op %q (fail-closed)", handler, handler.Op, declared.Op)
	}
	if !sameHandlerCapabilities(declared.Capabilities, handler.Capabilities) {
		return fmt.Errorf("handler %s: provides capabilities disagree with the manifest (fail-closed)", handler)
	}
	if strings.HasSuffix(declared.Module, ".json") {
		return fmt.Errorf("handler %s: module %q must be wasm (fail-closed)", handler, declared.Module)
	}
	code, err := bundle.Module(declared.Module)
	if err != nil {
		return fmt.Errorf("handler %s: %w", handler, err)
	}
	imports, err := bundleModuleImports(bundle.Manifest, declared.Module, handler.Capabilities)
	if err != nil {
		return fmt.Errorf("handler %s: %w", handler, err)
	}
	export := declared.Export
	if export == "" {
		export = packmanifest.DefaultExport
	}
	payload, err := buildHandlerEnvelope(op, handler, bundle, packruntime.EntryRef{
		ID:          step.EntryID,
		Rev:         step.EntryRev,
		ContentHash: step.ContentHash,
	}, params)
	if err != nil {
		return err
	}
	broker := capability.NewBroker(capability.BrokerOptions{
		Profile: profile,
		Entry: capability.Entry{
			ID:           handler.HandlerID,
			Op:           op,
			PackRef:      handler.PackRef(),
			Capabilities: handler.Capabilities,
			Secrets:      declared.Secrets,
			Params:       params,
		},
		Secrets:  r.secrets(),
		Evidence: capability.NewEvidenceStore(capability.DefaultEvidenceDir()),
	})
	out, err := r.invokePackWasm(ctx, wasmrun.Invocation{
		ExecID:     handler.HandlerID,
		ExecRev:    handler.PackRev,
		Entrypoint: export,
		Code:       code,
		Params:     payload,
		Imports:    imports,
		Broker:     broker,
	}, invocationHighRisk(handler.Capabilities, imports), !handler.PackSigned)
	if err != nil {
		return fmt.Errorf("handler %s op %q: %w", handler, op, err)
	}
	log.Printf("executor: handler %s op=%q ok logs=%d resultHash=%s", handler, op, len(out.Logs), sha256Hex(out.Result))
	return nil
}

// RunTool implements execasset.ToolRunner through the capability tool broker:
// the host profile must grant tool_run and allowlist the executable.
func (r *Runner) RunTool(ctx context.Context, tool string, args []string) ([]byte, error) {
	broker := capability.NewBroker(capability.BrokerOptions{
		Profile: r.handlerProfile(),
		Entry: capability.Entry{
			ID:           "invoke_tool",
			Op:           "invoke_tool",
			Capabilities: []packmanifest.Capability{packmanifest.CapToolRun},
		},
		Secrets: r.secrets(),
	})
	return broker.RunTool(ctx, tool, args)
}

// WriteEvidence implements execasset.EvidenceWriter with the local
// content-addressed evidence store (ADR-0010 §6.5).
func (r *Runner) WriteEvidence(_ context.Context, kind string, data []byte) (string, error) {
	ref, err := capability.NewEvidenceStore(capability.DefaultEvidenceDir()).Put(kind, data)
	if err != nil {
		return "", err
	}
	return ref.Hash, nil
}

func findBundleHandler(manifest packmanifest.Manifest, id string) (packmanifest.Handler, bool) {
	for _, handler := range manifest.Handlers {
		if handler.ID == id {
			return handler, true
		}
	}
	return packmanifest.Handler{}, false
}

func sameHandlerCapabilities(declared []string, resolved []packmanifest.Capability) bool {
	if len(declared) != len(resolved) {
		return false
	}
	set := make(map[string]struct{}, len(declared))
	for _, name := range declared {
		set[name] = struct{}{}
	}
	for _, cap := range resolved {
		if _, ok := set[string(cap)]; !ok {
			return false
		}
	}
	return true
}

// bundleModuleImports returns the module's declared capability imports when the
// manifest has a modules entry (hybrid modules import the union), falling back
// to the entry capabilities for single-use modules (ADR-0010 §4).
func bundleModuleImports(manifest packmanifest.Manifest, modulePath string, fallback []packmanifest.Capability) ([]packmanifest.Capability, error) {
	for _, module := range manifest.Modules {
		if module.Path != modulePath {
			continue
		}
		out := make([]packmanifest.Capability, 0, len(module.Imports))
		for _, name := range module.Imports {
			cap, ok := packmanifest.ParseCapability(name)
			if !ok {
				return nil, fmt.Errorf("module %q: unknown capability %q (fail-closed)", modulePath, name)
			}
			out = append(out, cap)
		}
		return out, nil
	}
	return fallback, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// pinnedPackRev returns the /due pinned rev for an enabled pack when known.
// The pin is authoritative over the catalog's executorRef rev.
func (r *Runner) pinnedPackRev(packID string) int {
	prefix := packID + "@"
	best := 0
	for key := range r.ExpectedPackHashes {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rev, err := strconv.Atoi(strings.TrimPrefix(key, prefix))
		if err == nil && rev > best {
			best = rev
		}
	}
	return best
}

func (r *Runner) prepareArtifact(ctx context.Context, step matcher.Entry) (string, error) {
	// Prefer catalog artifact; fall back to lab env helpers.
	uri := step.ArtifactURI
	hash := step.ContentHash
	if uri == "" {
		uri = os.Getenv("AGENT_ARTIFACT_URI")
	}
	if hash == "" {
		hash = os.Getenv("AGENT_ARTIFACT_HASH")
	}
	if uri == "" && hash != "" {
		uri = "/api/rm/v1/artifacts/" + hash + "/blob"
	}
	if uri == "" || r.Client == nil {
		return "", nil
	}
	dir := r.ArtifactsDir
	if dir == "" {
		dir = os.TempDir()
	}
	token := safeFileToken(hash)
	if token == "" {
		token = safeFileToken(step.ID)
	}
	if token == "" {
		token = "artifact"
	}
	dest := filepath.Join(dir, token+".bin")
	log.Printf("executor: download artifact for %s → %s", step.ID, dest)
	if err := r.Client.DownloadArtifact(ctx, uri, hash, dest); err != nil {
		return "", err
	}
	return dest, nil
}

func safeFileToken(s string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '_'
	}, strings.TrimSpace(s))
}

func wantsReboot(step matcher.Entry) bool {
	if v, ok := step.Advances["rebootPending"]; ok {
		switch t := v.(type) {
		case bool:
			return t
		case string:
			return t == "true" || t == "1"
		}
	}
	// Lab: AGENT_REBOOT_AFTER=<entryId> forces a checkpoint after that step.
	if os.Getenv("AGENT_REBOOT_AFTER") == step.ID {
		return true
	}
	return false
}

func applyAdvances(ctx context.Context, st *store.Store, step matcher.Entry) error {
	// Synthetic OpsJob steps never advance catalog journal state or entryApplied.
	if strings.HasPrefix(step.ID, "ops:") {
		return nil
	}
	rev := step.Rev
	if rev <= 0 {
		rev = 1
	}
	if err := st.RecordAppliedEntry(ctx, step.ID, rev, step.ContentHash); err != nil {
		return err
	}
	if len(step.Advances) == 0 {
		log.Printf("executor: %s recorded in journal_entries (no dim advances)", step.ID)
		return nil
	}
	for dim, val := range step.Advances {
		if dim == "rebootPending" {
			continue
		}
		if err := st.SetJournalDim(ctx, dim, val); err != nil {
			return err
		}
		log.Printf("executor: journal %s := %v", dim, val)
	}
	return nil
}

// PrefetchEnabledPacks hybrid-loads Gallery-pinned packs into the executor cache on demand.
// Note: oneTick no longer blocks unrelated steps on PrefetchEnabledPacks; packs resolve lazily per-step.
func (r *Runner) PrefetchEnabledPacks(ctx context.Context, packs []execasset.PackRef) error {
	if len(packs) == 0 {
		return nil
	}
	loader := r.loader()
	if loader.EnabledPacks == nil {
		loader.EnabledPacks = map[string]struct{}{}
	}
	if loader.ExpectedHashes == nil {
		loader.ExpectedHashes = map[string]string{}
	}
	for _, p := range packs {
		id := strings.TrimSpace(p.ID)
		if id != "" {
			loader.EnabledPacks[id] = struct{}{}
			if p.ContentHash != "" {
				rev := p.Rev
				if rev == 0 {
					rev = 1
				}
				loader.ExpectedHashes[fmt.Sprintf("%s@%d", id, rev)] = p.ContentHash
			}
		}
	}
	for _, p := range packs {
		if strings.TrimSpace(p.ID) == "" {
			continue
		}
		rev := p.Rev
		if rev == 0 {
			rev = 1
		}
		a, err := loader.Resolve(ctx, p.ID, rev)
		if err != nil {
			return fmt.Errorf("enabled pack %s@%d: %w", p.ID, rev, err)
		}
		log.Printf("executor: pack %s@%d ready source=%s hash=%s", a.ID, a.Rev, a.Source, a.ContentHash)
	}
	return nil
}

func EnqueuePlan(ctx context.Context, st *store.Store, steps []matcher.Entry, planConfirmed bool) error {
	if err := validatePlanStartModes(steps); err != nil {
		return err
	}
	if err := st.ClearQueue(ctx); err != nil {
		return err
	}
	planNeedsConfirm := anyStepRequiresConfirm(steps)
	for _, step := range steps {
		state := "queued"
		if planNeedsConfirm && !planConfirmed {
			state = "pending-confirm"
		}
		adv, _ := json.Marshal(step.Advances)
		params, _ := json.Marshal(step.Params)
		if step.Params == nil {
			params = []byte("{}")
		}
		execID := step.ExecutorID
		if execID == "" {
			execID = "exec.statement_batch"
		}
		execRev := step.ExecutorRev
		if execRev == 0 {
			execRev = 1
		}
		if _, err := st.Enqueue(ctx, store.QueueItem{
			EntryID: step.ID, Family: step.Family, StartMode: step.Start,
			Executor: execID, ExecutorRev: execRev, AdvancesJSON: adv, ParamsJSON: params, State: state,
		}); err != nil {
			return err
		}
	}
	return nil
}

// OpsJob is a control-plane OpsJob row the Agent can Apply (ADR-0004 preferred executor path).
type OpsJob struct {
	OpsID       string
	State       string
	ExecutorID  string
	ExecutorRev int
	Params      map[string]any
	ArchiveURI  string
	ArchiveHash string
	Entrypoint  string
}

// ParseOpsJobs maps /due opsJobs maps into typed rows.
func ParseOpsJobs(raw []map[string]any) []OpsJob {
	out := make([]OpsJob, 0, len(raw))
	for _, m := range raw {
		j := OpsJob{State: strField(m, "state")}
		j.OpsID = strField(m, "opsId")
		j.ArchiveURI = strField(m, "archiveUri")
		j.ArchiveHash = strField(m, "archiveHash")
		j.Entrypoint = strField(m, "entrypoint")
		if ref, ok := m["executorRef"].(map[string]any); ok {
			j.ExecutorID = strField(ref, "id")
			switch v := ref["rev"].(type) {
			case float64:
				j.ExecutorRev = int(v)
			case int:
				j.ExecutorRev = v
			case json.Number:
				n, _ := v.Int64()
				j.ExecutorRev = int(n)
			}
		}
		if p, ok := m["paramsDoc"].(map[string]any); ok {
			j.Params = p
		} else if raw, ok := m["paramsDoc"].(json.RawMessage); ok && len(raw) > 0 {
			_ = json.Unmarshal(raw, &j.Params)
		} else if s, ok := m["paramsDoc"].(string); ok && s != "" {
			_ = json.Unmarshal([]byte(s), &j.Params)
		}
		if j.OpsID != "" {
			out = append(out, j)
		}
	}
	return out
}

func strField(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// ExecuteOps runs pending OpsJobs via the shared executor Apply path (no catalog advances).
// Jobs without executorRef use the archive+entrypoint escape hatch when fully specified.
func (r *Runner) ExecuteOps(ctx context.Context, jobs []OpsJob) error {
	if len(jobs) == 0 {
		return nil
	}
	loader := r.loader()
	for _, job := range jobs {
		if job.State != "" && job.State != "queued" && job.State != "installing" {
			continue
		}
		ok, err := r.Store.TryAcquireLease(ctx, "ops:"+job.OpsID, LeaseTTL())
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("install lease held; cannot run ops %s", job.OpsID)
		}
		if r.Client != nil {
			_ = r.Client.TransitionOps(ctx, job.OpsID, "installing", "")
		}
		evidence, err := r.applyOpsJob(ctx, loader, job)
		_ = r.Store.ReleaseLease(ctx)
		if errors.Is(err, ErrSelfUpdateDeferred) {
			log.Printf("executor: ops %s self-update deferred; the updater will restart the Agent", job.OpsID)
			return nil
		}
		evidenceURI := r.uploadOpsEvidence(ctx, job.OpsID, evidence, err)
		if err != nil {
			if r.Client != nil {
				_ = r.Client.TransitionOps(ctx, job.OpsID, "failed", evidenceURI)
			}
			return fmt.Errorf("ops %s: %w", job.OpsID, err)
		}
		if r.Client != nil {
			if err := r.Client.TransitionOps(ctx, job.OpsID, "succeeded", evidenceURI); err != nil {
				return fmt.Errorf("ops %s report succeeded: %w", job.OpsID, err)
			}
		}
		log.Printf("executor: ops %s succeeded", job.OpsID)
	}
	return nil
}

func (r *Runner) uploadOpsEvidence(ctx context.Context, opsID, output string, runErr error) string {
	if r.Client == nil {
		return ""
	}
	var sb strings.Builder
	_, _ = fmt.Fprintf(&sb, "opsId: %s\ntimestamp: %s\n", opsID, time.Now().UTC().Format(time.RFC3339))
	if runErr != nil {
		_, _ = fmt.Fprintf(&sb, "status: failed\nerror: %s\n", runErr.Error())
	} else {
		sb.WriteString("status: succeeded\n")
	}
	if strings.TrimSpace(output) != "" {
		sb.WriteString("\n--- output ---\n")
		sb.WriteString(output)
	}
	uri, err := r.Client.UploadEvidence(ctx, []byte(sb.String()))
	if err != nil {
		return ""
	}
	return uri
}

func (r *Runner) applyOpsJob(ctx context.Context, loader *execasset.Loader, job OpsJob) (string, error) {
	if job.ExecutorID == "" {
		if job.ArchiveURI != "" || job.Entrypoint != "" || job.ArchiveHash != "" {
			return r.applyArchiveEscape(ctx, job)
		}
		return "", fmt.Errorf("ops job missing executorRef (fail-closed)")
	}
	execRev := job.ExecutorRev
	if execRev == 0 {
		execRev = 1
	}
	// Synthetic catalog step — ops do not advance product journal dims.
	step := matcher.Entry{
		ID: "ops:" + job.OpsID, ExecutorID: job.ExecutorID, ExecutorRev: execRev, Params: job.Params,
	}
	err := r.applyStep(ctx, loader, step, job.ExecutorID, execRev, "")
	return fmt.Sprintf("executor=%s@%d", job.ExecutorID, execRev), err
}

func newTransitionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
