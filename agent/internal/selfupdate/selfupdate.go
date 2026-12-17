// Package selfupdate implements the signed two-phase Agent self-update (O6).
//
// The state machine is deliberately small and testable: stage -> stop -> copy
// -> configure -> start -> probe health -> commit/rollback. It never uninstalls
// the service and never runs an unsigned binary. The trust decision is the
// existing packsig trust store (AGENT_PACK_TRUST), with the domain-separated
// "relando.agent/v1" subject.
package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/packsig"
)

// Phase is the operator-facing self-update state.
type Phase string

const (
	PhaseStaged      Phase = "staged"
	PhaseStopping    Phase = "stopping"
	PhaseCopying     Phase = "copying"
	PhaseConfiguring Phase = "configuring"
	PhaseStarting    Phase = "starting"
	PhaseProbing     Phase = "probing"
	PhaseHealthy     Phase = "healthy"
	PhaseRolledBack  Phase = "rolled-back"
	PhaseFailed      Phase = "failed"
)

// State is the durable self-update record written beside the Agent. The Agent
// reports it as evidence after the restart.
type State struct {
	Phase       Phase     `json:"phase"`
	FromVersion string    `json:"fromVersion,omitempty"`
	ToVersion   string    `json:"toVersion,omitempty"`
	FromHash    string    `json:"fromHash,omitempty"`
	ToHash      string    `json:"toHash,omitempty"`
	Result      string    `json:"result,omitempty"`
	Error       string    `json:"error,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt"`
	// OpsID/JobID identify the Engine control record to report after restart.
	OpsID    string `json:"opsId,omitempty"`
	JobID    string `json:"jobId,omitempty"`
	HostID   string `json:"hostId,omitempty"`
	Reported bool   `json:"reported,omitempty"`
}

// Service is the platform service-manager seam. Production wires sc.exe or
// systemctl; the lab wires a managed child process.
type Service interface {
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
	Copy(from, to string) error
	Config(ctx context.Context, binPath string) error
	ProbeHealth(ctx context.Context, url string) error
}

// Options is one self-update run.
type Options struct {
	StagedPath  string
	TargetPath  string
	BackupPath  string
	StatePath   string
	HealthURL   string
	FromVersion string
	ToVersion   string
	FromHash    string
	ToHash      string
	Signature   packsig.Signature
	Trust       packsig.TrustStore
	Service     Service
	OpsID       string
	JobID       string
	HostID      string
	Now         func() time.Time
	// HealthAttempts/HealthInterval bound the post-start probe.
	HealthAttempts int
	HealthInterval time.Duration
}

// Run executes the two-phase update and returns the final state. A non-nil
// error means the update did not reach healthy; the state still describes the
// rollback/failure for the Agent to report.
func Run(ctx context.Context, opts Options) (State, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	state := State{
		FromVersion: opts.FromVersion,
		ToVersion:   opts.ToVersion,
		FromHash:    strings.ToLower(strings.TrimSpace(opts.FromHash)),
		ToHash:      strings.ToLower(strings.TrimSpace(opts.ToHash)),
		OpsID:       opts.OpsID,
		JobID:       opts.JobID,
		HostID:      opts.HostID,
		UpdatedAt:   now().UTC(),
	}
	fail := func(phase Phase, err error) (State, error) {
		state.Phase = phase
		state.Result = string(phase)
		state.Error = err.Error()
		state.UpdatedAt = now().UTC()
		_ = writeState(opts.StatePath, state)
		return state, err
	}

	// Verify the whole artifact before touching the service (fail-closed).
	if err := verifyArtifact(opts); err != nil {
		return fail(PhaseFailed, err)
	}
	state.Phase = PhaseStaged
	state.UpdatedAt = now().UTC()
	if err := writeState(opts.StatePath, state); err != nil {
		return state, err
	}

	// The backup is the current target; a missing target is a first install,
	// which this path intentionally does not perform.
	if _, err := os.Stat(opts.TargetPath); err != nil {
		return fail(PhaseFailed, fmt.Errorf("current Agent binary is missing: %w (install first)", err))
	}
	if err := opts.Service.Copy(opts.TargetPath, opts.BackupPath); err != nil {
		return fail(PhaseFailed, fmt.Errorf("backup current binary: %w", err))
	}

	state.Phase = PhaseStopping
	state.UpdatedAt = now().UTC()
	_ = writeState(opts.StatePath, state)
	if err := opts.Service.Stop(ctx); err != nil {
		return fail(PhaseFailed, fmt.Errorf("stop service: %w", err))
	}

	state.Phase = PhaseCopying
	state.UpdatedAt = now().UTC()
	_ = writeState(opts.StatePath, state)
	if err := opts.Service.Copy(opts.StagedPath, opts.TargetPath); err != nil {
		return rollback(ctx, opts, state, fmt.Errorf("copy new binary: %w", err), now)
	}

	state.Phase = PhaseConfiguring
	state.UpdatedAt = now().UTC()
	_ = writeState(opts.StatePath, state)
	if err := opts.Service.Config(ctx, opts.TargetPath); err != nil {
		return rollback(ctx, opts, state, fmt.Errorf("configure service: %w", err), now)
	}

	state.Phase = PhaseStarting
	state.UpdatedAt = now().UTC()
	_ = writeState(opts.StatePath, state)
	if err := opts.Service.Start(ctx); err != nil {
		return rollback(ctx, opts, state, fmt.Errorf("start service: %w", err), now)
	}

	state.Phase = PhaseProbing
	state.UpdatedAt = now().UTC()
	_ = writeState(opts.StatePath, state)
	if err := probeWithRetry(ctx, opts); err != nil {
		return rollback(ctx, opts, state, fmt.Errorf("health probe: %w", err), now)
	}

	state.Phase = PhaseHealthy
	state.Result = "healthy"
	state.Error = ""
	state.UpdatedAt = now().UTC()
	if err := writeState(opts.StatePath, state); err != nil {
		return state, err
	}
	return state, nil
}

func rollback(ctx context.Context, opts Options, state State, cause error, now func() time.Time) (State, error) {
	state.Phase = PhaseRolledBack
	state.UpdatedAt = now().UTC()
	_ = writeState(opts.StatePath, state)
	// Stop whatever is running, restore the previous binary, restart and probe.
	_ = opts.Service.Stop(ctx)
	if err := opts.Service.Copy(opts.BackupPath, opts.TargetPath); err != nil {
		state.Phase = PhaseFailed
		state.Error = fmt.Sprintf("%v; rollback copy failed: %v", cause, err)
		state.Result = string(PhaseFailed)
		state.UpdatedAt = now().UTC()
		_ = writeState(opts.StatePath, state)
		return state, fmt.Errorf("%v; rollback copy failed: %w", cause, err)
	}
	_ = opts.Service.Config(ctx, opts.TargetPath)
	if err := opts.Service.Start(ctx); err != nil {
		state.Phase = PhaseFailed
		state.Error = fmt.Sprintf("%v; rollback start failed: %v", cause, err)
		state.Result = string(PhaseFailed)
		state.UpdatedAt = now().UTC()
		_ = writeState(opts.StatePath, state)
		return state, fmt.Errorf("%v; rollback start failed: %w", cause, err)
	}
	if err := probeWithRetry(ctx, opts); err != nil {
		state.Phase = PhaseFailed
		state.Error = fmt.Sprintf("%v; rollback health failed: %v", cause, err)
		state.Result = string(PhaseFailed)
		state.UpdatedAt = now().UTC()
		_ = writeState(opts.StatePath, state)
		return state, fmt.Errorf("%v; rollback health failed: %w", cause, err)
	}
	state.Result = "rolled-back"
	state.Error = cause.Error()
	state.UpdatedAt = now().UTC()
	_ = writeState(opts.StatePath, state)
	return state, cause
}

func verifyArtifact(opts Options) error {
	if opts.Service == nil {
		return fmt.Errorf("self-update: service is required (fail-closed)")
	}
	if strings.TrimSpace(opts.StagedPath) == "" || strings.TrimSpace(opts.TargetPath) == "" || strings.TrimSpace(opts.BackupPath) == "" {
		return fmt.Errorf("self-update: staged/target/backup paths are required (fail-closed)")
	}
	hash := strings.ToLower(strings.TrimSpace(opts.ToHash))
	if hash == "" {
		return fmt.Errorf("self-update: content hash is required (fail-closed)")
	}
	if len(opts.Trust) == 0 {
		return fmt.Errorf("self-update: no trust store configured (fail-closed)")
	}
	if err := opts.Trust.VerifySelfUpdate(hash, opts.Signature); err != nil {
		return fmt.Errorf("self-update signature: %w", err)
	}
	f, err := os.Open(opts.StagedPath)
	if err != nil {
		return fmt.Errorf("self-update staged binary: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("self-update staged binary: %w", err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != hash {
		return fmt.Errorf("self-update staged binary hash %s does not match %s (fail-closed)", got, hash)
	}
	return nil
}

func probeWithRetry(ctx context.Context, opts Options) error {
	if strings.TrimSpace(opts.HealthURL) == "" {
		return fmt.Errorf("self-update: health URL is required (fail-closed)")
	}
	attempts := opts.HealthAttempts
	if attempts <= 0 {
		attempts = 30
	}
	interval := opts.HealthInterval
	if interval <= 0 {
		interval = time.Second
	}
	var last error
	for i := 0; i < attempts; i++ {
		if err := opts.Service.ProbeHealth(ctx, opts.HealthURL); err == nil {
			return nil
		} else {
			last = err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
	}
	return last
}

func writeState(path string, state State) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".self-update-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// ReadState reads a state file. A missing file is (zero, false, nil).
func ReadState(path string) (State, bool, error) {
	if strings.TrimSpace(path) == "" {
		return State{}, false, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	var state State
	if err := json.Unmarshal(data, &state); err != nil {
		return State{}, false, err
	}
	return state, true, nil
}

// WriteState is the exported atomic writer used by the Agent to mark a state
// reported.
func WriteState(path string, state State) error {
	return writeState(path, state)
}

// CopyFile is the shared copy implementation for the platform services.
func CopyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	tmp := to + ".self-update.part"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, to)
}

// HTTPProbe is the shared health probe: 200 means the new Agent is serving.
func HTTPProbe(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("health %s returned %s", url, res.Status)
	}
	return nil
}
