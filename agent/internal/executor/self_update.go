package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/fatterdev/relando/agent/internal/selfupdate"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packsig"
)

// ErrSelfUpdateDeferred means the updater has been started and will stop this
// Agent; the current tick must not report a terminal job state. The restarted
// Agent reports the outcome from the self-update state file.
var ErrSelfUpdateDeferred = errors.New("self-update deferred to the updater")

const selfUpdateExecutorID = "exec.self_update"

// applySelfUpdate stages and launches the signed two-phase updater. It never
// runs an unsigned binary and never uninstalls the service (O6 D7).
func (r *Runner) applySelfUpdate(ctx context.Context, step matcher.Entry, artifactPath string) error {
	if os.Getenv("AGENT_SELF_UPDATE") != "1" {
		return fmt.Errorf("self-update disabled (set AGENT_SELF_UPDATE=1 in the lab; fail-closed)")
	}
	if strings.TrimSpace(artifactPath) == "" {
		return fmt.Errorf("self-update: no staged artifact (fail-closed)")
	}
	trustRaw := strings.TrimSpace(os.Getenv("AGENT_PACK_TRUST"))
	if trustRaw == "" {
		return fmt.Errorf("self-update requires AGENT_PACK_TRUST (fail-closed)")
	}
	trust, err := packsig.ParseTrust(trustRaw)
	if err != nil {
		return fmt.Errorf("self-update trust: %w", err)
	}
	contentHash := strings.ToLower(strings.TrimSpace(step.ContentHash))
	if contentHash == "" {
		contentHash = strings.ToLower(strings.TrimSpace(strParam(step.Params, "contentHash")))
	}
	if contentHash == "" {
		return fmt.Errorf("self-update: contentHash is required (fail-closed)")
	}
	sig, err := r.selfUpdateSignature(ctx, step)
	if err != nil {
		return err
	}
	// Verify locally before launching the updater so a bad signature never
	// stops the service; the updater verifies again before its first copy.
	if err := trust.VerifySelfUpdate(contentHash, sig); err != nil {
		return fmt.Errorf("self-update signature: %w", err)
	}
	if got := fileSHA256(artifactPath); got == "" || got != contentHash {
		return fmt.Errorf("self-update staged hash %q does not match %q (fail-closed)", got, contentHash)
	}

	target := strings.TrimSpace(strParam(step.Params, "targetPath"))
	if target == "" {
		target, err = os.Executable()
		if err != nil {
			return fmt.Errorf("self-update target: %w", err)
		}
	}
	backup := target + ".previous"
	statePath := strings.TrimSpace(os.Getenv("AGENT_SELF_UPDATE_STATE"))
	if statePath == "" {
		statePath = "self-update.state.json"
	}
	healthURL := strings.TrimSpace(os.Getenv("AGENT_SELF_UPDATE_HEALTH_URL"))
	if healthURL == "" {
		healthURL = strings.TrimSpace(strParam(step.Params, "healthURL"))
	}
	if healthURL == "" {
		return fmt.Errorf("self-update health URL is required (AGENT_SELF_UPDATE_HEALTH_URL; fail-closed)")
	}
	updaterPath := strings.TrimSpace(os.Getenv("AGENT_SELF_UPDATE_UPDATER"))
	if updaterPath == "" {
		exe, _ := os.Executable()
		name := "relando-agent-updater"
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		updaterPath = filepath.Join(filepath.Dir(exe), name)
	}
	if _, err := os.Stat(updaterPath); err != nil {
		return fmt.Errorf("self-update updater binary %s: %w (fail-closed)", updaterPath, err)
	}
	opsID := ""
	if strings.HasPrefix(step.ID, "ops:") {
		opsID = strings.TrimPrefix(step.ID, "ops:")
	}
	mode := strings.TrimSpace(os.Getenv("AGENT_SELF_UPDATE_MODE"))
	if mode == "" {
		mode = "service"
	}
	sigJSON, _ := json.Marshal(sig)
	args := []string{
		"-staged", artifactPath,
		"-target", target,
		"-backup", backup,
		"-state", statePath,
		"-from-version", strings.TrimSpace(strParam(step.Params, "fromVersion")),
		"-to-version", strings.TrimSpace(strParam(step.Params, "toVersion")),
		"-from-hash", strings.TrimSpace(strParam(step.Params, "fromHash")),
		"-to-hash", contentHash,
		"-signature", string(sigJSON),
		"-trust", trustRaw,
		"-health-url", healthURL,
		"-service", envOr("AGENT_SELF_UPDATE_SERVICE", "relando-agent"),
		"-mode", mode,
		"-ops-id", opsID,
		"-host-id", r.HostID,
	}
	if mode == "process" {
		args = append(args, "-command", envOr("AGENT_SELF_UPDATE_COMMAND", ""))
		args = append(args, "-pid-file", envOr("AGENT_SELF_UPDATE_PID_FILE", ""))
	}
	cmd := exec.Command(updaterPath, args...)
	cmd.Env = os.Environ()
	logPath := statePath + ".log"
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
		cmd.Stdout = f
		cmd.Stderr = f
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("self-update launch: %w", err)
	}
	_ = cmd.Process.Release()
	log.Printf("executor: self-update updater launched pid=%d ops=%s target=%s", cmd.Process.Pid, opsID, target)
	return ErrSelfUpdateDeferred
}

func (r *Runner) selfUpdateSignature(ctx context.Context, step matcher.Entry) (packsig.Signature, error) {
	var sig packsig.Signature
	if raw, ok := step.Params["signature"]; ok {
		switch value := raw.(type) {
		case string:
			if err := json.Unmarshal([]byte(value), &sig); err != nil {
				return sig, fmt.Errorf("self-update signature: %w", err)
			}
		case map[string]any:
			encoded, _ := json.Marshal(value)
			if err := json.Unmarshal(encoded, &sig); err != nil {
				return sig, fmt.Errorf("self-update signature: %w", err)
			}
		default:
			return sig, fmt.Errorf("self-update signature has unsupported type %T (fail-closed)", raw)
		}
	}
	if sig.Value == "" {
		hash := strings.TrimSpace(strParam(step.Params, "signatureArtifactHash"))
		if hash == "" {
			return sig, fmt.Errorf("self-update requires a signature or signatureArtifactHash (fail-closed)")
		}
		if r.Client == nil {
			return sig, fmt.Errorf("self-update signature artifact requires the Engine client (fail-closed)")
		}
		data, err := r.Client.GetArtifactBytes(ctx, hash)
		if err != nil {
			return sig, fmt.Errorf("self-update signature artifact: %w", err)
		}
		if err := json.Unmarshal(data, &sig); err != nil {
			return sig, fmt.Errorf("self-update signature artifact: %w", err)
		}
	}
	if err := sig.Validate(); err != nil {
		return sig, err
	}
	return sig, nil
}

// ReportPendingSelfUpdate runs at Agent startup: the updater writes the outcome
// and the restarted Agent reports the OpsJob transition exactly once.
func ReportPendingSelfUpdate(ctx context.Context, client interface {
	UploadEvidence(ctx context.Context, data []byte) (string, error)
	TransitionOpsWithPhase(ctx context.Context, opsID, toState, evidenceURI, phase string) error
}, statePath string) error {
	state, found, err := selfupdate.ReadState(statePath)
	if err != nil || !found || state.Reported || state.OpsID == "" {
		return err
	}
	raw, _ := json.Marshal(state)
	evidenceURI, _ := client.UploadEvidence(ctx, raw)
	toState := "failed"
	phase := string(state.Phase)
	if state.Phase == selfupdate.PhaseHealthy {
		toState = "succeeded"
		phase = "healthy"
	}
	if err := client.TransitionOpsWithPhase(ctx, state.OpsID, toState, evidenceURI, phase); err != nil {
		return err
	}
	state.Reported = true
	return selfupdate.WriteState(statePath, state)
}

func strParam(params map[string]any, key string) string {
	if params == nil {
		return ""
	}
	if v, ok := params[key].(string); ok {
		return v
	}
	return ""
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func fileSHA256(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SelfUpdateStatePath is shared with main for the startup report.
func SelfUpdateStatePath() string {
	if path := strings.TrimSpace(os.Getenv("AGENT_SELF_UPDATE_STATE")); path != "" {
		return path
	}
	return "self-update.state.json"
}
