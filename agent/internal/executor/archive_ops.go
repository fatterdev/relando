package executor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/pkg/archiveio"
)

const maxOpsEvidenceBytes = 64 << 10

// applyArchiveEscape downloads a hashed zip, extracts it, and runs entrypoint
// relative to the extract root (ADR-0004 escape hatch). No Portal inline shell.
func (r *Runner) applyArchiveEscape(ctx context.Context, job OpsJob) (string, error) {
	if job.ArchiveURI == "" || job.ArchiveHash == "" || job.Entrypoint == "" {
		return "", fmt.Errorf("archive escape hatch requires archiveUri, archiveHash, and entrypoint (fail-closed)")
	}
	if r.Client == nil {
		return "", fmt.Errorf("archive escape hatch requires Engine client for download (fail-closed)")
	}
	base := r.ArtifactsDir
	if base == "" {
		base = filepath.Join(os.TempDir(), "relando-ops")
	}
	stage := filepath.Join(base, "ops", safeFileToken(job.OpsID))
	if err := os.RemoveAll(stage); err != nil {
		return "", fmt.Errorf("ops stage cleanup: %w", err)
	}
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return "", err
	}
	zipPath := filepath.Join(stage, "payload.zip")
	if err := r.Client.DownloadArtifact(ctx, job.ArchiveURI, job.ArchiveHash, zipPath); err != nil {
		return "", fmt.Errorf("download ops archive: %w", err)
	}
	root := filepath.Join(stage, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	if err := archiveio.ExtractZipSafe(zipPath, root, archiveio.Limits{}); err != nil {
		return "", err
	}
	entryAbs, err := resolveWithinRoot(root, job.Entrypoint)
	if err != nil {
		return "", err
	}
	return runOpsEntrypoint(ctx, entryAbs, root)
}

func resolveWithinRoot(root, entrypoint string) (string, error) {
	entrypoint = strings.TrimSpace(entrypoint)
	if entrypoint == "" {
		return "", fmt.Errorf("empty entrypoint (fail-closed)")
	}
	if filepath.IsAbs(entrypoint) {
		return "", fmt.Errorf("entrypoint must be relative to archive root (fail-closed)")
	}
	clean := filepath.Clean(entrypoint)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("entrypoint path escape: %q (fail-closed)", entrypoint)
	}
	abs := filepath.Join(root, clean)
	rel, err := filepath.Rel(filepath.Clean(root), abs)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("entrypoint escapes archive root: %q (fail-closed)", entrypoint)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return "", fmt.Errorf("entrypoint missing: %w", err)
	}
	if st.IsDir() {
		return "", fmt.Errorf("entrypoint is a directory (fail-closed)")
	}
	return abs, nil
}

// SanitizedChildEnv strips Agent control-plane credentials and host secrets
// from child process environments.
func SanitizedChildEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		key := kv
		if idx := strings.IndexByte(kv, '='); idx >= 0 {
			key = kv[:idx]
		}
		upper := strings.ToUpper(strings.TrimSpace(key))
		switch {
		case upper == "ENGINE_API_KEY",
			upper == "AGENT_TOKEN",
			upper == "AGENT_SECRETS",
			strings.HasPrefix(upper, "AGENT_SECRET_"):
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runOpsEntrypoint(ctx context.Context, entryAbs, workDir string) (string, error) {
	cmd, err := entrypointCommand(ctx, entryAbs)
	if err != nil {
		return "", err
	}
	cmd.Dir = workDir
	cmd.Env = SanitizedChildEnv(os.Environ())
	capBuf := &boundedBuffer{max: maxOpsEvidenceBytes}
	cmd.Stdout = io.MultiWriter(os.Stdout, capBuf)
	cmd.Stderr = io.MultiWriter(os.Stderr, capBuf)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start entrypoint: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-ctx.Done():
		_ = cmd.Process.Kill()
		return capBuf.String(), ctx.Err()
	case err := <-done:
		if err != nil {
			return capBuf.String(), fmt.Errorf("entrypoint exit: %w", err)
		}
		return capBuf.String(), nil
	case <-time.After(30 * time.Minute):
		_ = cmd.Process.Kill()
		return capBuf.String(), fmt.Errorf("entrypoint timed out (fail-closed)")
	}
}

func entrypointCommand(ctx context.Context, entryAbs string) (*exec.Cmd, error) {
	ext := strings.ToLower(filepath.Ext(entryAbs))
	switch ext {
	case ".ps1":
		if runtime.GOOS != "windows" {
			return nil, fmt.Errorf("entrypoint .ps1 only supported on Windows hosts (fail-closed)")
		}
		return exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-File", entryAbs), nil
	case ".cmd", ".bat":
		if runtime.GOOS != "windows" {
			return nil, fmt.Errorf("entrypoint %s only supported on Windows hosts (fail-closed)", ext)
		}
		return exec.CommandContext(ctx, entryAbs), nil
	case ".sh":
		shell := "sh"
		if _, err := exec.LookPath("bash"); err == nil {
			shell = "bash"
		}
		return exec.CommandContext(ctx, shell, entryAbs), nil
	default:
		// Native binary or shebang script: execute the path directly.
		return exec.CommandContext(ctx, entryAbs), nil
	}
}
