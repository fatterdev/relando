package capability

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// ToolSpec is one validated tool invocation handed to a ToolRunner. Env is
// already sanitized; secrets never reach the child process.
type ToolSpec struct {
	Name           string
	Path           string
	Args           []string
	Env            []string
	Dir            string
	Timeout        time.Duration
	MaxOutputBytes int
}

// ToolOutput is the bounded result of a tool invocation. Truncated reports
// that the runner dropped bytes at the output cap.
type ToolOutput struct {
	Stdout    []byte
	Stderr    []byte
	ExitCode  int
	Truncated bool
}

// ToolRunner executes a validated tool spec. The default implementation uses
// os/exec directly (no shell); tests inject a fake runner.
type ToolRunner interface {
	Run(ctx context.Context, spec ToolSpec) (ToolOutput, error)
}

// ExecToolRunner is the production ToolRunner (direct exec, no shell).
type ExecToolRunner struct{}

// Run implements ToolRunner.
func (ExecToolRunner) Run(ctx context.Context, spec ToolSpec) (ToolOutput, error) {
	runCtx := ctx
	cancel := func() {}
	if spec.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, spec.Timeout)
	}
	defer cancel()

	cmd := exec.CommandContext(runCtx, spec.Path, spec.Args...)
	cmd.Env = spec.Env
	if spec.Dir != "" {
		cmd.Dir = spec.Dir
	}
	limit := spec.MaxOutputBytes
	if limit <= 0 {
		limit = DefaultToolMaxOutputBytes
	}
	stdout := &boundedBuffer{max: limit}
	stderr := &boundedBuffer{max: limit}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	out := ToolOutput{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	out.Truncated = stdout.Truncated() || stderr.Truncated()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			out.ExitCode = exitErr.ExitCode()
		} else {
			out.ExitCode = -1
		}
		if runCtx.Err() != nil {
			return out, fmt.Errorf("tool %q timed out after %s (fail-closed)", spec.Name, spec.Timeout)
		}
		return out, fmt.Errorf("tool %q exit %d: %w", spec.Name, out.ExitCode, err)
	}
	return out, nil
}

// RunTool executes an allowlisted tool through the tool_run policy. The host
// profile must grant tool_run; the tool must be named in profile.tools; flags
// must be allowlisted; pathArgs are resolved inside a configured fs root.
func (b *Broker) RunTool(ctx context.Context, tool string, args []string) ([]byte, error) {
	if !b.granted(packmanifest.CapToolRun) {
		metrics.Inc("relando_agent_broker_denials_total")
		return nil, fmt.Errorf("%w: tool_run not granted to pack %q by host profile", ErrDenied, b.packID())
	}
	metrics.Inc("relando_agent_tool_runs_total")
	policy, ok := b.toolPolicies()[tool]
	if !ok {
		return nil, fmt.Errorf("%w: tool %q not allowlisted for pack %q by host profile", ErrDenied, tool, b.packID())
	}
	finalArgs, err := b.toolArgs(policy, args)
	if err != nil {
		return nil, err
	}
	out, _, err := b.runToolPolicy(ctx, tool, policy, finalArgs)
	return out, err
}

// RunToolFixed executes an allowlisted tool with the manifest's fixed argv. The
// host profile still controls the tool path, timeout, output cap, and
// environment; the fixed args are reviewed as part of the signed pack.
func (b *Broker) RunToolFixed(ctx context.Context, tool string, args []string) ([]byte, error) {
	out, _, err := b.RunToolFixedLimited(ctx, tool, args)
	return out, err
}

// RunToolFixedLimited is RunToolFixed with a truncation flag. Probe runtimes
// must fail closed when the host output cap truncated a value.
func (b *Broker) RunToolFixedLimited(ctx context.Context, tool string, args []string) ([]byte, bool, error) {
	if !b.granted(packmanifest.CapToolRun) {
		metrics.Inc("relando_agent_broker_denials_total")
		return nil, false, fmt.Errorf("%w: tool_run not granted to pack %q by host profile", ErrDenied, b.packID())
	}
	policy, ok := b.toolPolicies()[tool]
	if !ok {
		return nil, false, fmt.Errorf("%w: tool %q not allowlisted for pack %q by host profile", ErrDenied, tool, b.packID())
	}
	finalArgs := append([]string(nil), policy.FixedArgs...)
	for _, arg := range args {
		if strings.ContainsRune(arg, '\x00') {
			return nil, false, fmt.Errorf("%w: tool argument contains NUL (fail-closed)", ErrInvalid)
		}
		finalArgs = append(finalArgs, arg)
	}
	metrics.Inc("relando_agent_tool_runs_total")
	return b.runToolPolicy(ctx, tool, policy, finalArgs)
}

func (b *Broker) runToolPolicy(ctx context.Context, tool string, policy ToolPolicy, args []string) ([]byte, bool, error) {
	runner := b.toolRunner
	if runner == nil {
		runner = ExecToolRunner{}
	}
	maxOutput := policy.MaxOutputBytes
	if maxOutput <= 0 {
		maxOutput = DefaultToolMaxOutputBytes
	}
	spec := ToolSpec{
		Name:           tool,
		Path:           policy.Path,
		Args:           args,
		Env:            SanitizedEnv(os.Environ()),
		Timeout:        policy.TimeoutDuration(),
		MaxOutputBytes: maxOutput,
	}
	out, err := runner.Run(ctx, spec)
	if err != nil {
		stderr := b.redact(strings.TrimSpace(string(out.Stderr)))
		if stderr != "" {
			return nil, out.Truncated, fmt.Errorf("%w: %v: %s", ErrIO, err, stderr)
		}
		return nil, out.Truncated, fmt.Errorf("%w: %v", ErrIO, err)
	}
	stdout := out.Stdout
	truncated := out.Truncated
	if len(stdout) > maxOutput {
		stdout = stdout[:maxOutput]
		truncated = true
	}
	return append([]byte(nil), stdout...), truncated, nil
}

// toolArgs builds the final argv: policy fixedArgs prefix, allowlisted flags,
// pathArgs resolved inside fs roots, all other values passed literally.
func (b *Broker) toolArgs(policy ToolPolicy, user []string) ([]string, error) {
	allow := make(map[string]struct{}, len(policy.AllowFlags))
	for _, flag := range policy.AllowFlags {
		allow[flag] = struct{}{}
	}
	pathFlags := make(map[string]struct{}, len(policy.PathArgs))
	for _, flag := range policy.PathArgs {
		pathFlags[flag] = struct{}{}
	}

	out := append([]string(nil), policy.FixedArgs...)
	for i := 0; i < len(user); i++ {
		arg := user[i]
		if strings.ContainsRune(arg, '\x00') {
			return nil, fmt.Errorf("%w: tool argument contains NUL (fail-closed)", ErrInvalid)
		}
		if strings.HasPrefix(arg, "-") {
			if _, ok := allow[arg]; !ok {
				return nil, fmt.Errorf("%w: tool flag %q is not allowlisted (fail-closed)", ErrDenied, arg)
			}
			out = append(out, arg)
			if _, ok := pathFlags[arg]; ok {
				if i+1 >= len(user) {
					return nil, fmt.Errorf("%w: tool flag %q requires a path argument (fail-closed)", ErrInvalid, arg)
				}
				i++
				resolved, err := b.resolveToolPath(user[i])
				if err != nil {
					return nil, err
				}
				out = append(out, resolved)
			}
			continue
		}
		out = append(out, arg)
	}
	return out, nil
}

// resolveToolPath resolves a pathArgs value inside one configured fs root and
// returns the absolute host path. Ambiguous or out-of-root paths fail closed.
func (b *Broker) resolveToolPath(arg string) (string, error) {
	if strings.TrimSpace(arg) == "" {
		return "", fmt.Errorf("%w: empty tool path argument (fail-closed)", ErrInvalid)
	}
	roots := b.fsRoots()
	if len(roots) == 0 {
		return "", fmt.Errorf("%w: tool path argument %q but no fs roots configured", ErrDenied, arg)
	}
	rootNames := sortedKeys(roots)
	candidates := make(map[string]struct{})
	for _, name := range rootNames {
		rootAbs, err := filepath.Abs(roots[name])
		if err != nil {
			continue
		}
		candidate := arg
		if !filepath.IsAbs(candidate) {
			candidate = filepath.Join(rootAbs, arg)
		}
		if !withinRoot(rootAbs, candidate) {
			continue
		}
		rootReal, err := filepath.EvalSymlinks(rootAbs)
		if err != nil {
			continue
		}
		real, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		if !withinRoot(rootReal, real) {
			continue
		}
		candidates[real] = struct{}{}
	}
	switch len(candidates) {
	case 0:
		if filepath.IsAbs(arg) {
			return "", fmt.Errorf("%w: tool path %q is outside every configured fs root (fail-closed)", ErrDenied, arg)
		}
		return "", fmt.Errorf("%w: tool path %q not found in any configured fs root", ErrNotFound, arg)
	case 1:
		for candidate := range candidates {
			return candidate, nil
		}
	}
	paths := make([]string, 0, len(candidates))
	for candidate := range candidates {
		paths = append(paths, candidate)
	}
	sort.Strings(paths)
	return "", fmt.Errorf("%w: tool path %q is ambiguous across fs roots: %v (fail-closed)", ErrDenied, arg, paths)
}

// SanitizedEnv strips Agent control-plane credentials and host secrets from a
// child process environment, mirroring the executor sanitized-env conventions.
func SanitizedEnv(environ []string) []string {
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
			upper == "AGENT_KEY",
			upper == "AGENT_KEY_FILE",
			upper == "AGENT_SECRETS",
			upper == "AGENT_HANDLER_PROFILE",
			strings.HasPrefix(upper, "AGENT_SECRET_"):
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}

// boundedBuffer keeps at most max bytes and records whether it dropped bytes.
type boundedBuffer struct {
	mu        sync.Mutex
	buf       []byte
	max       int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.max - len(b.buf)
	if len(p) > rem {
		b.truncated = true
	}
	if rem > 0 {
		if len(p) <= rem {
			b.buf = append(b.buf, p...)
		} else {
			b.buf = append(b.buf, p[:rem]...)
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf...)
}

func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
