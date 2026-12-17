package capability

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeToolRunner struct {
	spec  ToolSpec
	out   ToolOutput
	err   error
	calls int
}

func (f *fakeToolRunner) Run(_ context.Context, spec ToolSpec) (ToolOutput, error) {
	f.calls++
	f.spec = spec
	return f.out, f.err
}

func toolBroker(t *testing.T, root string, mutate func(*ToolPolicy)) (*Broker, *fakeToolRunner) {
	t.Helper()
	policy := ToolPolicy{
		Path:           filepath.Join(root, "tool.exe"),
		FixedArgs:      []string{"-X"},
		AllowFlags:     []string{"-f", "-c"},
		PathArgs:       []string{"-f"},
		Timeout:        "5s",
		MaxOutputBytes: 8,
	}
	if mutate != nil {
		mutate(&policy)
	}
	profile := &Profile{
		Grant: []string{"tool_run"},
		FS:    FSConfig{Roots: map[string]string{"app": root}},
		Tools: map[string]ToolPolicy{"psql": policy},
	}
	runner := &fakeToolRunner{out: ToolOutput{Stdout: []byte("ok")}}
	b := NewBroker(BrokerOptions{Profile: profile, ToolRunner: runner, Logf: func(string, ...any) {}})
	return b, runner
}

func TestRunToolPolicy(t *testing.T) {
	root := t.TempDir()
	b, runner := toolBroker(t, root, nil)
	t.Setenv("ENGINE_API_KEY", "control-plane-secret")
	t.Setenv("AGENT_KEY", "host-key-secret")
	t.Setenv("AGENT_SECRET_DB", "host-secret")
	t.Setenv("AGENT_SECRETS", `{"db":"x"}`)

	if _, err := b.RunTool(context.Background(), "psql", []string{"-c", "select 1"}); err != nil {
		t.Fatalf("RunTool: %v", err)
	}
	wantArgs := []string{"-X", "-c", "select 1"}
	if strings.Join(runner.spec.Args, "|") != strings.Join(wantArgs, "|") {
		t.Fatalf("args = %v, want %v", runner.spec.Args, wantArgs)
	}
	if runner.spec.Timeout != 5*time.Second {
		t.Fatalf("timeout = %v", runner.spec.Timeout)
	}
	for _, kv := range runner.spec.Env {
		upper := strings.ToUpper(kv)
		if strings.HasPrefix(upper, "ENGINE_API_KEY=") || strings.HasPrefix(upper, "AGENT_KEY=") || strings.HasPrefix(upper, "AGENT_SECRET") {
			t.Fatalf("secret leaked into child env: %s", kv)
		}
	}
}

func TestRunToolDisallowedFlag(t *testing.T) {
	b, _ := toolBroker(t, t.TempDir(), nil)
	_, err := b.RunTool(context.Background(), "psql", []string{"-x"})
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied, got %v", err)
	}
}

func TestRunToolUnknownTool(t *testing.T) {
	b, _ := toolBroker(t, t.TempDir(), nil)
	_, err := b.RunTool(context.Background(), "rm", nil)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied, got %v", err)
	}
}

func TestRunToolPathArgResolved(t *testing.T) {
	root := t.TempDir()
	script := filepath.Join(root, "script.sql")
	if err := os.WriteFile(script, []byte("select 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, runner := toolBroker(t, root, nil)
	if _, err := b.RunTool(context.Background(), "psql", []string{"-f", "script.sql"}); err != nil {
		t.Fatalf("RunTool: %v", err)
	}
	if len(runner.spec.Args) != 3 || runner.spec.Args[1] != "-f" || runner.spec.Args[2] != script {
		t.Fatalf("path arg not resolved: %v", runner.spec.Args)
	}
}

func TestRunToolPathArgEscape(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.sql")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := toolBroker(t, root, nil)
	if _, err := b.RunTool(context.Background(), "psql", []string{"-f", outside}); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied for out-of-root path, got %v", err)
	}
	if _, err := b.RunTool(context.Background(), "psql", []string{"-f", "../outside.sql"}); err == nil {
		t.Fatal("expected failure for relative escape")
	}
}

func TestRunToolOutputCap(t *testing.T) {
	root := t.TempDir()
	b, runner := toolBroker(t, root, nil)
	runner.out = ToolOutput{Stdout: bytes.Repeat([]byte("x"), 100)}
	out, err := b.RunTool(context.Background(), "psql", nil)
	if err != nil {
		t.Fatalf("RunTool: %v", err)
	}
	if len(out) != 8 {
		t.Fatalf("output len = %d, want 8", len(out))
	}
}

func TestRunToolExitError(t *testing.T) {
	root := t.TempDir()
	b, runner := toolBroker(t, root, nil)
	runner.err = errors.New("exit status 2")
	runner.out = ToolOutput{Stderr: []byte("boom")}
	if _, err := b.RunTool(context.Background(), "psql", nil); !errors.Is(err, ErrIO) {
		t.Fatalf("expected io error, got %v", err)
	}
}

func TestRunToolGrantRequired(t *testing.T) {
	root := t.TempDir()
	profile := &Profile{FS: FSConfig{Roots: map[string]string{"app": root}}}
	b := NewBroker(BrokerOptions{Profile: profile, Logf: func(string, ...any) {}})
	if _, err := b.RunTool(context.Background(), "psql", nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied without grant, got %v", err)
	}
}

func TestRunToolFixed(t *testing.T) {
	b, runner := toolBroker(t, t.TempDir(), nil)
	if _, err := b.RunToolFixed(context.Background(), "psql", []string{"--fixed", "value"}); err != nil {
		t.Fatalf("RunToolFixed: %v", err)
	}
	want := []string{"-X", "--fixed", "value"}
	if strings.Join(runner.spec.Args, "|") != strings.Join(want, "|") {
		t.Fatalf("args = %v, want %v", runner.spec.Args, want)
	}
	if _, err := b.RunToolFixed(context.Background(), "psql", []string{"bad\x00arg"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("NUL arg = %v, want invalid", err)
	}
	if _, err := b.RunToolFixed(context.Background(), "missing", nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("missing tool = %v, want denied", err)
	}
}

func TestRunToolFixedLimitedTruncation(t *testing.T) {
	b, runner := toolBroker(t, t.TempDir(), nil)
	runner.out = ToolOutput{Stdout: []byte("0123456789")}
	out, truncated, err := b.RunToolFixedLimited(context.Background(), "psql", nil)
	if err != nil {
		t.Fatalf("RunToolFixedLimited: %v", err)
	}
	if !truncated || len(out) != 8 {
		t.Fatalf("out=%q truncated=%v, want 8 bytes and truncated", out, truncated)
	}
}
