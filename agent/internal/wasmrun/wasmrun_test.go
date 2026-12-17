package wasmrun

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func BenchmarkInvokeCompileCache(b *testing.B) {
	code := fixture(b, "apply_ok.wasm")
	params := []byte(`{"k":"v"}`)
	b.Run("off", func(b *testing.B) {
		b.Setenv(EnvCompileCache, "0")
		for i := 0; i < b.N; i++ {
			if err := Run(context.Background(), "exec.cache", 1, code, params); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("on", func(b *testing.B) {
		b.Setenv(EnvCompileCache, "1")
		_ = CloseCompilationCache(context.Background())
		defer func() { _ = CloseCompilationCache(context.Background()) }()
		for i := 0; i < b.N; i++ {
			if err := Run(context.Background(), "exec.cache", 1, code, params); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestCompileCacheEnvAndLifecycle(t *testing.T) {
	t.Setenv(EnvCompileCache, "1")
	if !CompileCacheEnabled() {
		t.Fatal("compile cache should be enabled")
	}
	first := sharedCompilationCache()
	second := sharedCompilationCache()
	if first != second {
		t.Fatal("shared compilation cache must be stable within a process")
	}
	if err := CloseCompilationCache(context.Background()); err != nil {
		t.Fatalf("close: %v", err)
	}
	third := sharedCompilationCache()
	if first == third {
		t.Fatal("close must reset the shared cache")
	}
	if err := CloseCompilationCache(context.Background()); err != nil {
		t.Fatalf("close again: %v", err)
	}
	if err := CloseCompilationCache(context.Background()); err != nil {
		t.Fatalf("idempotent close: %v", err)
	}
}

func TestInvokeWithCompileCache(t *testing.T) {
	t.Setenv(EnvCompileCache, "1")
	defer func() { _ = CloseCompilationCache(context.Background()) }()
	for i := 0; i < 3; i++ {
		if err := Run(context.Background(), "exec.cache", 1, fixture(t, "apply_ok.wasm"), []byte(`{"k":"v"}`)); err != nil {
			t.Fatalf("invocation %d: %v", i, err)
		}
	}
}

func TestRunOK(t *testing.T) {
	if err := Run(context.Background(), "exec.test", 1, fixture(t, "apply_ok.wasm"), []byte(`{"k":"v"}`)); err != nil {
		t.Fatal(err)
	}
}

func TestNoSecretLeakInLogs(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	secretPayload := []byte(`{"dbPassword":"TOP_SECRET_VALUE_999"}`)
	if err := Run(context.Background(), "exec.demo.wasm", 1, fixture(t, "apply_ok.wasm"), secretPayload); err != nil {
		t.Fatal(err)
	}
	logged := buf.String()
	if strings.Contains(logged, "TOP_SECRET_VALUE_999") {
		t.Fatalf("resolved secret leaked to log output: %s", logged)
	}
	if !strings.Contains(logged, "ok") {
		t.Fatalf("expected constant status log 'ok', got: %s", logged)
	}
}

func TestRunFailMessage(t *testing.T) {
	err := Run(context.Background(), "exec.test", 1, fixture(t, "apply_fail.wasm"), []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "apply failed status=1: fail") {
		t.Fatalf("expected env.fail message, got: %v", err)
	}
}

func TestMissingApplyExport(t *testing.T) {
	err := Run(context.Background(), "exec.test", 1, fixture(t, "missing_apply.wasm"), []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "missing required export apply") {
		t.Fatalf("expected fail-closed missing export, got: %v", err)
	}
}

func TestForeignImportFailClosed(t *testing.T) {
	err := Run(context.Background(), "exec.test", 1, fixture(t, "foreign_import.wasm"), []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("expected fail-closed instantiate, got: %v", err)
	}
}

func TestAllocNull(t *testing.T) {
	err := Run(context.Background(), "exec.test", 1, fixture(t, "alloc_null.wasm"), []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "alloc returned null") {
		t.Fatalf("expected alloc null fail-closed, got: %v", err)
	}
}

func TestSpinTimeout(t *testing.T) {
	t.Setenv(EnvTimeout, "100ms")
	if err := Run(context.Background(), "exec.test", 1, fixture(t, "spin.wasm"), []byte(`{}`)); err == nil {
		t.Fatal("expected timeout failure")
	}
}

func TestInvalidTimeoutFailClosed(t *testing.T) {
	t.Setenv(EnvTimeout, "bogus")
	err := Run(context.Background(), "exec.test", 1, fixture(t, "apply_ok.wasm"), []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "invalid AGENT_EXECUTOR_WASM_TIMEOUT") {
		t.Fatalf("expected invalid timeout fail-closed, got: %v", err)
	}
}

func TestParamsCapFailClosed(t *testing.T) {
	err := Run(context.Background(), "exec.test", 1, fixture(t, "apply_ok.wasm"), make([]byte, MaxParamsBytes+1))
	if err == nil || !strings.Contains(err.Error(), "params JSON") {
		t.Fatalf("expected params cap fail-closed, got: %v", err)
	}
}

func TestBadMagicFailClosed(t *testing.T) {
	err := Run(context.Background(), "exec.test", 1, []byte("ELF\x7fbinary"), []byte(`{}`))
	if err == nil || !strings.Contains(err.Error(), "missing wasm magic") {
		t.Fatalf("expected magic fail-closed, got: %v", err)
	}
}
