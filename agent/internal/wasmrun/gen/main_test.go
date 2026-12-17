package main

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/tetratelabs/wazero"
)

func TestFixturesAreValidWasm(t *testing.T) {
	for name, code := range fixtures() {
		if len(code) < 16 {
			t.Errorf("%s: %d bytes, want at least 16", name, len(code))
			continue
		}
		if string(code[:4]) != "\x00asm" {
			t.Errorf("%s: missing wasm magic", name)
		}
	}
}

func TestFixturesCompileWithExpectedImports(t *testing.T) {
	expected := map[string][]string{
		"apply_ok.wasm":          {"env.fail", "env.log"},
		"apply_fail.wasm":        {"env.fail", "env.log"},
		"alloc_null.wasm":        {"env.fail", "env.log"},
		"missing_apply.wasm":     {"env.fail", "env.log"},
		"foreign_import.wasm":    {"env.fail", "env.log", "env.now"},
		"spin.wasm":              {"env.fail", "env.log"},
		"demo_wasm_v1.wasm":      {"env.fail", "env.log"},
		"log_only.wasm":          {"env.fail", "env.log"},
		"fs_read.wasm":           {"env.fail", "env.fs_read", "env.log"},
		"fs_write.wasm":          {"env.fail", "env.fs_write", "env.log"},
		"secret.wasm":            {"env.fail", "env.log", "env.secret_get"},
		"tool.wasm":              {"env.fail", "env.log", "env.tool_run"},
		"store.wasm":             {"env.fail", "env.log", "env.store_exec"},
		"http.wasm":              {"env.fail", "env.http_request", "env.log"},
		"tcp.wasm":               {"env.fail", "env.log", "env.tcp_connect"},
		"deny_probe.wasm":        {"env.fail", "env.fs_read", "env.log"},
		"result_writer.wasm":     {"env.fail", "env.log", "env.result"},
		"trap.wasm":              {"env.fail", "env.log"},
		"bad_import.wasm":        {"env.fail", "env.log", "env.now"},
		"demo_fs_write.wasm":     {"env.fail", "env.fs_write", "env.log"},
		"demo_store_exec.wasm":   {"env.fail", "env.log", "env.store_exec"},
		"demo_http_request.wasm": {"env.fail", "env.http_request", "env.log"},
	}

	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	defer func() { _ = rt.Close(ctx) }()

	for name, code := range fixtures() {
		cm, err := rt.CompileModule(ctx, code)
		if err != nil {
			t.Errorf("%s: compile: %v", name, err)
			continue
		}
		var imports []string
		for _, fn := range cm.ImportedFunctions() {
			module, field, ok := fn.Import()
			if !ok {
				continue
			}
			imports = append(imports, module+"."+field)
		}
		sort.Strings(imports)
		want := append([]string(nil), expected[name]...)
		sort.Strings(want)
		if strings.Join(imports, ",") != strings.Join(want, ",") {
			t.Errorf("%s: imports = %v, want %v", name, imports, want)
		}
	}
}
