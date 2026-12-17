package packruntime_test

import (
	"context"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/tetratelabs/wazero"
)

// BenchmarkParseBundle measures the zip parse + manifest validation cost for a
// demo-sized handler bundle. It is part of the Task 10 load notes.
func BenchmarkParseBundle(b *testing.B) {
	data, _ := handlerBundle(b, "")
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := packmanifest.ParseBundle(data, "ext.demo.pack", 1); err != nil {
			b.Fatalf("ParseBundle: %v", err)
		}
	}
}

// BenchmarkCompileHandlerModule measures a cold wazero compile per invocation,
// matching the v1 isolation model (fresh runtime per invocation, no compiled
// module cache). It includes runtime creation and teardown so the number is an
// upper bound on compile cost alone.
func BenchmarkCompileHandlerModule(b *testing.B) {
	ctx := context.Background()
	code := wasmFixture(b, "apply_ok.wasm")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rt := wazero.NewRuntime(ctx)
		if _, err := rt.CompileModule(ctx, code); err != nil {
			_ = rt.Close(ctx)
			b.Fatalf("CompileModule: %v", err)
		}
		if err := rt.Close(ctx); err != nil {
			b.Fatalf("close runtime: %v", err)
		}
	}
}
