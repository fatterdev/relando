package execasset_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/execasset"
)

func TestEmbedResolveStatementBatch(t *testing.T) {
	l := &execasset.Loader{}
	a, err := l.Resolve(context.Background(), "exec.statement_batch", 1)
	if err != nil {
		t.Fatal(err)
	}
	if a.Source != "embed" || a.Format != "manifest" {
		t.Fatalf("asset: %+v", a)
	}
	if a.ContentHash != execasset.EmbeddedStatementBatchV1Hash() {
		t.Fatalf("hash %s", a.ContentHash)
	}
	p, err := execasset.ParseProgram(a.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Statements) < 1 || p.Statements[0].Op != "verify_digest" {
		t.Fatalf("program: %+v", p)
	}
}

func TestHashMismatchFailClosed(t *testing.T) {
	f := &fakeFetch{
		meta: execasset.ExecutorMeta{ID: "exec.custom", Rev: 1, ContentHash: "deadbeef", Format: "manifest"},
		blob: []byte(`{"format":"manifest","statements":[{"op":"verify_digest"}]}`),
	}
	l := &execasset.Loader{CacheDir: t.TempDir(), Fetch: f}
	_, err := l.Resolve(context.Background(), "exec.custom", 1)
	if err == nil {
		t.Fatal("expected hash mismatch")
	}
}

func TestFetchAndCache(t *testing.T) {
	data := []byte(`{"format":"manifest","statements":[{"op":"emit_evidence"}]}`)
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	f := &fakeFetch{
		meta: execasset.ExecutorMeta{ID: "exec.custom", Rev: 2, ContentHash: hash, Format: "manifest"},
		blob: data,
	}
	dir := t.TempDir()
	l := &execasset.Loader{CacheDir: dir, Fetch: f}
	a, err := l.Resolve(context.Background(), "exec.custom", 2)
	if err != nil {
		t.Fatal(err)
	}
	if a.Source != "fetch" {
		t.Fatalf("source=%s", a.Source)
	}
	f.blob = nil // force cache on second resolve
	f.meta.ContentHash = ""
	l2 := &execasset.Loader{CacheDir: dir, Fetch: nil}
	a2, err := l2.Resolve(context.Background(), "exec.custom", 2)
	if err != nil {
		t.Fatal(err)
	}
	if a2.Source != "cache" {
		t.Fatalf("expected cache, got %s", a2.Source)
	}
}

func TestExtExecutorPackGate(t *testing.T) {
	data := []byte(`{"format":"manifest","statements":[{"op":"emit_evidence"}]}`)
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	f := &fakeFetch{
		meta: execasset.ExecutorMeta{ID: "ext.acme.custom", Rev: 1, ContentHash: hash, Format: "manifest"},
		blob: data,
	}
	l := &execasset.Loader{
		CacheDir:        t.TempDir(),
		Fetch:           f,
		EnforcePackGate: true,
		EnabledPacks:    map[string]struct{}{},
	}
	if _, err := l.Resolve(context.Background(), "ext.acme.custom", 1); err == nil {
		t.Fatal("expected disabled ext.* executorRef to fail closed")
	}
	l.EnabledPacks["ext.acme.custom"] = struct{}{}
	if _, err := l.Resolve(context.Background(), "ext.acme.custom", 1); err != nil {
		t.Fatalf("enabled ext.* executorRef should resolve: %v", err)
	}
}

func TestCacheRevalidatesAgainstAuthoritativeHash(t *testing.T) {
	v1 := []byte(`{"format":"manifest","statements":[{"op":"emit_evidence"}]}`)
	h1 := sha256.Sum256(v1)
	v2 := []byte(`{"format":"manifest","statements":[{"op":"log","params":{"message":"v2"}}]}`)
	h2 := sha256.Sum256(v2)

	dir := t.TempDir()
	f := &fakeFetch{
		meta: execasset.ExecutorMeta{ID: "exec.rot", Rev: 1, ContentHash: hex.EncodeToString(h1[:]), Format: "manifest"},
		blob: v1,
	}
	l := &execasset.Loader{CacheDir: dir, Fetch: f}
	if _, err := l.Resolve(context.Background(), "exec.rot", 1); err != nil {
		t.Fatal(err)
	}
	// Control plane now reports h2; stale cache entry h1 must not be trusted.
	f.meta.ContentHash = hex.EncodeToString(h2[:])
	f.blob = v2
	a, err := l.Resolve(context.Background(), "exec.rot", 1)
	if err != nil {
		t.Fatal(err)
	}
	if a.Source != "fetch" || a.ContentHash != hex.EncodeToString(h2[:]) {
		t.Fatalf("expected fresh fetch on hash rotation, got %+v", a)
	}
}

func TestMergeParamsAndSecretFailClosed(t *testing.T) {
	merged, err := execasset.MergeParams(
		map[string]any{"a": 1, "b": "x"},
		map[string]any{"b": "y", "cred": map[string]any{"secretRef": "db"}},
		map[string]any{"c": true},
		map[string]string{"db": "s3cret"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if merged["a"].(int) != 1 || merged["b"].(string) != "y" || merged["cred"].(string) != "s3cret" {
		t.Fatalf("%v", merged)
	}
	_, err = execasset.MergeParams(nil, map[string]any{"cred": map[string]any{"secretRef": "missing"}}, nil, nil)
	if err == nil {
		t.Fatal("expected missing secret fail-closed")
	}
}

func TestStatementBatchStopOnError(t *testing.T) {
	p := execasset.Program{
		StopOnError: boolPtr(true),
		Statements: []execasset.Statement{
			{Op: "emit_evidence"},
			{Op: "no_such_op"},
			{Op: "emit_evidence"},
		},
	}
	err := execasset.RunProgram(context.Background(), p, execasset.StepContext{EntryID: "e1"})
	if err == nil {
		t.Fatal("expected fail-closed on unknown op")
	}
}

func TestVerifyDigest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.bin")
	data := []byte("hello-relando")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	p := execasset.Program{Statements: []execasset.Statement{{Op: "verify_digest"}}}
	err := execasset.RunProgram(context.Background(), p, execasset.StepContext{
		EntryID: "e1", ContentHash: hash, ArtifactPath: path,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = execasset.RunProgram(context.Background(), p, execasset.StepContext{
		EntryID: "e1", ContentHash: "00", ArtifactPath: path,
	})
	if err == nil {
		t.Fatal("expected mismatch")
	}
}

func TestExtOpFailClosed(t *testing.T) {
	p := execasset.Program{Statements: []execasset.Statement{{Op: "ext.acme.tools:do_thing"}}}
	err := execasset.RunProgram(context.Background(), p, execasset.StepContext{EntryID: "e1"})
	if err == nil {
		t.Fatal("expected pack not enabled")
	}
	err = execasset.RunProgram(context.Background(), p, execasset.StepContext{
		EntryID:      "e1",
		EnabledPacks: map[string]struct{}{"ext.acme.tools": {}},
	})
	if err == nil {
		t.Fatal("expected handler not loaded")
	}
}

func TestResolveEnabledPacks(t *testing.T) {
	fromDue := execasset.ResolveEnabledPacks(
		[]execasset.PackRef{{ID: "ext.a.pack", Rev: 1}},
		"ext.b.lab",
	)
	if _, ok := fromDue["ext.a.pack"]; !ok {
		t.Fatalf("due pack missing: %v", fromDue)
	}
	if _, ok := fromDue["ext.b.lab"]; ok {
		t.Fatalf("env must not override non-empty due: %v", fromDue)
	}
	fromEnv := execasset.ResolveEnabledPacks(nil, "ext.b.lab, ext.c")
	if len(fromEnv) != 2 {
		t.Fatalf("env fallback: %v", fromEnv)
	}
}

func TestCoreOpStubsFailClosed(t *testing.T) {
	cases := []struct {
		name string
		prog execasset.Program
		want string
	}{
		{
			name: "store_publish missing params",
			prog: execasset.Program{Statements: []execasset.Statement{{Op: "store_publish"}}},
			want: "package and packageFormat",
		},
		{
			name: "store_publish no handler",
			prog: execasset.Program{Statements: []execasset.Statement{{
				Op:     "store_publish",
				Params: map[string]any{"package": "model/pack.bin", "packageFormat": "declarative_model"},
			}}},
			want: "no handler registered",
		},
		{
			name: "sync_tree no handler",
			prog: execasset.Program{Statements: []execasset.Statement{{
				Op:     "sync_tree",
				Params: map[string]any{"from": "app/", "to": "/opt/app"},
			}}},
			want: "no handler registered",
		},
		{
			name: "invoke_tool not allowlisted",
			prog: execasset.Program{Statements: []execasset.Statement{{
				Op:     "invoke_tool",
				Params: map[string]any{"tool": "custom"},
			}}},
			want: "not allowlisted",
		},
		{
			name: "store_exec no handler",
			prog: execasset.Program{Statements: []execasset.Statement{{
				Op:     "store_exec",
				Params: map[string]any{"profile": "appdb", "statements": []any{}},
			}}},
			want: "store_exec: no handler registered",
		},
		{
			name: "infra_apply no handler",
			prog: execasset.Program{Statements: []execasset.Statement{{
				Op:     "infra_apply",
				Params: map[string]any{"package": "infra"},
			}}},
			want: "infra_apply: no handler registered",
		},
		{
			name: "image_apply no handler",
			prog: execasset.Program{Statements: []execasset.Statement{{
				Op:     "image_apply",
				Params: map[string]any{"image": "img", "target": "vm"},
			}}},
			want: "image_apply: no handler registered",
		},
		{
			name: "unknown still unknown",
			prog: execasset.Program{Statements: []execasset.Statement{{Op: "not_a_real_op"}}},
			want: "unknown or unimplemented",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := execasset.RunProgram(context.Background(), tc.prog, execasset.StepContext{EntryID: "e1"})
			if err == nil {
				t.Fatal("expected fail-closed")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v want substring %q", err, tc.want)
			}
		})
	}
}

func TestMergeRawParamsDeepMergePreservesSecretRef(t *testing.T) {
	defaults := map[string]any{
		"nested":      map[string]any{"a": 1, "b": 2},
		"credentials": map[string]any{"secretRef": "dbCred"},
		"keep":        "default",
	}
	step := map[string]any{
		"nested": map[string]any{"b": 3, "c": 4},
		"keep":   "step",
	}
	stmt := map[string]any{
		"nested": map[string]any{"d": 5},
	}
	merged := execasset.MergeRawParams(defaults, step, stmt)
	nested, ok := merged["nested"].(map[string]any)
	if !ok {
		t.Fatalf("nested not a map: %v", merged)
	}
	if nested["a"] != 1 || nested["b"] != 3 || nested["c"] != 4 || nested["d"] != 5 {
		t.Fatalf("deep merge wrong: %v", nested)
	}
	cred, ok := merged["credentials"].(map[string]any)
	if !ok || len(cred) != 1 || cred["secretRef"] != "dbCred" {
		t.Fatalf("secretRef node must be preserved unresolved: %v", merged["credentials"])
	}
	if merged["keep"] != "step" {
		t.Fatalf("statement/step precedence wrong: %v", merged["keep"])
	}
	if _, mutated := defaults["nested"].(map[string]any)["c"]; mutated {
		t.Fatalf("input defaults were mutated: %v", defaults)
	}

	// A secretRef node replaces a plain map wholesale; it is never merged into.
	replaced := execasset.MergeRawParams(
		map[string]any{"credentials": map[string]any{"user": "app"}},
		nil,
		map[string]any{"credentials": map[string]any{"secretRef": "dbCred"}},
	)
	cred = replaced["credentials"].(map[string]any)
	if len(cred) != 1 || cred["secretRef"] != "dbCred" {
		t.Fatalf("secretRef must stay atomic: %v", cred)
	}

	// And a later plain map replaces a secretRef node instead of corrupting it.
	overridden := execasset.MergeRawParams(
		map[string]any{"credentials": map[string]any{"secretRef": "dbCred"}},
		map[string]any{"credentials": map[string]any{"user": "app"}},
		nil,
	)
	cred = overridden["credentials"].(map[string]any)
	if len(cred) != 1 || cred["user"] != "app" {
		t.Fatalf("later plain map must replace the secretRef node: %v", cred)
	}
}

type fakeHandler struct {
	calls []fakeHandlerCall
	err   error
}

type fakeHandlerCall struct {
	op     string
	params map[string]any
	step   execasset.StepContext
}

func (f *fakeHandler) RunHandler(_ context.Context, op string, params map[string]any, step execasset.StepContext) error {
	f.calls = append(f.calls, fakeHandlerCall{op: op, params: params, step: step})
	return f.err
}

func TestHandlerBackedOpsRouteThroughHandler(t *testing.T) {
	handler := &fakeHandler{}
	p := execasset.Program{Statements: []execasset.Statement{
		{Op: "store_publish", Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"}},
		{Op: "sync_tree", Params: map[string]any{"from": "app/", "to": "/opt/app"}},
		{Op: "store_exec", Params: map[string]any{"profile": "appdb"}},
		{Op: "infra_apply", Params: map[string]any{"package": "infra"}},
		{Op: "image_apply", Params: map[string]any{"image": "img", "target": "vm"}},
		{Op: "ext.acme.tools:notify"},
	}}
	err := execasset.RunProgram(context.Background(), p, execasset.StepContext{
		EntryID: "e1",
		Handler: handler,
		RawParams: map[string]any{
			"credentials":   map[string]any{"secretRef": "dbCred"},
			"packageFormat": "default",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantOps := []string{"store_publish", "sync_tree", "store_exec", "infra_apply", "image_apply", "ext.acme.tools:notify"}
	if len(handler.calls) != len(wantOps) {
		t.Fatalf("handler calls = %d, want %d: %+v", len(handler.calls), len(wantOps), handler.calls)
	}
	for i, want := range wantOps {
		if handler.calls[i].op != want {
			t.Fatalf("call[%d] op = %q, want %q", i, handler.calls[i].op, want)
		}
		if handler.calls[i].step.EntryID != "e1" {
			t.Fatalf("call[%d] lost the step context: %+v", i, handler.calls[i].step)
		}
	}
	first := handler.calls[0].params
	if first["packageFormat"] != "declarative_model" {
		t.Fatalf("statement params must win over raw defaults: %v", first)
	}
	cred, ok := first["credentials"].(map[string]any)
	if !ok || cred["secretRef"] != "dbCred" {
		t.Fatalf("handler params must keep secretRef unresolved: %v", first["credentials"])
	}
}

type fakeTools struct {
	tool  string
	args  []string
	out   []byte
	err   error
	calls int
}

func (f *fakeTools) RunTool(_ context.Context, tool string, args []string) ([]byte, error) {
	f.calls++
	f.tool = tool
	f.args = append([]string(nil), args...)
	return f.out, f.err
}

type fakeEvidence struct {
	kind  string
	data  []byte
	hash  string
	err   error
	calls int
}

func (f *fakeEvidence) WriteEvidence(_ context.Context, kind string, data []byte) (string, error) {
	f.calls++
	f.kind = kind
	f.data = append([]byte(nil), data...)
	return f.hash, f.err
}

func TestNativeToolAndEvidencePaths(t *testing.T) {
	tools := &fakeTools{out: []byte("tool-output")}
	evidence := &fakeEvidence{hash: "abc123"}
	p := execasset.Program{Statements: []execasset.Statement{
		{Op: "invoke_tool", Params: map[string]any{"tool": "psql", "args": []any{"-c", "select 1"}}},
		{Op: "emit_evidence", Params: map[string]any{
			"kind":       "diag",
			"dataBase64": base64.StdEncoding.EncodeToString([]byte("hello")),
		}},
	}}
	if err := execasset.RunProgram(context.Background(), p, execasset.StepContext{
		EntryID:  "e1",
		Tools:    tools,
		Evidence: evidence,
	}); err != nil {
		t.Fatal(err)
	}
	if tools.calls != 1 || tools.tool != "psql" {
		t.Fatalf("tool broker not called: %+v", tools)
	}
	if len(tools.args) != 2 || tools.args[0] != "-c" || tools.args[1] != "select 1" {
		t.Fatalf("tool args: %v", tools.args)
	}
	if evidence.calls != 1 || evidence.kind != "diag" || string(evidence.data) != "hello" {
		t.Fatalf("evidence writer not called correctly: %+v", evidence)
	}
}

func TestEmitEvidenceWithoutDataKeepsLegacyStub(t *testing.T) {
	evidence := &fakeEvidence{hash: "unused"}
	p := execasset.Program{Statements: []execasset.Statement{{Op: "emit_evidence"}}}
	if err := execasset.RunProgram(context.Background(), p, execasset.StepContext{
		EntryID:  "e1",
		Evidence: evidence,
	}); err != nil {
		t.Fatal(err)
	}
	if evidence.calls != 0 {
		t.Fatalf("bare emit_evidence must keep the legacy stub, writer calls=%d", evidence.calls)
	}
}

type fakeFetch struct {
	meta execasset.ExecutorMeta
	blob []byte
}

func (f *fakeFetch) GetExecutor(ctx context.Context, id string, rev int) (execasset.ExecutorMeta, error) {
	return f.meta, nil
}

func (f *fakeFetch) GetArtifactBytes(ctx context.Context, contentHash string) ([]byte, error) {
	return f.blob, nil
}

func boolPtr(b bool) *bool { return &b }
