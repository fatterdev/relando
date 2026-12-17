package execasset

import (
	"archive/zip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func programFor(op string, params map[string]any) Program {
	return Program{Format: "manifest", ID: "exec.statement_batch", Rev: 1,
		Statements: []Statement{{Op: op, Params: params}}}
}

func runOne(t *testing.T, prog Program, step StepContext) error {
	t.Helper()
	return RunProgram(context.Background(), prog, step)
}

func TestOpExtractArchiveReal(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "payload.zip")
	if err := makeTestZip(zipPath, map[string][]byte{"cfg/app.json": []byte(`{"a":1}`)}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "root")
	if err := runOne(t, programFor("extract_archive", map[string]any{
		"from": zipPath, "to": dest,
	}), StepContext{EntryID: "e1"}); err != nil {
		t.Fatalf("extract_archive: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dest, "cfg", "app.json")); err != nil || string(got) != `{"a":1}` {
		t.Fatalf("extracted content: %q %v", got, err)
	}

	// Relative destination is fail-closed.
	if err := runOne(t, programFor("extract_archive", map[string]any{
		"from": zipPath, "to": "relative/root",
	}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("relative dest must fail")
	}
	// Traversal payload must fail.
	if err := makeTestZip(filepath.Join(dir, "evil.zip"), map[string][]byte{"../evil.txt": []byte("x")}); err != nil {
		t.Fatal(err)
	}
	if err := runOne(t, programFor("extract_archive", map[string]any{
		"from": filepath.Join(dir, "evil.zip"), "to": filepath.Join(dir, "root2"),
	}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("traversal zip must fail")
	}
}

func TestOpPatchDocReal(t *testing.T) {
	dir := t.TempDir()
	docPath := filepath.Join(dir, "doc.json")
	if err := os.WriteFile(docPath, []byte(`{"a":1,"drop":{"x":2}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runOne(t, programFor("patch_doc", map[string]any{
		"path":   docPath,
		"format": "json",
		"set":    map[string]any{"nested.a.b": true, "top": "v"},
		"remove": []any{"drop.x"},
	}), StepContext{EntryID: "e1"}); err != nil {
		t.Fatalf("patch_doc: %v", err)
	}
	raw, _ := os.ReadFile(docPath)
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("patched doc not json: %v", err)
	}
	nested, _ := got["nested"].(map[string]any)
	if nested == nil {
		t.Fatalf("nested set missing: %s", raw)
	}
	a, _ := nested["a"].(map[string]any)
	if a == nil || a["b"] != true {
		t.Fatalf("deep set missing: %s", raw)
	}
	if _, ok := got["drop"]; !ok {
		t.Fatal("remove removed the whole parent object")
	}
	drop, _ := got["drop"].(map[string]any)
	if _, ok := drop["x"]; ok {
		t.Fatal("remove.x still present")
	}
	if got["top"] != "v" {
		t.Fatalf("top value: %v", got["top"])
	}

	// Unknown format and missing set/remove fail closed.
	if err := runOne(t, programFor("patch_doc", map[string]any{
		"path": docPath, "format": "yaml", "set": map[string]any{"k": "v"},
	}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("yaml format must fail")
	}
	if err := runOne(t, programFor("patch_doc", map[string]any{
		"path": docPath,
	}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("no set/remove must fail")
	}
	if err := runOne(t, programFor("patch_doc", map[string]any{
		"path": "relative.json", "set": map[string]any{"k": "v"},
	}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("relative path must fail")
	}

	// Setting through an existing scalar is a conflict: fail-closed.
	if err := runOne(t, programFor("patch_doc", map[string]any{
		"path": docPath, "set": map[string]any{"top.deeper": "x"},
	}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("set through scalar must fail")
	}
}

func TestOpServiceOps(t *testing.T) {
	type call struct {
		bin  string
		args []string
	}
	var calls []call
	prev := svcRunner
	svcRunner = func(ctx context.Context, bin string, args ...string) error {
		calls = append(calls, call{bin, args})
		return nil
	}
	defer func() { svcRunner = prev }()

	if err := runOne(t, programFor("service_stop", map[string]any{"name": "spooler"}), StepContext{EntryID: "e1"}); err != nil {
		t.Fatalf("service_stop: %v", err)
	}
	if err := runOne(t, programFor("service_recycle", map[string]any{"name": "spooler"}), StepContext{EntryID: "e1"}); err != nil {
		t.Fatalf("service_recycle: %v", err)
	}
	if len(calls) != 3 {
		t.Fatalf("want 3 control calls, got %d: %+v", len(calls), calls)
	}
	// stop, then recycle (stop+start) — actions in order: stop, stop, start.
	actions := []string{calls[0].args[0], calls[1].args[0], calls[2].args[0]}
	want := []string{"stop", "stop", "start"}
	for i := range want {
		if actions[i] != want[i] {
			t.Fatalf("action %d: want %s got %s", i, want[i], actions[i])
		}
		if calls[i].args[1] != "spooler" {
			t.Fatalf("service name: %v", calls[i].args)
		}
	}

	// Missing name and forbidden characters fail closed.
	if err := runOne(t, programFor("service_start", map[string]any{}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("missing name must fail")
	}
	if err := runOne(t, programFor("service_start", map[string]any{"name": "a b;rm"}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("forbidden chars must fail")
	}

	// Runner errors propagate.
	svcRunner = func(ctx context.Context, bin string, args ...string) error {
		return context.DeadlineExceeded
	}
	if err := runOne(t, programFor("service_stop", map[string]any{"name": "x"}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("runner error must propagate")
	}
}

func TestOpStorePublishAndSyncTreeStillFailClosed(t *testing.T) {
	if err := runOne(t, programFor("store_publish", map[string]any{
		"package": "pkg", "packageFormat": "msi",
	}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("store_publish must stay fail-closed until a handler pack registers")
	}
	if err := runOne(t, programFor("sync_tree", map[string]any{
		"from": "a", "to": "b",
	}), StepContext{EntryID: "e1"}); err == nil {
		t.Fatal("sync_tree must stay fail-closed until a handler pack registers")
	}
}

// makeTestZip is a tiny helper mirroring the archiveio test writer.
func makeTestZip(path string, files map[string][]byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return zw.Close()
}
