package executor_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/executor"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/agent/internal/store"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

func TestMixedPlanConfirmGate(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	steps := []matcher.Entry{
		{ID: "u1", Rev: 1, Family: "sql", Start: "unattended", Advances: map[string]any{"sql.shared": 52}},
		{ID: "i1", Rev: 1, Family: "sql", Start: "interactive", Advances: map[string]any{"sql.shared": 53}},
	}
	// Strict P14: when any step in the plan requires confirmation, the entire plan
	// waits upfront in pending-confirm until confirmed.
	if err := executor.EnqueuePlan(ctx, st, steps, false); err != nil {
		t.Fatal(err)
	}
	q, err := st.ListQueue(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(q) != 2 || q[0].State != "pending-confirm" || q[1].State != "pending-confirm" {
		t.Fatalf("queue states must all wait upfront in pending-confirm: %+v", q)
	}

	run := &executor.Runner{Store: st}
	if err := run.ExecutePlan(ctx, steps, false); err != nil {
		t.Fatal(err)
	}
	jm, _ := st.JournalMap(ctx)
	if len(jm) != 0 {
		t.Fatalf("without confirm no step in a gated plan may run (strict P14): %v", jm)
	}

	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatal(err)
	}
	jm, _ = st.JournalMap(ctx)
	if jm["sql.shared"].(float64) != 53 {
		t.Fatalf("with confirm entire plan should advance to 53: %v", jm)
	}
}

func TestUnknownStartModeFailsClosed(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	steps := []matcher.Entry{
		{ID: "bad", Family: "sql", Start: "mystery_mode", Advances: map[string]any{"sql.shared": 52}},
	}
	run := &executor.Runner{Store: st}
	if err := run.ExecutePlan(ctx, steps, true); err == nil {
		t.Fatal("expected unknown startMode to fail closed (P9)")
	}
}

func TestInstallJobTransitionsAndEntryApplied(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()

	var mu sync.Mutex
	var transitions []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/jobs/job-123/transitions") {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			transitions = append(transitions, body)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	run := &executor.Runner{
		Store:   st,
		Client:  engineclient.New(srv.URL, "dev-key"),
		HostID:  "h1",
		DueJobs: map[string]string{"cfg-patch@2": "job-123"},
	}
	// Step with empty Advances must still record entryApplied and transition InstallJob!
	steps := []matcher.Entry{
		{ID: "cfg-patch", Rev: 2, Family: "app", Start: "unattended", ContentHash: ""},
	}
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(transitions) != 2 || transitions[0]["toState"] != "installing" || transitions[1]["toState"] != "succeeded" {
		t.Fatalf("expected installing -> succeeded transitions, got %+v", transitions)
	}
	applied, err := st.ListAppliedEntries(ctx)
	if err != nil || len(applied) != 1 || applied[0].EntryID != "cfg-patch" || applied[0].Rev != 2 {
		t.Fatalf("expected cfg-patch@2 recorded in journal_entries, got %+v (err=%v)", applied, err)
	}
}

func TestSanitizedChildEnvScrubsSecrets(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"ENGINE_API_KEY=top-secret-key",
		"AGENT_TOKEN=tok-1",
		"AGENT_SECRETS={\"a\":\"b\"}",
		"AGENT_SECRET_DB_PASSWORD=super-secret",
		"SAFE_VAR=keep-me",
	}
	out := executor.SanitizedChildEnv(in)
	joined := strings.Join(out, "\n")
	for _, forbidden := range []string{"ENGINE_API_KEY", "AGENT_TOKEN", "AGENT_SECRETS", "AGENT_SECRET_DB_PASSWORD", "super-secret"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("expected %s scrubbed from child env, got: %s", forbidden, joined)
		}
	}
	if !strings.Contains(joined, "SAFE_VAR=keep-me") {
		t.Fatalf("expected SAFE_VAR preserved, got: %s", joined)
	}
}

func TestRebootResume(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	steps := []matcher.Entry{
		{ID: "a", Family: "sql", Start: "unattended", Advances: map[string]any{"sql.shared": 52, "rebootPending": true}},
		{ID: "b", Family: "sql", Start: "unattended", Advances: map[string]any{"sql.shared": 53}},
	}
	run := &executor.Runner{Store: st}
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatal(err)
	}
	pending, entry, err := st.GetRebootCheckpoint(ctx)
	if err != nil || !pending || entry != "a" {
		t.Fatalf("checkpoint: pending=%v entry=%q err=%v", pending, entry, err)
	}
	jm, _ := st.JournalMap(ctx)
	if jm["sql.shared"].(float64) != 52 {
		t.Fatalf("after reboot stop: %v", jm)
	}
	// Second tick resumes past checkpoint and runs remaining steps.
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatal(err)
	}
	pending, _, _ = st.GetRebootCheckpoint(ctx)
	if pending {
		t.Fatal("checkpoint should be cleared")
	}
	jm, _ = st.JournalMap(ctx)
	if jm["sql.shared"].(float64) != 53 {
		t.Fatalf("after resume: %v", jm)
	}
}

func TestRebootResumeGatedPlanRequiresConfirm(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	run := &executor.Runner{Store: st}
	// Simulate a mid-plan reboot on a confirmed gated plan: step `a` applied
	// its advances before the reboot, checkpoint armed on `a`.
	if err := st.SetRebootCheckpoint(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	steps := []matcher.Entry{
		{ID: "a", Family: "sql", Start: "interactive", Advances: map[string]any{"sql.shared": 52}},
		{ID: "b", Family: "sql", Start: "unattended", Advances: map[string]any{"sql.shared": 53}},
	}
	// Recomputed plan is gated and unconfirmed: strict P14 must block the whole
	// plan — including steps after the checkpoint — until re-confirmed.
	if err := run.ExecutePlan(ctx, steps, false); err != nil {
		t.Fatal(err)
	}
	jm, _ := st.JournalMap(ctx)
	if len(jm) != 0 {
		t.Fatalf("gated plan must stay blocked on resume until P14 confirm: %v", jm)
	}
	pending, entry, err := st.GetRebootCheckpoint(ctx)
	if err != nil || !pending || entry != "a" {
		t.Fatalf("checkpoint must survive the P14 wait: pending=%v entry=%q err=%v", pending, entry, err)
	}
	// After confirm the plan resumes past the checkpoint without re-running `a`.
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatal(err)
	}
	pending, _, _ = st.GetRebootCheckpoint(ctx)
	if pending {
		t.Fatal("checkpoint should be cleared after resume")
	}
	jm, _ = st.JournalMap(ctx)
	if jm["sql.shared"].(float64) != 53 {
		t.Fatalf("after confirmed resume only post-checkpoint steps run: %v", jm)
	}
}

func TestStaleRebootCheckpointCleared(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	run := &executor.Runner{Store: st}
	if err := st.SetRebootCheckpoint(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	// The recomputed plan no longer contains the checkpointed entry: the
	// checkpoint must be cleared instead of livelocking every tick.
	steps := []matcher.Entry{
		{ID: "b", Family: "sql", Start: "unattended", Advances: map[string]any{"sql.shared": 53}},
	}
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatal(err)
	}
	pending, _, err := st.GetRebootCheckpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if pending {
		t.Fatal("stale checkpoint should be cleared (no livelock)")
	}
	jm, _ := st.JournalMap(ctx)
	if jm["sql.shared"].(float64) != 53 {
		t.Fatalf("plan should proceed after stale checkpoint clear: %v", jm)
	}
}

func TestExecuteOpsStatementBatch(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	run := &executor.Runner{Store: st}
	jobs := []executor.OpsJob{{
		OpsID:      "11111111-1111-1111-1111-111111111111",
		State:      "queued",
		ExecutorID: "exec.statement_batch", ExecutorRev: 1,
	}}
	if err := run.ExecuteOps(ctx, jobs); err != nil {
		t.Fatal(err)
	}
	jm, _ := st.JournalMap(ctx)
	if len(jm) != 0 {
		t.Fatalf("ops must not advance catalog journal: %v", jm)
	}
	applied, _ := st.ListAppliedEntries(ctx)
	if len(applied) != 0 {
		t.Fatalf("ops must not record catalog journal_entries: %v", applied)
	}
}

func TestExecuteOpsEscapeHatchFailClosed(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	run := &executor.Runner{Store: st}
	err := run.ExecuteOps(ctx, []executor.OpsJob{{
		OpsID:      "22222222-2222-2222-2222-222222222222",
		State:      "queued",
		ArchiveURI: "s3://bucket/ops.zip", ArchiveHash: "abcd", Entrypoint: "run.sh",
	}})
	if err == nil {
		t.Fatal("expected fail-closed without Engine client")
	}
}

func TestExecuteOpsArchiveEscapeSuccess(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	entryName, script := opsEntrypointFixture()
	zipBytes, hash := mustZip(t, entryName, script)

	var lastEvidence string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/ops.zip":
			_, _ = w.Write(zipBytes)
		case r.Method == http.MethodPost && r.URL.Path == "/api/rm/v1/artifacts":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"contentHash":"e1","downloadUri":"/api/rm/v1/artifacts/e1/blob"}`))
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/transition"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if ev, _ := body["evidenceUri"].(string); ev != "" {
				lastEvidence = ev
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client := engineclient.New(srv.URL, "dev-key")
	run := &executor.Runner{
		Store: st, Client: client, ArtifactsDir: t.TempDir(),
	}
	err := run.ExecuteOps(ctx, []executor.OpsJob{{
		OpsID:       "33333333-3333-3333-3333-333333333333",
		State:       "queued",
		ArchiveURI:  srv.URL + "/ops.zip",
		ArchiveHash: hash,
		Entrypoint:  entryName,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if lastEvidence != "/api/rm/v1/artifacts/e1/blob" {
		t.Fatalf("expected uploaded evidence URI reported on transition, got %q", lastEvidence)
	}
}

func TestExecuteOpsArchiveEscapeTraversal(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	entryName, script := opsEntrypointFixture()
	zipBytes, hash := mustZip(t, entryName, script)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write(zipBytes)
		case http.MethodPost:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	client := engineclient.New(srv.URL, "dev-key")
	run := &executor.Runner{Store: st, Client: client, ArtifactsDir: t.TempDir()}
	err := run.ExecuteOps(ctx, []executor.OpsJob{{
		OpsID:      "44444444-4444-4444-4444-444444444444",
		State:      "queued",
		ArchiveURI: srv.URL + "/ops.zip", ArchiveHash: hash,
		Entrypoint: "../" + entryName,
	}})
	if err == nil {
		t.Fatal("expected traversal fail-closed")
	}
}

func opsEntrypointFixture() (name, body string) {
	if runtime.GOOS == "windows" {
		return "run.cmd", "@echo off\r\necho ops-hello\r\nexit /b 0\r\n"
	}
	return "run.sh", "#!/bin/sh\necho ops-hello\nexit 0\n"
}

func mustZip(t *testing.T, name, body string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
	if runtime.GOOS != "windows" {
		hdr.SetMode(0o755)
	}
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestPrefetchEnabledPacks(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	manifest := []byte(`{"format":"manifest","id":"ext.example.pack","rev":1,"ops":[]}`)
	sum := sha256.Sum256(manifest)
	hash := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/executors/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "ext.example.pack", "rev": 1, "contentHash": hash, "format": "manifest",
			})
		case strings.HasPrefix(r.URL.Path, "/api/rm/v1/artifacts/"):
			_, _ = w.Write(manifest)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	run := &executor.Runner{
		Store: st, Client: engineclient.New(srv.URL, "k"), ExecCacheDir: t.TempDir(),
	}
	if err := run.PrefetchEnabledPacks(ctx, []execasset.PackRef{{ID: "ext.example.pack", Rev: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := run.PrefetchEnabledPacks(ctx, []execasset.PackRef{{ID: "ext.example.pack", Rev: 1}}); err != nil {
		t.Fatal(err)
	}
}

func TestPrefetchEnabledPacksMissingFailClosed(t *testing.T) {
	st := openTemp(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	run := &executor.Runner{
		Store: st, Client: engineclient.New(srv.URL, "k"), ExecCacheDir: t.TempDir(),
	}
	err := run.PrefetchEnabledPacks(context.Background(), []execasset.PackRef{{ID: "ext.missing.pack", Rev: 1}})
	if err == nil {
		t.Fatal("expected fail-closed on missing pack")
	}
}

func TestParseOpsJobs(t *testing.T) {
	jobs := executor.ParseOpsJobs([]map[string]any{
		{
			"opsId": "aaa", "state": "queued",
			"executorRef": map[string]any{"id": "exec.statement_batch", "rev": float64(1)},
			"paramsDoc":   map[string]any{"k": "v"},
		},
		{"opsId": "", "state": "queued"},
	})
	if len(jobs) != 1 || jobs[0].ExecutorID != "exec.statement_batch" || jobs[0].ExecutorRev != 1 {
		t.Fatalf("parse: %+v", jobs)
	}
	if jobs[0].Params["k"] != "v" {
		t.Fatalf("params: %+v", jobs[0].Params)
	}
}

func TestMixedPlanStopsAtConfirmGate(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	steps := []matcher.Entry{
		{ID: "u1", Family: "sql", Start: "unattended", Advances: map[string]any{"sql.shared": 52}},
		{ID: "i1", Family: "sql", Start: "unattended_after_confirm", Advances: map[string]any{"sql.shared": 53}},
		{ID: "u2", Family: "sql", Start: "unattended", Advances: map[string]any{"sql.shared": 54}},
	}
	run := &executor.Runner{Store: st}
	if err := run.ExecutePlan(ctx, steps, false); err != nil {
		t.Fatal(err)
	}
	jm, _ := st.JournalMap(ctx)
	if len(jm) != 0 {
		t.Fatalf("strict P14 must block entire plan upfront before step 0 until confirmed: %v", jm)
	}
	// Verify no lease is held while waiting in pending-confirm (P7: OpsJobs can run).
	if ok, err := st.TryAcquireLease(ctx, "ops:check", 1); err != nil || !ok {
		t.Fatalf("expected lease free while plan awaits confirm (P7), ok=%v err=%v", ok, err)
	}
	_ = st.ReleaseLease(ctx)

	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatal(err)
	}
	jm, _ = st.JournalMap(ctx)
	if jm["sql.shared"].(float64) != 54 {
		t.Fatalf("confirmed plan should complete the chain: %v", jm)
	}
}

func TestWasmExecutorEndToEnd(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	t.Setenv("AGENT_EXECUTOR_WASM", "1")
	steps := []matcher.Entry{
		{ID: "w1", Family: "sql", Start: "unattended", ExecutorID: "exec.demo.wasm", ExecutorRev: 1,
			Advances: map[string]any{"sql.shared": 52}},
	}
	run := &executor.Runner{Store: st}
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatal(err)
	}
	jm, _ := st.JournalMap(ctx)
	if jm["sql.shared"].(float64) != 52 {
		t.Fatalf("wasm step should advance journal: %v", jm)
	}
}

func TestWasmExecutorGateOffFailClosed(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	t.Setenv("AGENT_EXECUTOR_WASM", "")
	steps := []matcher.Entry{
		{ID: "w1", Family: "sql", Start: "unattended", ExecutorID: "exec.demo.wasm", ExecutorRev: 1,
			Advances: map[string]any{"sql.shared": 52}},
	}
	run := &executor.Runner{Store: st}
	err := run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected gate fail-closed, got: %v", err)
	}
}

func mustBundle(t *testing.T, manifest packmanifest.Manifest, files map[string][]byte) ([]byte, string) {
	t.Helper()
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name string, data []byte) {
		header := &zip.FileHeader{Name: name, Method: zip.Store}
		writer, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatalf("create zip entry %q: %v", name, err)
		}
		if _, err := writer.Write(data); err != nil {
			t.Fatalf("write zip entry %q: %v", name, err)
		}
	}
	write(packmanifest.ManifestPath, manifestBytes)
	for name, data := range files {
		write(name, data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func readWasmFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "wasmrun", "testdata", name))
	if err != nil {
		t.Fatalf("read wasm fixture %s: %v", name, err)
	}
	return data
}

func packEngineServer(t *testing.T, packID string, rev int, hash string, bundle []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/executors/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": packID, "rev": rev, "contentHash": hash, "format": "archive",
			})
		case strings.HasPrefix(r.URL.Path, "/api/rm/v1/artifacts/"):
			_, _ = w.Write(bundle)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// packEngineOpsServer also accepts OpsJob transitions so ExecuteOps can report
// a handler-backed bundle engine result.
func packEngineOpsServer(t *testing.T, packID string, rev int, hash string, bundle []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/executors/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": packID, "rev": rev, "contentHash": hash, "format": "archive",
			})
		case strings.HasPrefix(r.URL.Path, "/api/rm/v1/artifacts/"):
			_, _ = w.Write(bundle)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/transition"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func packEngineRunner(t *testing.T, st *store.Store, srv *httptest.Server, packID string, rev int, hash string) *executor.Runner {
	t.Helper()
	return &executor.Runner{
		Store:              st,
		Client:             engineclient.New(srv.URL, "k"),
		ExecCacheDir:       t.TempDir(),
		EnabledPacks:       map[string]struct{}{packID: {}},
		ExpectedPackHashes: map[string]string{fmt.Sprintf("%s@%d", packID, rev): hash},
	}
}

func TestArchiveProgramEngineEndToEnd(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.demo.pack",
		Rev:        1,
		Executors: []packmanifest.ExecutorEntry{{
			ID: "ext.demo.pack:engine", Module: "engines/engine.json",
		}},
	}
	files := map[string][]byte{
		"engines/engine.json": []byte(`{"format":"manifest","statements":[{"op":"log","params":{"message":"bundle engine"}}]}`),
	}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineServer(t, "ext.demo.pack", 1, hash, bundle)
	run := packEngineRunner(t, st, srv, "ext.demo.pack", 1, hash)
	steps := []matcher.Entry{{
		ID: "app.db", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack:engine", ExecutorRev: 1,
		Advances: map[string]any{"app.db": 2},
	}}
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatalf("bundle statement_batch engine failed: %v", err)
	}
	jm, _ := st.JournalMap(ctx)
	if jm["app.db"].(float64) != 2 {
		t.Fatalf("bundle engine should advance the journal: %v", jm)
	}
}

func TestArchiveWasmEngineEndToEnd(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	t.Setenv("AGENT_EXECUTOR_WASM", "1")
	t.Setenv("AGENT_PACK_HANDLERS", "1")
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.demo.pack",
		Rev:        2,
		Executors: []packmanifest.ExecutorEntry{{
			ID: "ext.demo.pack:wasm-engine", Module: "engines/engine.wasm",
		}},
	}
	files := map[string][]byte{"engines/engine.wasm": readWasmFixture(t, "apply_ok.wasm")}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineServer(t, "ext.demo.pack", 2, hash, bundle)
	run := packEngineRunner(t, st, srv, "ext.demo.pack", 2, hash)
	steps := []matcher.Entry{{
		ID: "app.db", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack:wasm-engine", ExecutorRev: 2,
		Advances: map[string]any{"app.db": 3},
	}}
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatalf("bundle wasm engine failed: %v", err)
	}
	jm, _ := st.JournalMap(ctx)
	if jm["app.db"].(float64) != 3 {
		t.Fatalf("bundle wasm engine should advance the journal: %v", jm)
	}
}

func TestArchiveBareBundleIDFailsClosed(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.demo.pack",
		Rev:        1,
		Executors: []packmanifest.ExecutorEntry{{
			ID: "ext.demo.pack:engine", Module: "engines/engine.json",
		}},
	}
	files := map[string][]byte{
		"engines/engine.json": []byte(`{"format":"manifest","statements":[{"op":"log"}]}`),
	}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineServer(t, "ext.demo.pack", 1, hash, bundle)
	run := packEngineRunner(t, st, srv, "ext.demo.pack", 1, hash)
	steps := []matcher.Entry{{
		ID: "app.db", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack", ExecutorRev: 1,
	}}
	err := run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "bundle requires engine id") {
		t.Fatalf("expected bare bundle id to fail closed, got %v", err)
	}
}

func TestArchiveEngineCustomExportMissingFailsClosed(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	t.Setenv("AGENT_EXECUTOR_WASM", "1")
	t.Setenv("AGENT_PACK_HANDLERS", "1")
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.demo.pack",
		Rev:        1,
		Executors: []packmanifest.ExecutorEntry{{
			ID: "ext.demo.pack:engine", Module: "engines/engine.wasm", Export: "handle_custom",
		}},
	}
	files := map[string][]byte{"engines/engine.wasm": readWasmFixture(t, "apply_ok.wasm")}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineServer(t, "ext.demo.pack", 1, hash, bundle)
	run := packEngineRunner(t, st, srv, "ext.demo.pack", 1, hash)
	steps := []matcher.Entry{{
		ID: "app.db", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack:engine", ExecutorRev: 1,
	}}
	err := run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "missing required export") || !strings.Contains(err.Error(), "handle_custom") {
		t.Fatalf("expected missing custom export fail-closed, got %v", err)
	}
}

func TestLegacyManifestPackExecutorUnchanged(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	program := []byte(`{"format":"manifest","statements":[{"op":"log","params":{"message":"legacy pack"}}]}`)
	sum := sha256.Sum256(program)
	hash := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/executors/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "ext.example.pack", "rev": 1, "contentHash": hash, "format": "manifest",
			})
		case strings.HasPrefix(r.URL.Path, "/api/rm/v1/artifacts/"):
			_, _ = w.Write(program)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	run := &executor.Runner{
		Store:              st,
		Client:             engineclient.New(srv.URL, "k"),
		ExecCacheDir:       t.TempDir(),
		EnabledPacks:       map[string]struct{}{"ext.example.pack": {}},
		ExpectedPackHashes: map[string]string{"ext.example.pack@1": hash},
	}
	steps := []matcher.Entry{{
		ID: "legacy", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.example.pack", ExecutorRev: 1,
		Advances: map[string]any{"legacy": 1},
	}}
	if err := run.ExecutePlan(ctx, steps, true); err != nil {
		t.Fatalf("legacy manifest pack must keep working: %v", err)
	}
	jm, _ := st.JournalMap(ctx)
	if jm["legacy"].(float64) != 1 {
		t.Fatalf("legacy pack should advance the journal: %v", jm)
	}
}

func TestLegacyManifestPackRejectedInTrustMode(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	t.Setenv("AGENT_PACK_TRUST", `{"test":"configured"}`)
	program := []byte(`{"format":"manifest","statements":[{"op":"log","params":{"message":"legacy pack"}}]}`)
	sum := sha256.Sum256(program)
	hash := hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/executors/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "ext.example.pack", "rev": 1, "contentHash": hash, "format": "manifest",
			})
		case strings.HasPrefix(r.URL.Path, "/api/rm/v1/artifacts/"):
			_, _ = w.Write(program)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	run := &executor.Runner{
		Store:              st,
		Client:             engineclient.New(srv.URL, "k"),
		ExecCacheDir:       t.TempDir(),
		EnabledPacks:       map[string]struct{}{"ext.example.pack": {}},
		ExpectedPackHashes: map[string]string{"ext.example.pack@1": hash},
	}
	steps := []matcher.Entry{{
		ID: "legacy", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.example.pack", ExecutorRev: 1,
	}}
	err := run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "AGENT_PACK_TRUST requires a signed archive pack") {
		t.Fatalf("expected legacy ext.* pack to fail closed in trust mode, got %v", err)
	}
}

func TestArchiveWasmEngineGateOffFailClosed(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	t.Setenv("AGENT_EXECUTOR_WASM", "")
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.demo.pack",
		Rev:        1,
		Executors: []packmanifest.ExecutorEntry{{
			ID: "ext.demo.pack:engine", Module: "engines/engine.wasm",
		}},
	}
	files := map[string][]byte{"engines/engine.wasm": readWasmFixture(t, "apply_ok.wasm")}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineServer(t, "ext.demo.pack", 1, hash, bundle)
	run := packEngineRunner(t, st, srv, "ext.demo.pack", 1, hash)
	steps := []matcher.Entry{{
		ID: "app.db", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack:engine", ExecutorRev: 1,
	}}
	err := run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("bundle wasm engine must honor AGENT_EXECUTOR_WASM, got %v", err)
	}
}

func TestExecArchiveRejected(t *testing.T) {
	st := openTemp(t)
	ctx := context.Background()
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.demo.pack",
		Rev:        1,
		Executors: []packmanifest.ExecutorEntry{{
			ID: "ext.demo.pack:engine", Module: "engines/engine.json",
		}},
	}
	files := map[string][]byte{
		"engines/engine.json": []byte(`{"format":"manifest","statements":[{"op":"log"}]}`),
	}
	bundle, hash := mustBundle(t, manifest, files)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/executors/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "exec.custom", "rev": 1, "contentHash": hash, "format": "archive",
			})
		case strings.HasPrefix(r.URL.Path, "/api/rm/v1/artifacts/"):
			_, _ = w.Write(bundle)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	run := &executor.Runner{
		Store: st, Client: engineclient.New(srv.URL, "k"), ExecCacheDir: t.TempDir(),
	}
	steps := []matcher.Entry{{
		ID: "bad", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "exec.custom", ExecutorRev: 1,
	}}
	err := run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "only supported for ext.* packs") {
		t.Fatalf("expected exec.* archive rejection, got %v", err)
	}
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func manifestExecutorServer(t *testing.T, id string, rev int, hash string, data []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/executors/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": id, "rev": rev, "contentHash": hash, "format": "manifest",
			})
		case strings.HasPrefix(r.URL.Path, "/api/rm/v1/artifacts/"):
			_, _ = w.Write(data)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func prepareHandlerRuntime(t *testing.T, run *executor.Runner, manifest packmanifest.Manifest, hash string) {
	t.Helper()
	provides := packruntime.ProvidesFromManifest(manifest)
	if err := run.PrepareHandlerRuntime(context.Background(), []engineclient.EnabledPack{{
		ID: manifest.ID, Rev: manifest.Rev, ContentHash: hash, Provides: &provides,
	}}); err != nil {
		t.Fatalf("prepare handler runtime: %v", err)
	}
}

func handlerBundleRunner(t *testing.T, st *store.Store, srv *httptest.Server, packID string, rev int, hash string, profile *capability.Profile) *executor.Runner {
	t.Helper()
	return &executor.Runner{
		Store:              st,
		Client:             engineclient.New(srv.URL, "k"),
		ExecCacheDir:       t.TempDir(),
		EnabledPacks:       map[string]struct{}{packID: {}},
		ExpectedPackHashes: map[string]string{fmt.Sprintf("%s@%d", packID, rev): hash},
		HandlerProfile:     profile,
	}
}

func TestHandlerBackedOpsEndToEnd(t *testing.T) {
	cases := []struct {
		name      string
		handlerID string
		op        string
		match     map[string]string
		params    map[string]any
	}{
		{
			name: "store_publish", handlerID: "store-publish", op: "store_publish",
			match:  map[string]string{"packageFormat": "declarative_model"},
			params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		},
		{
			name: "sync_tree", handlerID: "sync-tree", op: "sync_tree",
			params: map[string]any{"from": "app/", "to": "/opt/app"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("AGENT_PACK_HANDLERS", "1")
			st := openTemp(t)
			ctx := context.Background()
			manifest := packmanifest.Manifest{
				APIVersion:   packmanifest.APIVersion,
				ID:           "ext.demo.pack",
				Rev:          1,
				Capabilities: []string{"emit_evidence"},
				Handlers: []packmanifest.Handler{{
					ID: tc.handlerID, Op: tc.op, Match: tc.match,
					Module: "handlers/h.wasm", Capabilities: []string{"emit_evidence"},
				}},
				Executors: []packmanifest.ExecutorEntry{{ID: "ext.demo.pack:engine", Module: "engines/engine.json"}},
			}
			programBytes, err := json.Marshal(execasset.Program{
				Statements: []execasset.Statement{{Op: tc.op, Params: tc.params}},
			})
			if err != nil {
				t.Fatal(err)
			}
			files := map[string][]byte{
				"handlers/h.wasm":     readWasmFixture(t, "apply_ok.wasm"),
				"engines/engine.json": programBytes,
			}
			bundle, hash := mustBundle(t, manifest, files)
			srv := packEngineServer(t, "ext.demo.pack", 1, hash, bundle)
			run := handlerBundleRunner(t, st, srv, "ext.demo.pack", 1, hash, &capability.Profile{Grant: []string{"emit_evidence"}})
			prepareHandlerRuntime(t, run, manifest, hash)
			steps := []matcher.Entry{{
				ID: "app.db", Rev: 1, Family: "app", Start: "unattended",
				ExecutorID: "ext.demo.pack:engine", ExecutorRev: 1,
				Advances: map[string]any{"app.db": 2},
			}}
			if err := run.ExecutePlan(ctx, steps, true); err != nil {
				t.Fatalf("handler-backed %s failed: %v", tc.op, err)
			}
			jm, _ := st.JournalMap(ctx)
			if jm["app.db"].(float64) != 2 {
				t.Fatalf("handler-backed step should advance the journal: %v", jm)
			}
		})
	}
}

func TestHandlerMissingFailsClosed(t *testing.T) {
	t.Setenv("AGENT_PACK_HANDLERS", "1")
	st := openTemp(t)
	ctx := context.Background()
	programBytes, err := json.Marshal(execasset.Program{Statements: []execasset.Statement{{
		Op:     "store_publish",
		Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	hash := hashBytes(programBytes)
	srv := manifestExecutorServer(t, "exec.preflight", 1, hash, programBytes)
	run := &executor.Runner{
		Store: st, Client: engineclient.New(srv.URL, "k"), ExecCacheDir: t.TempDir(),
		HandlerProfile: &capability.Profile{},
	}
	if err := run.PrepareHandlerRuntime(ctx, nil); err != nil {
		t.Fatal(err)
	}
	steps := []matcher.Entry{{
		ID: "app", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "exec.preflight", ExecutorRev: 1,
	}}
	err = run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "no handler registered") {
		t.Fatalf("expected missing handler to fail closed, got %v", err)
	}
}

func TestProgramPreflightNoSideEffects(t *testing.T) {
	t.Setenv("AGENT_PACK_HANDLERS", "1")
	st := openTemp(t)
	ctx := context.Background()
	docPath := filepath.Join(t.TempDir(), "doc.json")
	if err := os.WriteFile(docPath, []byte(`{"keep":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	stop := false // preflight must fail closed even when stopOnError is false
	programBytes, err := json.Marshal(execasset.Program{
		StopOnError: &stop,
		Statements: []execasset.Statement{
			{Op: "patch_doc", Params: map[string]any{"path": docPath, "set": map[string]any{"patched": true}}},
			{Op: "store_publish", Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	hash := hashBytes(programBytes)
	srv := manifestExecutorServer(t, "exec.preflight", 1, hash, programBytes)
	run := &executor.Runner{
		Store: st, Client: engineclient.New(srv.URL, "k"), ExecCacheDir: t.TempDir(),
		HandlerProfile: &capability.Profile{},
	}
	if err := run.PrepareHandlerRuntime(ctx, nil); err != nil {
		t.Fatal(err)
	}
	steps := []matcher.Entry{{
		ID: "app", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "exec.preflight", ExecutorRev: 1,
	}}
	err = run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "statement[1]") {
		t.Fatalf("expected preflight failure on statement 1, got %v", err)
	}
	raw, readErr := os.ReadFile(docPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(raw) != `{"keep":1}` {
		t.Fatalf("preflight must fail before statement 0 side effects, doc=%s", raw)
	}
}

func TestBundleProgramPreflightNoSideEffects(t *testing.T) {
	t.Setenv("AGENT_PACK_HANDLERS", "1")
	st := openTemp(t)
	ctx := context.Background()
	docPath := filepath.Join(t.TempDir(), "doc.json")
	if err := os.WriteFile(docPath, []byte(`{"keep":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.demo.pack",
		Rev:        1,
		Executors:  []packmanifest.ExecutorEntry{{ID: "ext.demo.pack:engine", Module: "engines/engine.json"}},
	}
	stop := false // preflight must fail closed even when stopOnError is false
	programBytes, err := json.Marshal(execasset.Program{
		StopOnError: &stop,
		Statements: []execasset.Statement{
			{Op: "patch_doc", Params: map[string]any{"path": docPath, "set": map[string]any{"patched": true}}},
			{Op: "store_publish", Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"engines/engine.json": programBytes}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineServer(t, "ext.demo.pack", 1, hash, bundle)
	run := handlerBundleRunner(t, st, srv, "ext.demo.pack", 1, hash, &capability.Profile{})
	prepareHandlerRuntime(t, run, manifest, hash)
	steps := []matcher.Entry{{
		ID: "app", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack:engine", ExecutorRev: 1,
	}}
	err = run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "no handler registered") {
		t.Fatalf("expected bundle program preflight failure, got %v", err)
	}
	raw, readErr := os.ReadFile(docPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(raw) != `{"keep":1}` {
		t.Fatalf("bundle engine preflight must fail before statement 0, doc=%s", raw)
	}
}

func TestHandlerSecretDeniedFailsClosed(t *testing.T) {
	t.Setenv("AGENT_PACK_HANDLERS", "1")
	st := openTemp(t)
	ctx := context.Background()
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           "ext.demo.pack",
		Rev:          1,
		Capabilities: []string{"resolve_secret"},
		Handlers: []packmanifest.Handler{{
			ID: "store-publish", Op: "store_publish",
			Match:        map[string]string{"packageFormat": "declarative_model"},
			Module:       "handlers/secret.wasm",
			Capabilities: []string{"resolve_secret"},
			Secrets:      []string{"dbCred"},
		}},
		Executors: []packmanifest.ExecutorEntry{{ID: "ext.demo.pack:engine", Module: "engines/engine.json"}},
	}
	// The secretRef lives in the program params: the executor must not try to
	// resolve it before the guest (the handler resolves it via env.secret_get).
	programBytes, err := json.Marshal(execasset.Program{
		Params: map[string]any{"credentials": map[string]any{"secretRef": "dbCred"}},
		Statements: []execasset.Statement{{
			Op:     "store_publish",
			Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"handlers/secret.wasm": secretProbeModule("dbCred"),
		"engines/engine.json":  programBytes,
	}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineServer(t, "ext.demo.pack", 1, hash, bundle)
	// The profile grants resolve_secret but does not allowlist dbCred: the
	// three-way allowlist must deny the guest call.
	run := handlerBundleRunner(t, st, srv, "ext.demo.pack", 1, hash, &capability.Profile{Grant: []string{"resolve_secret"}})
	prepareHandlerRuntime(t, run, manifest, hash)
	steps := []matcher.Entry{{
		ID: "app.db", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack:engine", ExecutorRev: 1,
	}}
	err = run.ExecutePlan(ctx, steps, true)
	if err == nil || !strings.Contains(err.Error(), "status=-3") {
		t.Fatalf("expected denied secret to fail the handler step, got %v", err)
	}
}

func TestDisabledPackMidPlanFailsNextStep(t *testing.T) {
	t.Setenv("AGENT_PACK_HANDLERS", "1")
	st := openTemp(t)
	ctx := context.Background()
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           "ext.demo.pack",
		Rev:          1,
		Capabilities: []string{"emit_evidence"},
		Handlers: []packmanifest.Handler{{
			ID: "store-publish", Op: "store_publish",
			Match:        map[string]string{"packageFormat": "declarative_model"},
			Module:       "handlers/h.wasm",
			Capabilities: []string{"emit_evidence"},
		}},
		Executors: []packmanifest.ExecutorEntry{
			{ID: "ext.demo.pack:log-engine", Module: "engines/log.json"},
			{ID: "ext.demo.pack:handler-engine", Module: "engines/handler.json"},
		},
	}
	logProgram, _ := json.Marshal(execasset.Program{Statements: []execasset.Statement{{Op: "log", Params: map[string]any{"message": "first"}}}})
	handlerProgram, _ := json.Marshal(execasset.Program{Statements: []execasset.Statement{{
		Op:     "store_publish",
		Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
	}}})
	files := map[string][]byte{
		"handlers/h.wasm":      readWasmFixture(t, "apply_ok.wasm"),
		"engines/log.json":     logProgram,
		"engines/handler.json": handlerProgram,
	}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineServer(t, "ext.demo.pack", 1, hash, bundle)
	run := handlerBundleRunner(t, st, srv, "ext.demo.pack", 1, hash, &capability.Profile{Grant: []string{"emit_evidence"}})
	prepareHandlerRuntime(t, run, manifest, hash)

	first := matcher.Entry{ID: "one", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack:log-engine", ExecutorRev: 1,
		Advances: map[string]any{"one": 1}}
	if err := run.ExecutePlan(ctx, []matcher.Entry{first}, true); err != nil {
		t.Fatalf("first step should succeed: %v", err)
	}

	// The next tick's /due no longer pins the pack: the next step must fail
	// closed, with no fallback to another pack or a stale handler.
	run.EnabledPacks = map[string]struct{}{}
	if err := run.PrepareHandlerRuntime(ctx, nil); err != nil {
		t.Fatal(err)
	}
	second := matcher.Entry{ID: "two", Rev: 1, Family: "app", Start: "unattended",
		ExecutorID: "ext.demo.pack:handler-engine", ExecutorRev: 1,
		Advances: map[string]any{"two": 2}}
	err := run.ExecutePlan(ctx, []matcher.Entry{second}, true)
	if err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("disabled pack must fail the next step closed, got %v", err)
	}
	jm, _ := st.JournalMap(ctx)
	if _, advanced := jm["two"]; advanced {
		t.Fatalf("failed step must not advance the journal: %v", jm)
	}
}

func TestOpsJobHandlerBacked(t *testing.T) {
	t.Setenv("AGENT_PACK_HANDLERS", "1")
	st := openTemp(t)
	ctx := context.Background()
	manifest := packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           "ext.demo.pack",
		Rev:          1,
		Capabilities: []string{"emit_evidence"},
		Handlers: []packmanifest.Handler{{
			ID: "store-publish", Op: "store_publish",
			Match:        map[string]string{"packageFormat": "declarative_model"},
			Module:       "handlers/h.wasm",
			Capabilities: []string{"emit_evidence"},
		}},
		Executors: []packmanifest.ExecutorEntry{{ID: "ext.demo.pack:engine", Module: "engines/engine.json"}},
	}
	programBytes, _ := json.Marshal(execasset.Program{Statements: []execasset.Statement{{
		Op:     "store_publish",
		Params: map[string]any{"package": "pkg", "packageFormat": "declarative_model"},
	}}})
	files := map[string][]byte{
		"handlers/h.wasm":     readWasmFixture(t, "apply_ok.wasm"),
		"engines/engine.json": programBytes,
	}
	bundle, hash := mustBundle(t, manifest, files)
	srv := packEngineOpsServer(t, "ext.demo.pack", 1, hash, bundle)
	run := handlerBundleRunner(t, st, srv, "ext.demo.pack", 1, hash, &capability.Profile{Grant: []string{"emit_evidence"}})
	prepareHandlerRuntime(t, run, manifest, hash)
	jobs := []executor.OpsJob{{
		OpsID:      "55555555-5555-5555-5555-555555555555",
		State:      "queued",
		ExecutorID: "ext.demo.pack:engine", ExecutorRev: 1,
	}}
	if err := run.ExecuteOps(ctx, jobs); err != nil {
		t.Fatalf("ops job with handler-backed op failed: %v", err)
	}
	applied, _ := st.ListAppliedEntries(ctx)
	if len(applied) != 0 {
		t.Fatalf("ops must not record catalog journal entries: %+v", applied)
	}
}

func TestRunToolFailsClosedWithoutGrant(t *testing.T) {
	run := &executor.Runner{HandlerProfile: &capability.Profile{}}
	if _, err := run.RunTool(context.Background(), "psql", nil); err == nil || !strings.Contains(err.Error(), "not granted") {
		t.Fatalf("expected tool_run default-deny, got %v", err)
	}
}

func TestWriteEvidence(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("AGENT_EVIDENCE_DIR", dir)
	run := &executor.Runner{}
	hash, err := run.WriteEvidence(context.Background(), "diag", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hash) != 64 {
		t.Fatalf("evidence hash = %q, want sha256 hex", hash)
	}
	if _, err := os.Stat(filepath.Join(dir, hash+".bin")); err != nil {
		t.Fatalf("evidence blob missing: %v", err)
	}
}

func TestLeaseTTL(t *testing.T) {
	t.Setenv("AGENT_EXECUTOR_WASM_TIMEOUT", "")
	if got := executor.LeaseTTL(); got != 15*time.Minute {
		t.Fatalf("default lease TTL = %s, want 15m", got)
	}
	t.Setenv("AGENT_EXECUTOR_WASM_TIMEOUT", "20m")
	if got := executor.LeaseTTL(); got != 25*time.Minute {
		t.Fatalf("env lease TTL = %s, want 25m", got)
	}
	t.Setenv("AGENT_EXECUTOR_WASM_TIMEOUT", "bogus")
	if got := executor.LeaseTTL(); got != 15*time.Minute {
		t.Fatalf("invalid env lease TTL = %s, want the 15m default", got)
	}
}

// --- minimal wasm encoder for the secret probe fixture ---

type testWasm struct{ b []byte }

func (m *testWasm) raw(bs ...byte) { m.b = append(m.b, bs...) }

func (m *testWasm) u(v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		m.raw(b)
		if v == 0 {
			return
		}
	}
}

func (m *testWasm) s(v int32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			m.raw(b)
			return
		}
		m.raw(b | 0x80)
	}
}

func (m *testWasm) name(s string) {
	m.u(uint32(len(s)))
	m.b = append(m.b, s...)
}

func testWasmVecBytes(items []byte) []byte {
	h := &testWasm{}
	h.u(uint32(len(items)))
	return append(h.b, items...)
}

func testWasmVec(items ...[]byte) []byte {
	h := &testWasm{}
	h.u(uint32(len(items)))
	for _, item := range items {
		h.b = append(h.b, item...)
	}
	return h.b
}

func testWasmSection(id byte, payload []byte) []byte {
	h := &testWasm{}
	h.u(uint32(len(payload)))
	out := []byte{id}
	out = append(out, h.b...)
	return append(out, payload...)
}

func testWasmFuncType(params, results []byte) []byte {
	out := []byte{0x60}
	out = append(out, testWasmVecBytes(params)...)
	return append(out, testWasmVecBytes(results)...)
}

func testWasmImport(module, field string, typeIdx uint32) []byte {
	m := &testWasm{}
	m.name(module)
	m.name(field)
	m.raw(0x00)
	m.u(typeIdx)
	return m.b
}

func testWasmExport(name string, kind byte, idx uint32) []byte {
	m := &testWasm{}
	m.name(name)
	m.raw(kind)
	m.u(idx)
	return m.b
}

func testWasmCode(body []byte) []byte {
	full := append([]byte{0x00}, body...)
	m := &testWasm{}
	m.u(uint32(len(full)))
	return append(m.b, full...)
}

func testWasmIdx(v uint32) []byte {
	m := &testWasm{}
	m.u(v)
	return m.b
}

type testWasmData struct {
	offset uint32
	data   []byte
}

func testWasmDataSegments(segments []testWasmData) []byte {
	items := make([][]byte, len(segments))
	for i, seg := range segments {
		m := &testWasm{}
		m.raw(0x00) // active, memory 0
		m.raw(0x41) // i32.const
		m.s(int32(seg.offset))
		m.raw(0x0b) // end
		m.u(uint32(len(seg.data)))
		m.b = append(m.b, seg.data...)
		items[i] = m.b
	}
	return testWasmVec(items...)
}

func testWasmBuild(types [][]byte, imports [][]byte, funcs []uint32, memMin uint32, exports [][]byte, codes [][]byte, data []testWasmData) []byte {
	out := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	out = append(out, testWasmSection(1, testWasmVec(types...))...)
	if len(imports) > 0 {
		out = append(out, testWasmSection(2, testWasmVec(imports...))...)
	}
	fn := make([][]byte, len(funcs))
	for i, typeIdx := range funcs {
		fn[i] = testWasmIdx(typeIdx)
	}
	out = append(out, testWasmSection(3, testWasmVec(fn...))...)
	mem := &testWasm{}
	mem.raw(0x00)
	mem.u(memMin)
	out = append(out, testWasmSection(5, testWasmVec(mem.b))...)
	out = append(out, testWasmSection(7, testWasmVec(exports...))...)
	codeEntries := make([][]byte, len(codes))
	for i, body := range codes {
		codeEntries[i] = testWasmCode(body)
	}
	out = append(out, testWasmSection(10, testWasmVec(codeEntries...))...)
	if len(data) > 0 {
		out = append(out, testWasmSection(11, testWasmDataSegments(data))...)
	}
	return out
}

func testWasmAllocBody() []byte {
	m := &testWasm{}
	m.raw(0x41)
	m.s(4096)
	m.raw(0x0b)
	return m.b
}

// secretProbeModule builds a guest that calls env.secret_get(name, 0, 0) and
// returns the status. It proves the three-way secret allowlist fails closed.
func secretProbeModule(name string) []byte {
	types := [][]byte{
		testWasmFuncType([]byte{0x7f}, []byte{0x7f}),                   // alloc
		testWasmFuncType([]byte{0x7f, 0x7f}, []byte{0x7f}),             // apply
		testWasmFuncType([]byte{0x7f, 0x7f}, nil),                      // log/fail
		testWasmFuncType([]byte{0x7f, 0x7f, 0x7f, 0x7f}, []byte{0x7f}), // secret_get
	}
	imports := [][]byte{
		testWasmImport("env", "log", 2),
		testWasmImport("env", "fail", 2),
		testWasmImport("env", "secret_get", 3),
	}
	exports := [][]byte{
		testWasmExport("memory", 0x02, 0),
		testWasmExport("alloc", 0x00, 3),
		testWasmExport("apply", 0x00, 4),
	}
	body := &testWasm{}
	body.raw(0x41)
	body.s(1024)
	body.raw(0x41)
	body.s(int32(len(name)))
	body.raw(0x41, 0x00)
	body.raw(0x41, 0x00)
	body.raw(0x10, 0x02) // call secret_get
	body.raw(0x0b)
	return testWasmBuild(types, imports, []uint32{0, 1}, 1, exports,
		[][]byte{testWasmAllocBody(), body.b}, []testWasmData{{offset: 1024, data: []byte(name)}})
}

func openTemp(t *testing.T) *store.Store {
	t.Helper()
	// In-memory SQLite keeps the Agent store self-contained; modernc pins one
	// connection so schema and state persist for the test's lifetime.
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}
