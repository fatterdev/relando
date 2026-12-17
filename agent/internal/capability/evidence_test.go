package capability

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/packmanifest"
)

type fakeUploader struct {
	data [][]byte
	uris []string
	err  error
}

func (f *fakeUploader) UploadEvidence(_ context.Context, data []byte) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	f.data = append(f.data, append([]byte(nil), data...))
	uri := "evidence://fake/" + hex.EncodeToString(data[:4])
	f.uris = append(f.uris, uri)
	return uri, nil
}

func TestEvidenceStoreContentAddressed(t *testing.T) {
	store := NewEvidenceStore(t.TempDir())
	data := []byte("evidence payload")
	ref, err := store.Put("apply-log", data)
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	sum := sha256.Sum256(data)
	if ref.Hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("hash = %s", ref.Hash)
	}
	if ref.Size != len(data) || ref.Kind != "apply-log" {
		t.Fatalf("ref = %+v", ref)
	}
	if _, err := os.Stat(ref.Path); err != nil {
		t.Fatalf("blob missing: %v", err)
	}
	again, err := store.Put("apply-log", data)
	if err != nil {
		t.Fatalf("Put again: %v", err)
	}
	if again.Path != ref.Path || again.Hash != ref.Hash {
		t.Fatalf("not content-addressed: %+v vs %+v", again, ref)
	}
	got, err := store.Get(ref.Hash)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != string(data) {
		t.Fatalf("Get = %q", got)
	}
}

func TestEvidenceStoreRejectsBadInput(t *testing.T) {
	store := NewEvidenceStore(t.TempDir())
	if _, err := store.Put("", []byte("x")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected invalid kind, got %v", err)
	}
	if _, err := store.Get("not-a-hash"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected invalid hash, got %v", err)
	}
	if _, err := store.Get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestBrokerEmitEvidenceAndUploadHook(t *testing.T) {
	dir := t.TempDir()
	profile := &Profile{Grant: []string{"emit_evidence"}}
	b := NewBroker(BrokerOptions{
		Profile:  profile,
		Entry:    Entry{ID: "handler", Capabilities: []packmanifest.Capability{packmanifest.CapEmitEvidence}},
		Evidence: NewEvidenceStore(dir),
		Logf:     func(string, ...any) {},
	})
	ref, err := b.EmitEvidence("apply-log", []byte("hello"))
	if err != nil {
		t.Fatalf("EmitEvidence: %v", err)
	}
	if ref.Hash == "" {
		t.Fatal("missing hash")
	}
	// Duplicate emission deduplicates on upload.
	if _, err := b.EmitEvidence("apply-log", []byte("hello")); err != nil {
		t.Fatal(err)
	}
	uploader := &fakeUploader{}
	uris, err := b.UploadEvidence(context.Background(), uploader)
	if err != nil {
		t.Fatalf("UploadEvidence: %v", err)
	}
	if len(uris) != 1 || len(uploader.data) != 1 {
		t.Fatalf("uris=%v uploads=%d", uris, len(uploader.data))
	}
	if string(uploader.data[0]) != "hello" {
		t.Fatalf("uploaded %q", uploader.data[0])
	}
}

func TestBrokerEmitEvidenceRequiresGrant(t *testing.T) {
	profile := &Profile{}
	b := NewBroker(BrokerOptions{
		Profile:  profile,
		Evidence: NewEvidenceStore(t.TempDir()),
		Logf:     func(string, ...any) {},
	})
	if _, err := b.EmitEvidence("apply-log", []byte("x")); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied, got %v", err)
	}
}

func TestBrokerEmitEvidenceLimit(t *testing.T) {
	profile := &Profile{Grant: []string{"emit_evidence"}}
	b := NewBroker(BrokerOptions{
		Profile:          profile,
		Evidence:         NewEvidenceStore(t.TempDir()),
		MaxEvidenceBytes: 4,
		Logf:             func(string, ...any) {},
	})
	if _, err := b.EmitEvidence("apply-log", []byte("12345")); !errors.Is(err, ErrLimit) {
		t.Fatalf("expected limit, got %v", err)
	}
}

func TestRetentionFromEnv(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    time.Duration
		wantErr bool
	}{
		{name: "unset keeps forever", raw: "", want: 0},
		{name: "zero keeps forever", raw: "0", want: 0},
		{name: "zero duration keeps forever", raw: "0s", want: 0},
		{name: "positive duration", raw: "720h", want: 720 * time.Hour},
		{name: "negative rejected", raw: "-1h", wantErr: true},
		{name: "malformed rejected", raw: "forever", wantErr: true},
		{name: "missing unit rejected", raw: "30", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvEvidenceRetention, tc.raw)
			got, err := RetentionFromEnv()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %v", tc.raw, got)
				}
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("expected invalid, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("RetentionFromEnv(%q): %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("RetentionFromEnv(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestEvidencePruneRemovesOldPairs(t *testing.T) {
	dir := t.TempDir()
	store := NewEvidenceStore(dir)
	oldRef, err := store.Put("apply-log", []byte("old payload"))
	if err != nil {
		t.Fatalf("Put old: %v", err)
	}
	recentRef, err := store.Put("apply-log", []byte("recent payload"))
	if err != nil {
		t.Fatalf("Put recent: %v", err)
	}
	now := time.Now()
	old := now.Add(-48 * time.Hour)
	for _, p := range []string{oldRef.Path, store.MetaPath(oldRef.Hash)} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatalf("Chtimes %s: %v", p, err)
		}
	}
	cutoff := now.Add(-24 * time.Hour)

	result, err := store.Prune(cutoff)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if result.Blobs != 1 || result.Metadata != 1 {
		t.Fatalf("result = %+v, want one blob and one metadata file", result)
	}
	for _, p := range []string{oldRef.Path, store.MetaPath(oldRef.Hash)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("old file %s still present (err=%v)", p, err)
		}
	}
	for _, p := range []string{recentRef.Path, store.MetaPath(recentRef.Hash)} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("recent file %s missing: %v", p, err)
		}
	}

	// Prune is idempotent and safe to call repeatedly.
	result, err = store.Prune(cutoff)
	if err != nil {
		t.Fatalf("Prune again: %v", err)
	}
	if result != (PruneResult{}) {
		t.Fatalf("second prune = %+v, want zero", result)
	}
}

func TestEvidencePruneIgnoresMalformedNames(t *testing.T) {
	dir := t.TempDir()
	store := NewEvidenceStore(dir)
	old := time.Now().Add(-48 * time.Hour)
	names := []string{
		"notahash.bin",
		"abc.json",
		"notes.txt",
		strings.Repeat("a", 63) + ".bin",
		strings.Repeat("a", 65) + ".bin",
		strings.Repeat("a", 64) + ".txt",
		"..bin",
		"",
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		writeTestFileAt(t, filepath.Join(dir, name), []byte("x"), old)
	}
	// A directory that happens to look like a blob name is not a file.
	if err := os.Mkdir(filepath.Join(dir, strings.Repeat("b", 64)+".bin"), 0o755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}

	result, err := store.Prune(time.Now())
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if result != (PruneResult{}) {
		t.Fatalf("result = %+v, want zero", result)
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("malformed file %q removed: %v", name, err)
		}
	}
}

func TestEvidencePruneHandlesMissingBlob(t *testing.T) {
	dir := t.TempDir()
	store := NewEvidenceStore(dir)
	old := time.Now().Add(-48 * time.Hour)

	// Metadata without its blob is pruned by its own modification time.
	lostHash := strings.Repeat("c", 64)
	writeTestFileAt(t, store.MetaPath(lostHash), []byte(`{"hash":"`+lostHash+`"}`), old)

	// A recent metadata-only entry is kept until it ages out.
	recentHash := strings.Repeat("d", 64)
	writeTestFileAt(t, store.MetaPath(recentHash), []byte(`{"hash":"`+recentHash+`"}`), time.Now())

	// A blob without metadata is still pruned.
	orphanHash := strings.Repeat("e", 64)
	writeTestFileAt(t, store.BlobPath(orphanHash), []byte("orphan"), old)

	result, err := store.Prune(time.Now().Add(-24 * time.Hour))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if result.Blobs != 1 || result.Metadata != 1 {
		t.Fatalf("result = %+v, want one blob and one metadata file", result)
	}
	for _, p := range []string{store.MetaPath(lostHash), store.BlobPath(orphanHash)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("old orphan %s still present (err=%v)", p, err)
		}
	}
	if _, err := os.Stat(store.MetaPath(recentHash)); err != nil {
		t.Fatalf("recent metadata missing: %v", err)
	}
}

func TestEvidencePruneKeepsReemittedPair(t *testing.T) {
	dir := t.TempDir()
	store := NewEvidenceStore(dir)
	ref, err := store.Put("apply-log", []byte("re-emitted payload"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(ref.Path, old, old); err != nil {
		t.Fatalf("Chtimes blob: %v", err)
	}
	// A deduplicated Put rewrites the metadata but leaves the blob untouched.
	if err := os.Chtimes(store.MetaPath(ref.Hash), time.Now(), time.Now()); err != nil {
		t.Fatalf("Chtimes metadata: %v", err)
	}
	result, err := store.Prune(time.Now().Add(-24 * time.Hour))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if result != (PruneResult{}) {
		t.Fatalf("result = %+v, want zero", result)
	}
	for _, p := range []string{ref.Path, store.MetaPath(ref.Hash)} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("re-emitted file %s missing: %v", p, err)
		}
	}
}

func TestEvidencePruneMissingDirAndBadCutoff(t *testing.T) {
	store := NewEvidenceStore(filepath.Join(t.TempDir(), "absent"))
	result, err := store.Prune(time.Now())
	if err != nil {
		t.Fatalf("Prune missing dir: %v", err)
	}
	if result != (PruneResult{}) {
		t.Fatalf("result = %+v, want zero", result)
	}
	if _, err := store.Prune(time.Time{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected invalid zero cutoff, got %v", err)
	}
	var nilStore *EvidenceStore
	if _, err := nilStore.Prune(time.Now()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected unavailable for nil store, got %v", err)
	}
}

func TestEvidenceRetentionZeroKeepsEverything(t *testing.T) {
	t.Setenv(EnvEvidenceRetention, "0")
	retention, err := RetentionFromEnv()
	if err != nil {
		t.Fatalf("RetentionFromEnv: %v", err)
	}
	if retention != 0 {
		t.Fatalf("retention = %v, want 0", retention)
	}
	store := NewEvidenceStore(t.TempDir())
	ref, err := store.Put("apply-log", []byte("kept"))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	old := time.Now().Add(-365 * 24 * time.Hour)
	for _, p := range []string{ref.Path, store.MetaPath(ref.Hash)} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatalf("Chtimes: %v", err)
		}
	}
	// No automatic janitor runs: zero retention means an operator must never
	// call Prune, so both files survive here.
	for _, p := range []string{ref.Path, store.MetaPath(ref.Hash)} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("zero retention removed %s: %v", p, err)
		}
	}
}

func writeTestFileAt(t *testing.T, path string, data []byte, mod time.Time) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}
