package agentkey

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.key")
	want := Key{
		KeyID:     "0123456789abcdef",
		Token:     "rmk_0123456789abcdef_secret",
		HostID:    "host-a",
		CreatedAt: time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC),
	}
	if err := Save(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("roundtrip: got %+v want %+v", got, want)
	}
	if got.Age(want.CreatedAt.Add(48*time.Hour)) != 48*time.Hour {
		t.Fatalf("age: %v", got.Age(want.CreatedAt.Add(48*time.Hour)))
	}
}

func TestLoadMissingAndInvalid(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "missing.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
	path := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(path, []byte(`{"token":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("empty token must fail")
	}
	if err := Save(path, Key{}); err == nil {
		t.Fatal("save without token must fail")
	}
}

func TestLoadUsesModTimeWhenCreatedAtMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(path, []byte(`{"token":"rmk_x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mod := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(path, mod, mod); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CreatedAt.Equal(mod) {
		t.Fatalf("createdAt=%v want %v", got.CreatedAt, mod)
	}
}
