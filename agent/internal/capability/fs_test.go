package capability

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fsBroker(t *testing.T, roots map[string]string) *Broker {
	t.Helper()
	profile := &Profile{
		Grant: []string{"fs_read", "fs_write_scoped"},
		FS:    FSConfig{Roots: roots},
	}
	return NewBroker(BrokerOptions{Profile: profile, Logf: func(string, ...any) {}})
}

func TestFSWriteReadRoundTrip(t *testing.T) {
	root := t.TempDir()
	b := fsBroker(t, map[string]string{"app": root})
	if err := b.FSWrite("app", "nested/dir/file.txt", []byte("hello")); err != nil {
		t.Fatalf("FSWrite: %v", err)
	}
	data, err := b.FSRead("app", "nested/dir/file.txt")
	if err != nil {
		t.Fatalf("FSRead: %v", err)
	}
	if string(data) != "hello" {
		t.Fatalf("read %q", data)
	}
	// Atomic write must not leave temp files behind.
	entries, err := os.ReadDir(filepath.Join(root, "nested", "dir"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".relando-") {
			t.Fatalf("temp file left behind: %s", entry.Name())
		}
	}
}

func TestFSTraversalRejected(t *testing.T) {
	root := t.TempDir()
	b := fsBroker(t, map[string]string{"app": root})
	paths := []string{
		"../escape.txt",
		"..\\escape.txt",
		"nested/../../escape.txt",
		"/absolute.txt",
		`C:\absolute.txt`,
		"",
		"nul\x00byte",
	}
	for _, rel := range paths {
		if _, err := b.FSRead("app", rel); err == nil {
			t.Fatalf("FSRead(%q) unexpectedly succeeded", rel)
		}
		if err := b.FSWrite("app", rel, []byte("x")); err == nil {
			t.Fatalf("FSWrite(%q) unexpectedly succeeded", rel)
		}
	}
}

func TestFSUnknownRootDenied(t *testing.T) {
	b := fsBroker(t, map[string]string{"app": t.TempDir()})
	if _, err := b.FSRead("other", "file.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied for unknown root, got %v", err)
	}
}

func TestFSGrantRequired(t *testing.T) {
	root := t.TempDir()
	profile := &Profile{FS: FSConfig{Roots: map[string]string{"app": root}}}
	b := NewBroker(BrokerOptions{Profile: profile, Logf: func(string, ...any) {}})
	if _, err := b.FSRead("app", "file.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied without grant, got %v", err)
	}
	if err := b.FSWrite("app", "file.txt", []byte("x")); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied without grant, got %v", err)
	}
}

func TestFSSymlinkEscapeRejected(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	for _, dir := range []string{root, outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks unavailable on this host: %v", err)
	}
	b := fsBroker(t, map[string]string{"app": root})
	if _, err := b.FSRead("app", "link/secret.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected symlink read escape denied, got %v", err)
	}
	if err := b.FSWrite("app", "link/new.txt", []byte("x")); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected symlink write escape denied, got %v", err)
	}
}

func TestFSSymlinkTargetRejectedOnWrite(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target.txt")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable on this host: %v", err)
	}
	b := fsBroker(t, map[string]string{"app": root})
	if err := b.FSWrite("app", "link.txt", []byte("new")); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected symlink target write denied, got %v", err)
	}
}

func TestCleanRelativePath(t *testing.T) {
	ok := map[string]string{
		"file.txt":      "file.txt",
		"dir/file.txt":  "dir" + string(os.PathSeparator) + "file.txt",
		"dir\\file.txt": "dir" + string(os.PathSeparator) + "file.txt",
		"./dir/../file": "file",
	}
	for in, want := range ok {
		got, err := cleanRelativePath(in)
		if err != nil {
			t.Fatalf("cleanRelativePath(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("cleanRelativePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFSImportsExposeTwoCallProtocol(t *testing.T) {
	// writeGuestBuffer is the shared two-call helper used by fs/secret/store.
	if got := writeGuestBuffer(nil, 0, 0, []byte("abc")); got != 3 {
		t.Fatalf("size probe = %d, want 3", got)
	}
	if got := writeGuestBuffer(nil, 1, 2, []byte("abc")); got != StatusBufferTooSmall {
		t.Fatalf("small buffer = %d, want %d", got, StatusBufferTooSmall)
	}
}

func TestFSReadAbsolute(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "version.txt")
	if err := os.WriteFile(target, []byte("1.2.3"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := fsBroker(t, map[string]string{"app": root})
	resolved, data, err := b.FSReadAbsolute(target)
	if err != nil {
		t.Fatalf("FSReadAbsolute: %v", err)
	}
	if string(data) != "1.2.3" || resolved == "" {
		t.Fatalf("read = %q resolved = %q", data, resolved)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.FSReadAbsolute(outside); !errors.Is(err, ErrDenied) {
		t.Fatalf("outside root = %v, want denied", err)
	}
	if _, _, err := b.FSReadAbsolute(root); !errors.Is(err, ErrDenied) {
		t.Fatalf("directory = %v, want denied", err)
	}
	if _, _, err := b.FSReadAbsolute(`\\?\C:\Windows\win.ini`); !errors.Is(err, ErrDenied) {
		t.Fatalf("device path = %v, want denied", err)
	}
}
