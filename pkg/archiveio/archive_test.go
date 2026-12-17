package archiveio

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeZip(t *testing.T, dir string, files map[string][]byte, dirs []string, method uint16) string {
	t.Helper()
	path := filepath.Join(dir, "payload.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, d := range dirs {
		if _, err := zw.Create(d + "/"); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range files {
		h := &zip.FileHeader{Name: name, Method: method}
		h.SetMode(0o755)
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestExtractZipSafeHappyPath(t *testing.T) {
	dir := t.TempDir()
	zipPath := writeZip(t, dir, map[string][]byte{
		"nested/deep/file.txt": []byte("hello"),
		"top.txt":              []byte("world"),
	}, []string{"nested"}, zip.Deflate)
	root := filepath.Join(dir, "root")
	if err := ExtractZipSafe(zipPath, root, Limits{}); err != nil {
		t.Fatalf("extract: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(root, "nested", "deep", "file.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("nested file: %q %v", got, err)
	}
	if got, _ := os.ReadFile(filepath.Join(root, "top.txt")); string(got) != "world" {
		t.Fatalf("top file: %q", got)
	}
}

func TestExtractZipSafeRejectsEscapes(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	cases := []struct {
		name    string
		entries map[string][]byte
		wantErr string
	}{
		{"dotdot", map[string][]byte{"../evil.txt": []byte("x")}, "path escape"},
		{"absolute", map[string][]byte{"/abs/evil.txt": []byte("x")}, "absolute path"},
		{"windows drive", map[string][]byte{"C:\\evil.txt": []byte("x")}, "non-portable"},
		{"backslash", map[string][]byte{"a\\b.txt": []byte("x")}, "non-portable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			zipPath := writeZip(t, dir, tc.entries, nil, zip.Deflate)
			err := ExtractZipSafe(zipPath, root, Limits{})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want %q error, got %v", tc.wantErr, err)
			}
			if _, statErr := os.Stat(filepath.Join(dir, "evil.txt")); statErr == nil {
				t.Fatal("escape wrote outside root")
			}
		})
	}
}

func TestExtractZipSafeLimitsAndSpoofedHeader(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root")

	// File-count limit.
	zipPath := writeZip(t, dir, map[string][]byte{"a": {}, "b": {}, "c": {}}, nil, zip.Store)
	if err := ExtractZipSafe(zipPath, root, Limits{MaxFiles: 2}); err == nil {
		t.Fatal("file-count limit not enforced")
	}

	// Declared total uncompressed size guard.
	big := writeZip(t, dir, map[string][]byte{"big.bin": make([]byte, 128)}, nil, zip.Store)
	if err := ExtractZipSafe(big, root, Limits{MaxTotalBytes: 64}); err == nil {
		t.Fatal("total-bytes limit not enforced")
	}

	// Per-entry guard.
	if err := ExtractZipSafe(big, root, Limits{MaxEntryBytes: 32}); err == nil {
		t.Fatal("per-entry limit not enforced")
	}

	// Spoofed central-directory UncompressedSize == 0 on a Deflate stream must NOT silently truncate!
	spoofPath := writeZip(t, dir, map[string][]byte{"bomb.bin": bytes.Repeat([]byte("A"), 256)}, nil, zip.Deflate)
	rawZip, err := os.ReadFile(spoofPath)
	if err != nil {
		t.Fatal(err)
	}
	// Patch central directory header (signature 0x02014b50) uncompressed size field at offset +24 to 0.
	cdIdx := bytes.Index(rawZip, []byte{0x50, 0x4b, 0x01, 0x02})
	if cdIdx < 0 {
		t.Fatal("missing central directory signature")
	}
	binary.LittleEndian.PutUint32(rawZip[cdIdx+24:cdIdx+28], 0)
	if err := os.WriteFile(spoofPath, rawZip, 0o644); err != nil {
		t.Fatal(err)
	}

	spoofRoot := filepath.Join(dir, "spoof-root")
	err = ExtractZipSafe(spoofPath, spoofRoot, Limits{MaxEntryBytes: 64, MaxTotalBytes: 128})
	if err == nil {
		t.Fatal("expected spoofed-header zip bomb to fail closed instead of truncating")
	}
	if _, statErr := os.Stat(filepath.Join(spoofRoot, "bomb.bin")); statErr == nil {
		t.Fatal("truncated file should have been removed on failure")
	}
}
