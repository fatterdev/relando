package executor

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/archiveio"
)

func TestResolveWithinRootTraversal(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "ok.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveWithinRoot(root, "../ok.txt"); err == nil {
		t.Fatal("expected traversal fail")
	}
	if _, err := resolveWithinRoot(root, "/tmp/x"); err == nil {
		t.Fatal("expected abs fail")
	}
	got, err := resolveWithinRoot(root, "ok.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got, "ok.txt") {
		t.Fatalf("got %s", got)
	}
}

func TestExtractZipRejectsEscape(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("../evil.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("nope"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "bad.zip")
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "root")
	_ = os.MkdirAll(dest, 0o755)
	if err := archiveio.ExtractZipSafe(zipPath, dest, archiveio.Limits{}); err == nil {
		t.Fatal("expected escape rejection")
	}
}
