package main

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fatterdev/relando/pkg/packsig"
)

func writeTestBundle(t *testing.T, manifest string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entry, err := zw.Create("relando.pack.json")
	if err != nil {
		t.Fatalf("create manifest: %v", err)
	}
	if _, err := entry.Write([]byte(manifest)); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func TestVerifyPack(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	manifest := `{"apiVersion":"relando.ext/v1","id":"ext.test.pack","rev":1}`
	bundle := writeTestBundle(t, manifest)
	sum := sha256.Sum256(bundle)
	hash := hex.EncodeToString(sum[:])
	sig := packsig.Sign(priv, "ext.test.pack", 1, hash)
	sigBytes, _ := json.Marshal(sig)
	trustBytes, _ := json.Marshal(map[string]string{
		packsig.KeyID(pub): base64.StdEncoding.EncodeToString(pub),
	})

	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "pack.zip")
	sigPath := filepath.Join(dir, "signature.json")
	trustPath := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(bundlePath, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, sigBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(trustPath, trustBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	args := []string{"-bundle", bundlePath, "-signature", sigPath, "-trust", trustPath}
	if err := verifyPack(args); err != nil {
		t.Fatalf("verifyPack(valid) = %v", err)
	}
	if err := verifyPack(append(args, "extra")); err == nil {
		t.Fatal("verifyPack(trailing arg) = nil, want failure")
	}
	if err := verifyPack([]string{"-bundle", bundlePath, "-signature", sigPath, "-trust", string(trustBytes)}); err != nil {
		t.Fatalf("verifyPack(inline trust) = %v", err)
	}

	// A different but valid bundle must fail the signature check; this ensures
	// the test does not only exercise a corrupt ZIP parse.
	other := writeTestBundle(t, `{"apiVersion":"relando.ext/v1","id":"ext.test.pack","rev":2}`)
	otherPath := filepath.Join(dir, "other.zip")
	if err := os.WriteFile(otherPath, other, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyPack([]string{"-bundle", otherPath, "-signature", sigPath, "-trust", trustPath}); err == nil {
		t.Fatal("verifyPack(different bundle) = nil, want failure")
	}

	// An unknown key must fail closed.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unknownTrust, _ := json.Marshal(map[string]string{
		packsig.KeyID(otherPub): base64.StdEncoding.EncodeToString(otherPub),
	})
	unknownPath := filepath.Join(dir, "unknown-trust.json")
	if err := os.WriteFile(unknownPath, unknownTrust, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := verifyPack([]string{"-bundle", bundlePath, "-signature", sigPath, "-trust", unknownPath}); err == nil {
		t.Fatal("verifyPack(unknown key) = nil, want failure")
	}
}
