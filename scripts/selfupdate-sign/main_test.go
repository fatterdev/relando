package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/packsig"
)

func testKey(seed byte) (ed25519.PrivateKey, string) {
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = seed
	}
	priv := ed25519.NewKeyFromSeed(raw)
	return priv, base64.StdEncoding.EncodeToString(priv.Seed())
}

func testHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

func writeBinary(t *testing.T, dir, name, content string) (string, string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	return path, testHash(content)
}

func writeTrust(t *testing.T, dir, keyID string, pub ed25519.PublicKey) string {
	t.Helper()
	raw, err := json.MarshalIndent(map[string]string{keyID: base64.StdEncoding.EncodeToString(pub)}, "", "  ")
	if err != nil {
		t.Fatalf("marshal trust: %v", err)
	}
	path := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatalf("write trust: %v", err)
	}
	return path
}

func readDocumentFile(t *testing.T, path string) Document {
	t.Helper()
	doc, err := readDocument(path)
	if err != nil {
		t.Fatalf("read document: %v", err)
	}
	return doc
}

func writeDocumentFile(t *testing.T, path string, doc Document) {
	t.Helper()
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
		t.Fatalf("write document: %v", err)
	}
}

func signDocument(t *testing.T, seed, bin, version, out string) {
	t.Helper()
	var stdout, stderr strings.Builder
	if err := run([]string{"-binary", bin, "-version", version, "-key", seed, "-out", out}, &stdout, &stderr); err != nil {
		t.Fatalf("sign: %v (stderr %s)", err, stderr.String())
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	dir := t.TempDir()
	bin, hash := writeBinary(t, dir, "relando-agent.exe", "agent v1.0.0 bytes")
	priv, seed := testKey(1)
	pub := priv.Public().(ed25519.PublicKey)
	keyID := packsig.KeyID(pub)
	trustPath := writeTrust(t, dir, keyID, pub)
	out := filepath.Join(dir, "relando-agent-1.0.0.sig.json")

	var stdout, stderr strings.Builder
	if err := run([]string{"-binary", bin, "-version", "v1.0.0", "-key", seed, "-out", out}, &stdout, &stderr); err != nil {
		t.Fatalf("sign: %v (stderr %s)", err, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), seed) {
		t.Fatal("signing output leaked the private key")
	}

	doc := readDocumentFile(t, out)
	if doc.Algorithm != packsig.Algorithm {
		t.Fatalf("algorithm = %q, want %q", doc.Algorithm, packsig.Algorithm)
	}
	if doc.KeyID != keyID {
		t.Fatalf("keyId = %q, want %q", doc.KeyID, keyID)
	}
	if doc.ContentHash != hash {
		t.Fatalf("contentHash = %q, want %q", doc.ContentHash, hash)
	}
	if doc.Version != "1.0.0" {
		t.Fatalf("version = %q, want 1.0.0 (leading v stripped)", doc.Version)
	}

	// The Agent parses the same document into packsig.Signature and verifies
	// it against AGENT_PACK_TRUST; the release metadata must not break that.
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read document: %v", err)
	}
	var sig packsig.Signature
	if err := json.Unmarshal(raw, &sig); err != nil {
		t.Fatalf("Agent-style unmarshal: %v", err)
	}
	trust, err := packsig.ParseTrust(trustPath)
	if err != nil {
		t.Fatalf("ParseTrust: %v", err)
	}
	if err := trust.VerifySelfUpdate(hash, sig); err != nil {
		t.Fatalf("Agent-style VerifySelfUpdate: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if err := run([]string{"-verify", "-trust", trustPath, "-binary", bin, "-version", "1.0.0", "-out", out}, &stdout, &stderr); err != nil {
		t.Fatalf("verify: %v (stderr %s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verified") {
		t.Fatalf("verify output = %q, want a verified line", stdout.String())
	}
}

func TestSignWithKeyFileHashAndKeyIDOverride(t *testing.T) {
	dir := t.TempDir()
	_, hash := writeBinary(t, dir, "relando-agent.exe", "agent bytes")
	priv, seed := testKey(2)
	pub := priv.Public().(ed25519.PublicKey)
	keyPath := filepath.Join(dir, "self-update.key")
	if err := os.WriteFile(keyPath, []byte(seed+"\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	trustPath := writeTrust(t, dir, "release-2026", pub)
	out := filepath.Join(dir, "release.sig.json")

	var stdout, stderr strings.Builder
	if err := run([]string{
		"-hash", strings.ToUpper(hash), "-version", "1.0.0",
		"-key-file", keyPath, "-key-id", "release-2026", "-out", out,
	}, &stdout, &stderr); err != nil {
		t.Fatalf("sign: %v (stderr %s)", err, stderr.String())
	}
	doc := readDocumentFile(t, out)
	if doc.KeyID != "release-2026" {
		t.Fatalf("keyId = %q, want release-2026", doc.KeyID)
	}
	if doc.ContentHash != hash {
		t.Fatalf("contentHash = %q, want lowercase %q", doc.ContentHash, hash)
	}
	if err := run([]string{"-verify", "-trust", trustPath, "-hash", hash, "-version", "1.0.0", "-out", out}, &stdout, &stderr); err != nil {
		t.Fatalf("verify: %v (stderr %s)", err, stderr.String())
	}
}

func TestVerifyRejectsTamperedDocument(t *testing.T) {
	dir := t.TempDir()
	bin, _ := writeBinary(t, dir, "relando-agent.exe", "agent bytes")
	priv, seed := testKey(3)
	pub := priv.Public().(ed25519.PublicKey)
	trustPath := writeTrust(t, dir, packsig.KeyID(pub), pub)
	docPath := filepath.Join(dir, "relando-agent-1.0.0.sig.json")
	signDocument(t, seed, bin, "1.0.0", docPath)
	base := readDocumentFile(t, docPath)

	flip := func(value string) string {
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatalf("decode signature value: %v", err)
		}
		raw[0] ^= 0xFF
		return base64.StdEncoding.EncodeToString(raw)
	}

	cases := []struct {
		name   string
		mutate func(*Document)
		want   string
	}{
		{name: "content hash", mutate: func(d *Document) { d.ContentHash = testHash("other") }, want: "covers"},
		{name: "signature value", mutate: func(d *Document) { d.Value = flip(d.Value) }, want: "does not verify"},
		{name: "unknown key id", mutate: func(d *Document) { d.KeyID = "ed25519:not-trusted" }, want: "not trusted"},
		{name: "version", mutate: func(d *Document) { d.Version = "9.9.9" }, want: "does not match"},
		{name: "missing content hash", mutate: func(d *Document) { d.ContentHash = "" }, want: "no contentHash"},
		{name: "missing version", mutate: func(d *Document) { d.Version = "" }, want: "no version"},
		{name: "unsupported algorithm", mutate: func(d *Document) { d.Algorithm = "rsa" }, want: "unsupported algorithm"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := base
			tc.mutate(&doc)
			path := filepath.Join(t.TempDir(), "tampered.sig.json")
			writeDocumentFile(t, path, doc)
			var stdout, stderr strings.Builder
			err := run([]string{"-verify", "-trust", trustPath, "-binary", bin, "-version", "1.0.0", "-out", path}, &stdout, &stderr)
			if err == nil {
				t.Fatalf("verify accepted a tampered document (stdout %s)", stdout.String())
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verify error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestVerifyRejectsDifferentBinaryAndUnknownFields(t *testing.T) {
	dir := t.TempDir()
	bin, _ := writeBinary(t, dir, "relando-agent.exe", "agent bytes")
	priv, seed := testKey(4)
	pub := priv.Public().(ed25519.PublicKey)
	trustPath := writeTrust(t, dir, packsig.KeyID(pub), pub)
	docPath := filepath.Join(dir, "relando-agent-1.0.0.sig.json")
	signDocument(t, seed, bin, "1.0.0", docPath)

	other, _ := writeBinary(t, dir, "other.exe", "different bytes")
	var stdout, stderr strings.Builder
	err := run([]string{"-verify", "-trust", trustPath, "-binary", other, "-out", docPath}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "covers") {
		t.Fatalf("verify different binary = %v, want a content hash mismatch", err)
	}

	raw, err := os.ReadFile(docPath)
	if err != nil {
		t.Fatalf("read document: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal document: %v", err)
	}
	doc["signedAt"] = "2026-11-19T00:00:00Z"
	raw, err = json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal document: %v", err)
	}
	foreign := filepath.Join(dir, "foreign.sig.json")
	if err := os.WriteFile(foreign, raw, 0o644); err != nil {
		t.Fatalf("write foreign document: %v", err)
	}
	err = run([]string{"-verify", "-trust", trustPath, "-binary", bin, "-out", foreign}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("verify foreign document = %v, want an unknown field error", err)
	}
}

func TestVerifyRequiresTrustAndRejectsSigningFlags(t *testing.T) {
	dir := t.TempDir()
	bin, _ := writeBinary(t, dir, "relando-agent.exe", "agent bytes")
	_, seed := testKey(5)
	var stdout, stderr strings.Builder

	if err := run([]string{"-verify", "-binary", bin}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "-trust is required") {
		t.Fatalf("verify without trust = %v, want -trust is required", err)
	}
	priv, _ := testKey(5)
	trustPath := writeTrust(t, dir, packsig.KeyID(priv.Public().(ed25519.PublicKey)), priv.Public().(ed25519.PublicKey))
	if err := run([]string{"-verify", "-trust", trustPath, "-binary", bin, "-key", seed}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "not used in verify mode") {
		t.Fatalf("verify with -key = %v, want a rejection", err)
	}
	if err := run([]string{"-binary", bin, "-version", "1.0.0", "-key", seed, "-trust", trustPath}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "only valid with -verify") {
		t.Fatalf("sign with -trust = %v, want a rejection", err)
	}
}

func TestSignRejectsBadInputs(t *testing.T) {
	dir := t.TempDir()
	bin, hash := writeBinary(t, dir, "relando-agent.exe", "agent bytes")
	_, seed := testKey(6)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{name: "no hash source", args: []string{"-version", "1.0.0", "-key", seed}, want: "one of -binary or -hash"},
		{name: "both hash sources", args: []string{"-binary", bin, "-hash", hash, "-version", "1.0.0", "-key", seed}, want: "mutually exclusive"},
		{name: "no key", args: []string{"-binary", bin, "-version", "1.0.0"}, want: "signing key is required"},
		{name: "two keys", args: []string{"-binary", bin, "-version", "1.0.0", "-key", seed, "-key-file", "x"}, want: "mutually exclusive"},
		{name: "no version", args: []string{"-binary", bin, "-key", seed}, want: "-version is required"},
		{name: "short version", args: []string{"-binary", bin, "-version", "1.0", "-key", seed}, want: "not x.y.z"},
		{name: "path version", args: []string{"-binary", bin, "-version", "../1.0.0", "-key", seed}, want: "not x.y.z"},
		{name: "bad hash", args: []string{"-hash", "nothex", "-version", "1.0.0", "-key", seed}, want: "SHA-256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr strings.Builder
			err := run(tc.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("run(%v) = %v, want error containing %q", tc.args, err, tc.want)
			}
		})
	}
}

func TestSignDefaultsOutputName(t *testing.T) {
	dir := t.TempDir()
	bin, _ := writeBinary(t, dir, "relando-agent.exe", "agent bytes")
	_, seed := testKey(7)
	t.Chdir(t.TempDir())

	var stdout, stderr strings.Builder
	if err := run([]string{"-binary", bin, "-version", "1.0.0", "-key", seed}, &stdout, &stderr); err != nil {
		t.Fatalf("sign: %v (stderr %s)", err, stderr.String())
	}
	if _, err := os.Stat("relando-agent-1.0.0.sig.json"); err != nil {
		t.Fatalf("default output file: %v", err)
	}
}

func TestKeygenWritesTrustAndRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr strings.Builder
	if err := run([]string{"-keygen", "-out-dir", dir}, &stdout, &stderr); err != nil {
		t.Fatalf("keygen: %v (stderr %s)", err, stderr.String())
	}
	keyPath := filepath.Join(dir, defaultKeyName)
	trustPath := filepath.Join(dir, defaultTrustName)
	key, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read generated key: %v", err)
	}
	if strings.Contains(stdout.String(), strings.TrimSpace(string(key))) {
		t.Fatal("keygen output leaked the private key")
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(key)))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("generated key is not a %d-byte base64 seed: %v", ed25519.SeedSize, err)
	}
	trust, err := packsig.ParseTrust(trustPath)
	if err != nil {
		t.Fatalf("generated trust store: %v", err)
	}
	if len(trust) != 1 {
		t.Fatalf("generated trust store has %d keys, want 1", len(trust))
	}

	stdout.Reset()
	if err := run([]string{"-keygen", "-out-dir", dir}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("second keygen = %v, want an overwrite refusal", err)
	}
	if err := run([]string{"-keygen", "-out-dir", dir, "-version", "1.0.0"}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "does not combine") {
		t.Fatalf("keygen with -version = %v, want a rejection", err)
	}
}

func TestNormalizeVersion(t *testing.T) {
	for _, raw := range []string{"1.0.0", "v1.0.0", "V1.0.0", "1.0.0-rc.1", "1.0.0+build.5"} {
		if _, err := normalizeVersion(raw, true); err != nil {
			t.Fatalf("normalizeVersion(%q): %v", raw, err)
		}
	}
	for _, raw := range []string{"", "1", "1.0", "1.0.0.0", "../1.0.0", "1.0.0 beta"} {
		if _, err := normalizeVersion(raw, true); err == nil {
			t.Fatalf("normalizeVersion(%q) accepted an invalid version", raw)
		}
	}
}
