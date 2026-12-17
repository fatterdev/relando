package packsig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testKey(seed byte) ed25519.PrivateKey {
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = seed
	}
	return ed25519.NewKeyFromSeed(raw)
}

func testHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func TestMessageDomainSeparation(t *testing.T) {
	hash := testHash("bundle")
	got := string(Message("ext.acme.dbmodel", 3, strings.ToUpper(hash)))
	want := "relando.ext/v1\next.acme.dbmodel@3\n" + hash + "\n"
	if got != want {
		t.Fatalf("Message = %q, want %q", got, want)
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	priv := testKey(1)
	hash := testHash("pack")
	sig := Sign(priv, "ext.acme.dbmodel", 3, hash)
	if sig.Algorithm != Algorithm {
		t.Fatalf("algorithm = %q", sig.Algorithm)
	}
	if sig.KeyID != KeyID(priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("key id = %q, want derived id", sig.KeyID)
	}
	if err := Verify(priv.Public().(ed25519.PublicKey), "ext.acme.dbmodel", 3, hash, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	// Content hash casing is normalized by Message.
	if err := Verify(priv.Public().(ed25519.PublicKey), "ext.acme.dbmodel", 3, strings.ToUpper(hash), sig); err != nil {
		t.Fatalf("Verify with uppercase hash: %v", err)
	}
}

func TestVerifyRejectsTamperedHash(t *testing.T) {
	priv := testKey(2)
	sig := Sign(priv, "ext.acme.dbmodel", 3, testHash("original"))
	err := Verify(priv.Public().(ed25519.PublicKey), "ext.acme.dbmodel", 3, testHash("tampered"), sig)
	if err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("Verify tampered hash = %v, want verification failure", err)
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	sig := Sign(testKey(3), "ext.acme.dbmodel", 3, testHash("pack"))
	wrong := testKey(4).Public().(ed25519.PublicKey)
	err := Verify(wrong, "ext.acme.dbmodel", 3, testHash("pack"), sig)
	if err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("Verify wrong key = %v, want verification failure", err)
	}
}

func TestVerifyRejectsWrongPackOrRev(t *testing.T) {
	priv := testKey(5)
	hash := testHash("pack")
	sig := Sign(priv, "ext.acme.one", 3, hash)
	if err := Verify(priv.Public().(ed25519.PublicKey), "ext.acme.two", 3, hash, sig); err == nil {
		t.Fatal("Verify accepted a signature for a different pack id")
	}
	if err := Verify(priv.Public().(ed25519.PublicKey), "ext.acme.one", 4, hash, sig); err == nil {
		t.Fatal("Verify accepted a signature for a different rev")
	}
}

func TestVerifyRejectsMalformedBase64(t *testing.T) {
	priv := testKey(6)
	sig := Sign(priv, "ext.acme.dbmodel", 1, testHash("pack"))
	sig.Value = "not base64 !!!"
	err := Verify(priv.Public().(ed25519.PublicKey), "ext.acme.dbmodel", 1, testHash("pack"), sig)
	if err == nil || !strings.Contains(err.Error(), "base64") {
		t.Fatalf("Verify malformed base64 = %v, want base64 error", err)
	}

	sig.Value = base64.StdEncoding.EncodeToString([]byte("short"))
	err = Verify(priv.Public().(ed25519.PublicKey), "ext.acme.dbmodel", 1, testHash("pack"), sig)
	if err == nil || !strings.Contains(err.Error(), "signature bytes") {
		t.Fatalf("Verify short signature = %v, want size error", err)
	}
}

func TestVerifyRejectsUnknownAlgorithmAndKeyID(t *testing.T) {
	priv := testKey(7)
	hash := testHash("pack")
	sig := Sign(priv, "ext.acme.dbmodel", 1, hash)

	bad := sig
	bad.Algorithm = "rsa"
	if err := Verify(priv.Public().(ed25519.PublicKey), "ext.acme.dbmodel", 1, hash, bad); err == nil || !strings.Contains(err.Error(), "unsupported algorithm") {
		t.Fatalf("Verify unsupported algorithm = %v", err)
	}

	bad = sig
	bad.KeyID = " "
	if err := Verify(priv.Public().(ed25519.PublicKey), "ext.acme.dbmodel", 1, hash, bad); err == nil || !strings.Contains(err.Error(), "empty key id") {
		t.Fatalf("Verify empty key id = %v", err)
	}
}

func TestTrustStoreUnknownKey(t *testing.T) {
	priv := testKey(8)
	hash := testHash("pack")
	sig := Sign(priv, "ext.acme.dbmodel", 1, hash)
	trust := TrustStore{"other": testKey(9).Public().(ed25519.PublicKey)}
	err := trust.Verify("ext.acme.dbmodel", 1, hash, sig)
	if err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("TrustStore.Verify unknown key = %v, want not trusted", err)
	}
}

func TestTrustStoreVerify(t *testing.T) {
	priv := testKey(10)
	hash := testHash("pack")
	sig := Sign(priv, "ext.acme.dbmodel", 1, hash)
	trust := TrustStore{sig.KeyID: priv.Public().(ed25519.PublicKey)}
	if err := trust.Verify("ext.acme.dbmodel", 1, hash, sig); err != nil {
		t.Fatalf("TrustStore.Verify: %v", err)
	}
	if err := trust.Verify("ext.acme.dbmodel", 2, hash, sig); err == nil {
		t.Fatal("TrustStore.Verify accepted a different rev")
	}
}

func TestParseTrustInlineStringAndObject(t *testing.T) {
	priv := testKey(11)
	pub := priv.Public().(ed25519.PublicKey)
	encoded := base64.StdEncoding.EncodeToString(pub)
	raw := `{"dev":"` + encoded + `","release":{"algorithm":"ed25519","publicKey":"` + encoded + `"}}`
	trust, err := ParseTrust(raw)
	if err != nil {
		t.Fatalf("ParseTrust: %v", err)
	}
	if len(trust) != 2 {
		t.Fatalf("ParseTrust keys = %d, want 2", len(trust))
	}
	if _, err := trust.Lookup("dev"); err != nil {
		t.Fatalf("Lookup dev: %v", err)
	}
	if _, err := trust.Lookup("release"); err != nil {
		t.Fatalf("Lookup release: %v", err)
	}
}

func TestParseTrustFromFile(t *testing.T) {
	priv := testKey(12)
	encoded := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, []byte(`{"dev":"`+encoded+`"}`), 0o600); err != nil {
		t.Fatalf("write trust file: %v", err)
	}
	trust, err := ParseTrust(path)
	if err != nil {
		t.Fatalf("ParseTrust(file): %v", err)
	}
	if _, err := trust.Lookup("dev"); err != nil {
		t.Fatalf("Lookup dev: %v", err)
	}
}

func TestParseTrustRejectsBadConfigurations(t *testing.T) {
	pub := base64.StdEncoding.EncodeToString(testKey(13).Public().(ed25519.PublicKey))
	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{name: "empty", raw: "", wantErr: "empty configuration"},
		{name: "empty object", raw: `{}`, wantErr: "no keys"},
		{name: "not an object", raw: `[]`, wantErr: "JSON object"},
		{name: "empty key id", raw: `{"":"` + pub + `"}`, wantErr: "empty key id"},
		{name: "duplicate key id", raw: `{"dev":"` + pub + `","dev":"` + pub + `"}`, wantErr: "duplicate key id"},
		{name: "unknown algorithm", raw: `{"dev":{"algorithm":"rsa","publicKey":"` + pub + `"}}`, wantErr: "unsupported algorithm"},
		{name: "malformed base64", raw: `{"dev":"%%%"}`, wantErr: "base64"},
		{name: "wrong key length", raw: `{"dev":"` + base64.StdEncoding.EncodeToString([]byte("short")) + `"}`, wantErr: "public key bytes"},
		{name: "trailing content", raw: `{"dev":"` + pub + `"} {}`, wantErr: "trailing JSON"},
		{name: "missing file", raw: filepath.Join(t.TempDir(), "absent.json"), wantErr: "read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTrust(tc.raw)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseTrust(%q) = %v, want error containing %q", tc.raw, err, tc.wantErr)
			}
		})
	}
}

func TestParseTrustAcceptsUnpaddedBase64(t *testing.T) {
	pub := testKey(14).Public().(ed25519.PublicKey)
	encoded := base64.RawStdEncoding.EncodeToString(pub)
	trust, err := ParseTrust(`{"dev":"` + encoded + `"}`)
	if err != nil {
		t.Fatalf("ParseTrust unpadded: %v", err)
	}
	if _, err := trust.Lookup("dev"); err != nil {
		t.Fatalf("Lookup dev: %v", err)
	}
}
