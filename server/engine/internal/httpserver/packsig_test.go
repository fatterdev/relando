package httpserver

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/packsig"
)

func testPackKey(seed byte) ed25519.PrivateKey {
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = seed
	}
	return ed25519.NewKeyFromSeed(raw)
}

func TestVerifyPackPublishSignature(t *testing.T) {
	priv := testPackKey(31)
	hash := strings.Repeat("ab", 32)
	sig := packsig.Sign(priv, "ext.acme.pack", 2, hash)
	trust := packsig.TrustStore{sig.KeyID: priv.Public().(ed25519.PublicKey)}

	t.Run("optional signature absent", func(t *testing.T) {
		if err := verifyPackPublishSignature("ext.acme.pack", 2, hash, nil, nil, false); err != nil {
			t.Fatalf("optional unsigned publish: %v", err)
		}
	})
	t.Run("optional signature stored unverified", func(t *testing.T) {
		if err := verifyPackPublishSignature("ext.acme.pack", 2, hash, &sig, nil, false); err != nil {
			t.Fatalf("optional signed publish: %v", err)
		}
	})
	t.Run("required signature absent", func(t *testing.T) {
		err := verifyPackPublishSignature("ext.acme.pack", 2, hash, nil, trust, true)
		if err == nil || !strings.Contains(err.Error(), "require a signature") {
			t.Fatalf("required unsigned publish = %v", err)
		}
	})
	t.Run("required valid signature", func(t *testing.T) {
		if err := verifyPackPublishSignature("ext.acme.pack", 2, hash, &sig, trust, true); err != nil {
			t.Fatalf("required signed publish: %v", err)
		}
	})
	t.Run("tampered hash", func(t *testing.T) {
		err := verifyPackPublishSignature("ext.acme.pack", 2, strings.Repeat("cd", 32), &sig, trust, true)
		if err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("tampered hash = %v", err)
		}
	})
	t.Run("wrong pack rev", func(t *testing.T) {
		err := verifyPackPublishSignature("ext.acme.pack", 3, hash, &sig, trust, true)
		if err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("wrong rev = %v", err)
		}
	})
	t.Run("unknown key", func(t *testing.T) {
		other := packsig.TrustStore{"other": priv.Public().(ed25519.PublicKey)}
		err := verifyPackPublishSignature("ext.acme.pack", 2, hash, &sig, other, true)
		if err == nil || !strings.Contains(err.Error(), "not trusted") {
			t.Fatalf("unknown key = %v", err)
		}
	})
	t.Run("malformed base64", func(t *testing.T) {
		bad := sig
		bad.Value = "%%%"
		err := verifyPackPublishSignature("ext.acme.pack", 2, hash, &bad, trust, true)
		if err == nil || !strings.Contains(err.Error(), "base64") {
			t.Fatalf("malformed signature = %v", err)
		}
	})
	t.Run("unsupported algorithm", func(t *testing.T) {
		bad := sig
		bad.Algorithm = "rsa"
		err := verifyPackPublishSignature("ext.acme.pack", 2, hash, &bad, trust, false)
		if err == nil || !strings.Contains(err.Error(), "unsupported algorithm") {
			t.Fatalf("unsupported algorithm = %v", err)
		}
	})
}

func TestPackTrustFromEnv(t *testing.T) {
	priv := testPackKey(32)
	pub := priv.Public().(ed25519.PublicKey)
	encoded := base64.StdEncoding.EncodeToString(pub)

	t.Setenv("ENGINE_PACK_TRUST", "")
	if trust, required, err := packTrustFromEnv(); err != nil || required || trust != nil {
		t.Fatalf("unset trust = %v %v %v, want nil false nil", trust, required, err)
	}

	t.Setenv("ENGINE_PACK_TRUST", `{"dev":"`+encoded+`"}`)
	trust, required, err := packTrustFromEnv()
	if err != nil || !required || len(trust) != 1 {
		t.Fatalf("inline trust = %v %v %v", trust, required, err)
	}
	if _, err := trust.Lookup("dev"); err != nil {
		t.Fatalf("lookup dev: %v", err)
	}

	path := filepath.Join(t.TempDir(), "trust.json")
	if err := os.WriteFile(path, []byte(`{"dev":"`+encoded+`"}`), 0o600); err != nil {
		t.Fatalf("write trust file: %v", err)
	}
	t.Setenv("ENGINE_PACK_TRUST", path)
	if trust, required, err := packTrustFromEnv(); err != nil || !required || len(trust) != 1 {
		t.Fatalf("file trust = %v %v %v", trust, required, err)
	}

	t.Setenv("ENGINE_PACK_TRUST", "{not json")
	if _, required, err := packTrustFromEnv(); err == nil || !required {
		t.Fatalf("invalid trust = %v %v, want error and required", err, required)
	}
}
