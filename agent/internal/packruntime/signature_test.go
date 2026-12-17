package packruntime_test

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/agent/internal/execasset"
	"github.com/fatterdev/relando/agent/internal/packruntime"
	"github.com/fatterdev/relando/pkg/packsig"
)

func testSigningKey(seed byte) ed25519.PrivateKey {
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = seed
	}
	return ed25519.NewKeyFromSeed(raw)
}

func trustedTestLoader(t *testing.T, packID string, rev int, hash string, blob []byte, trust packsig.TrustStore) *packruntime.Loader {
	t.Helper()
	fetch := &fakeFetcher{
		meta: execasset.ExecutorMeta{ID: packID, Rev: rev, ContentHash: hash, Format: "archive"},
		blob: blob,
	}
	return packruntime.NewLoaderWithTrust(&execasset.Loader{
		CacheDir:        t.TempDir(),
		Fetch:           fetch,
		EnforcePackGate: true,
		EnabledPacks:    map[string]struct{}{packID: {}},
	}, trust, true)
}

func TestLoaderRequiresRegisteredSignature(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	priv := testSigningKey(21)
	trust := packsig.TrustStore{packsig.KeyID(priv.Public().(ed25519.PublicKey)): priv.Public().(ed25519.PublicKey)}
	loader := trustedTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, trust)

	_, err := loader.Load(context.Background(), "ext.demo.pack", 1)
	if err == nil || !strings.Contains(err.Error(), "signature required") {
		t.Fatalf("Load without /due signature = %v, want signature-required failure", err)
	}

	sig := packsig.Sign(priv, "ext.demo.pack", 1, hash)
	loader.SetSignature("ext.demo.pack", 1, sig)
	if _, err := loader.Load(context.Background(), "ext.demo.pack", 1); err != nil {
		t.Fatalf("Load with valid signature: %v", err)
	}
}

func TestLoaderRejectsInvalidSignature(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	priv := testSigningKey(22)
	trust := packsig.TrustStore{packsig.KeyID(priv.Public().(ed25519.PublicKey)): priv.Public().(ed25519.PublicKey)}
	loader := trustedTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, trust)

	// Signature over a different bundle hash must not vouch for these bytes.
	loader.SetSignature("ext.demo.pack", 1, packsig.Sign(priv, "ext.demo.pack", 1, strings.Repeat("ab", 32)))
	_, err := loader.Load(context.Background(), "ext.demo.pack", 1)
	if err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("Load with tampered signature = %v, want verification failure", err)
	}

	// Signature from an untrusted key must fail closed too.
	other := testSigningKey(23)
	loader.SetSignature("ext.demo.pack", 1, packsig.Sign(other, "ext.demo.pack", 1, hash))
	_, err = loader.Load(context.Background(), "ext.demo.pack", 1)
	if err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("Load with untrusted key = %v, want trust failure", err)
	}
}

func TestLoaderSignatureNeverCoversUnverifiedBytes(t *testing.T) {
	bundleBytes, _ := handlerBundle(t, "")
	priv := testSigningKey(24)
	trust := packsig.TrustStore{packsig.KeyID(priv.Public().(ed25519.PublicKey)): priv.Public().(ed25519.PublicKey)}
	// Registry hash does not match the bytes, so the hash check must fail before
	// any signature decision.
	loader := trustedTestLoader(t, "ext.demo.pack", 1, "deadbeef", bundleBytes, trust)
	loader.SetSignature("ext.demo.pack", 1, packsig.Sign(priv, "ext.demo.pack", 1, "deadbeef"))
	_, err := loader.Load(context.Background(), "ext.demo.pack", 1)
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("Load with mismatched bytes = %v, want hash mismatch", err)
	}
}

func TestLoaderLegacyBehaviorWithoutTrust(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	loader := newTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, "archive")
	if _, err := loader.Load(context.Background(), "ext.demo.pack", 1); err != nil {
		t.Fatalf("NewLoader without trust must keep legacy behavior: %v", err)
	}
}

func TestLoaderRequiresSignatureRejectsLegacyFormatDowngrade(t *testing.T) {
	legacy := []byte(`{"format":"manifest","statements":[{"op":"log"}]}`)
	hash := hashHex(legacy)
	priv := testSigningKey(27)
	trust := packsig.TrustStore{packsig.KeyID(priv.Public().(ed25519.PublicKey)): priv.Public().(ed25519.PublicKey)}
	loader := newTestLoader(t, "ext.legacy.pack", 1, hash, legacy, "manifest")
	loader.Trust = trust
	loader.RequireSignature = true
	// Register a signature so the failure comes from the legacy-format
	// downgrade guard, not from the earlier missing-signature check.
	loader.SetSignature("ext.legacy.pack", 1, packsig.Sign(priv, "ext.legacy.pack", 1, hash))

	_, err := loader.Load(context.Background(), "ext.legacy.pack", 1)
	if err == nil || !strings.Contains(err.Error(), "legacy format") || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("Load legacy format in trust mode = %v, want fail-closed downgrade rejection", err)
	}
}

func TestBuildIndexRegistersSignatures(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	priv := testSigningKey(25)
	trust := packsig.TrustStore{packsig.KeyID(priv.Public().(ed25519.PublicKey)): priv.Public().(ed25519.PublicKey)}
	loader := trustedTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, trust)
	sig := packsig.Sign(priv, "ext.demo.pack", 1, hash)

	pack := enabledPack("ext.demo.pack", 1, []engineclient.HandlerDecl{
		handlerDecl("store-publish", "store_publish", map[string]string{"packageFormat": "declarative_model"}, "store_exec"),
	})
	pack.ContentHash = hash
	pack.Signature = &sig
	pack.SigningKeyID = sig.KeyID
	index, err := packruntime.BuildIndex(context.Background(), []engineclient.EnabledPack{pack}, loader)
	if err != nil {
		t.Fatalf("BuildIndex: %v", err)
	}
	if !index.PackSigned("ext.demo.pack") {
		t.Fatal("host-trusted signed pack must be marked signed for isolation routing")
	}
	if _, err := loader.Load(context.Background(), "ext.demo.pack", 1); err != nil {
		t.Fatalf("Load after BuildIndex registered the /due signature: %v", err)
	}
}

// TestBuildIndexUnsignedPackNotTrusted pins the isolation routing signal: a
// pack without host trust (AGENT_PACK_TRUST unset or no /due signature) is not
// marked signed, so auto routes it to the subprocess host.
func TestBuildIndexUnsignedPackNotTrusted(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	loader := newTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, "archive")
	pack := enabledPack("ext.demo.pack", 1, nil)
	pack.ContentHash = hash
	index, err := packruntime.BuildIndex(context.Background(), []engineclient.EnabledPack{pack}, loader)
	if err != nil {
		t.Fatalf("BuildIndex: %v", err)
	}
	if index.PackSigned("ext.demo.pack") {
		t.Fatal("unsigned/untrusted pack must not be marked signed")
	}
}

func TestBuildIndexRejectsSignatureKeyIDMismatch(t *testing.T) {
	bundleBytes, hash := handlerBundle(t, "")
	priv := testSigningKey(26)
	trust := packsig.TrustStore{packsig.KeyID(priv.Public().(ed25519.PublicKey)): priv.Public().(ed25519.PublicKey)}
	loader := trustedTestLoader(t, "ext.demo.pack", 1, hash, bundleBytes, trust)
	sig := packsig.Sign(priv, "ext.demo.pack", 1, hash)

	pack := enabledPack("ext.demo.pack", 1, nil)
	pack.ContentHash = hash
	pack.Signature = &sig
	pack.SigningKeyID = "other-key"
	_, err := packruntime.BuildIndex(context.Background(), []engineclient.EnabledPack{pack}, loader)
	if err == nil || !strings.Contains(err.Error(), "disagrees with signature keyId") {
		t.Fatalf("BuildIndex key id mismatch = %v, want fail-closed error", err)
	}
}
