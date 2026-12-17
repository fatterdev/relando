package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type testKey struct {
	kid  string
	rsa  *rsa.PrivateKey
	ec   *ecdsa.PrivateKey
	alg  string
	jwks jwksKey
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newRSAKey(t *testing.T, kid string) testKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{
		kid: kid, rsa: k, alg: "RS256",
		jwks: jwksKey{
			Kty: "RSA", Kid: kid,
			N: b64(k.N.Bytes()),
			E: b64(big.NewInt(int64(k.E)).Bytes()),
		},
	}
}

func newECKey(t *testing.T, kid string) testKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{
		kid: kid, ec: k, alg: "ES256",
		jwks: jwksKey{
			Kty: "EC", Kid: kid, Crv: "P-256",
			X: b64(k.X.Bytes()),
			Y: b64(k.Y.Bytes()),
		},
	}
}

func jwksServer(t *testing.T, keys []testKey) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	set := struct {
		Keys []jwksKey `json:"keys"`
	}{}
	for _, k := range keys {
		set.Keys = append(set.Keys, k.jwks)
	}
	raw, _ := json.Marshal(set)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	return httptest.NewServer(mux), &hits
}

func sign(t *testing.T, k testKey, claims map[string]any) string {
	t.Helper()
	hdr, _ := json.Marshal(map[string]any{"alg": k.alg, "kid": k.kid, "typ": "JWT"})
	pl, _ := json.Marshal(claims)
	signed := b64(hdr) + "." + b64(pl)
	digest := sha256.Sum256([]byte(signed))
	var sig []byte
	var err error
	if k.rsa != nil {
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, digest[:])
	} else {
		sig, err = ecdsa.SignASN1(rand.Reader, k.ec, digest[:])
	}
	if err != nil {
		t.Fatal(err)
	}
	return signed + "." + b64(sig)
}

type fakeHostKeys map[string]struct {
	hostID string
	hash   string
}

func (f fakeHostKeys) ResolveHostKey(_ context.Context, keyID string) (string, string, error) {
	rec, ok := f[keyID]
	if !ok {
		return "", "", ErrUnauthorized
	}
	return rec.hostID, rec.hash, nil
}

func TestHostKeyTokenShape(t *testing.T) {
	keyID, token, hash, err := GenerateHostKey()
	if err != nil {
		t.Fatal(err)
	}
	parsedID, secret, ok := ParseHostKeyToken(token)
	if !ok || parsedID != keyID {
		t.Fatalf("parse: ok=%v id=%q want %q", ok, parsedID, keyID)
	}
	if HashHostKeySecret(secret) != hash {
		t.Fatal("secret hash mismatch")
	}
	for _, bad := range []string{
		"", "rmk_", "rmk_short_secret", "rmk_not-a-key-id_short",
		"bearer_not-a-key-id_" + secret,
	} {
		if _, _, ok := ParseHostKeyToken(bad); ok {
			t.Fatalf("malformed token accepted: %q", bad)
		}
	}
}

func TestVerifyHostKeyBinding(t *testing.T) {
	keyID, token, hash, err := GenerateHostKey()
	if err != nil {
		t.Fatal(err)
	}
	v := New("", "", "", WithHostKeys(fakeHostKeys{
		keyID: {hostID: "host-a", hash: hash},
	}))
	id, err := v.Verify(context.Background(), "Bearer "+token)
	if err != nil {
		t.Fatalf("host key: %v", err)
	}
	if !id.Machine || id.HostID != "host-a" || id.KeyID != keyID {
		t.Fatalf("identity: %+v", id)
	}
	if !id.AllowsHost("host-a") || id.AllowsHost("host-b") {
		t.Fatalf("host binding: %+v", id)
	}
	if id.HasRole(RoleOps) {
		t.Fatal("host key must not hold operator roles")
	}
	// Shared lab key remains unbound and keeps its roles.
	lab := New("dev-key", "", "", WithHostKeys(fakeHostKeys{}))
	shared, err := lab.Verify(context.Background(), "Bearer dev-key")
	if err != nil || !shared.Machine || !shared.HasRole(RoleOps) || !shared.AllowsHost("anything") {
		t.Fatalf("shared key: %+v err=%v", shared, err)
	}
}

func TestVerifyHostKeyFailClosed(t *testing.T) {
	keyID, token, hash, err := GenerateHostKey()
	if err != nil {
		t.Fatal(err)
	}
	v := New("", "", "", WithHostKeys(fakeHostKeys{keyID: {hostID: "host-a", hash: hash}}))
	ctx := context.Background()
	if _, err := v.Verify(ctx, "Bearer "+token+"x"); err == nil {
		t.Fatal("tampered secret must fail")
	}
	otherID, otherToken, _, err := GenerateHostKey()
	if err != nil {
		t.Fatal(err)
	}
	_ = otherID
	if _, err := v.Verify(ctx, "Bearer "+otherToken); err == nil {
		t.Fatal("unknown key id must fail")
	}
	// No resolver: host keys are rejected, even with the shared key disabled.
	if _, err := New("", "", "").Verify(ctx, "Bearer "+token); err == nil {
		t.Fatal("host key without resolver must fail")
	}
}

func TestVerifyIDTokenNonceAudience(t *testing.T) {
	rsa := newRSAKey(t, "rsa-id")
	srv, _ := jwksServer(t, []testKey{rsa})
	defer srv.Close()
	v := New("", srv.URL, "", WithClientID("relando-portal"))
	ctx := context.Background()
	claims := map[string]any{
		"sub": "op-1", "iss": srv.URL, "aud": "relando-portal",
		"exp": time.Now().Add(time.Hour).Unix(), "nonce": "n-1",
		"roles": []string{"ops"},
	}
	id, err := v.VerifyIDToken(ctx, sign(t, rsa, claims), "n-1")
	if err != nil || !id.HasRole(RoleOps) {
		t.Fatalf("valid id token: %+v err=%v", id, err)
	}
	claims["nonce"] = "wrong"
	if _, err := v.VerifyIDToken(ctx, sign(t, rsa, claims), "n-1"); err == nil {
		t.Fatal("nonce mismatch must fail")
	}
	claims["nonce"] = "n-1"
	claims["aud"] = "other"
	if _, err := v.VerifyIDToken(ctx, sign(t, rsa, claims), "n-1"); err == nil {
		t.Fatal("audience mismatch must fail")
	}
	delete(claims, "aud")
	if _, err := v.VerifyIDToken(ctx, sign(t, rsa, claims), "n-1"); err == nil {
		t.Fatal("missing audience must fail for ID tokens")
	}
}

func TestVerifyMachineKeyLabMode(t *testing.T) {
	v := New("dev-key", "", "")
	id, err := v.Verify(context.Background(), "Bearer dev-key")
	if err != nil {
		t.Fatalf("lab key: %v", err)
	}
	if !id.Machine || !id.HasRole(RoleAdmin) || !id.HasRole(RoleFleet) {
		t.Fatalf("lab identity must be machine with all roles: %+v", id)
	}
	// Lab role override narrows roles in lab mode and clears Machine for non-admin roles.
	fleetID := ApplyLabRoleOverride(id, false, "fleet")
	if fleetID.Machine || !fleetID.HasRole(RoleFleet) || fleetID.HasRole(RolePublish) {
		t.Fatalf("lab override fleet unexpected: %+v", fleetID)
	}
	// Lab role override is ignored when OIDC is enabled.
	unchanged := ApplyLabRoleOverride(Identity{Subject: "op", Roles: []Role{RoleFleet}}, true, "admin")
	if unchanged.HasRole(RoleAdmin) {
		t.Fatalf("lab override must be ignored in OIDC mode: %+v", unchanged)
	}
	// A per-host machine key (no roles) must never gain operator roles.
	hostKey := Identity{Subject: "host:h", Machine: true, HostID: "h"}
	if got := ApplyLabRoleOverride(hostKey, false, "admin"); got.HasRole(RoleAdmin) {
		t.Fatalf("host key must not gain roles from the lab header: %+v", got)
	}
	// A narrowed lab session cannot elevate either.
	narrowed := Identity{Subject: "lab:fleet", Roles: []Role{RoleFleet}}
	if got := ApplyLabRoleOverride(narrowed, false, "admin"); got.HasRole(RoleAdmin) {
		t.Fatalf("narrowed lab session must not elevate: %+v", got)
	}
	if _, err := v.Verify(context.Background(), "Bearer wrong"); err == nil {
		t.Fatal("wrong key must fail")
	}
}

func TestVerifyMachineKeyOIDCModeRestricted(t *testing.T) {
	srv, _ := jwksServer(t, nil)
	defer srv.Close()
	v := New("dev-key", srv.URL, "")
	id, err := v.Verify(context.Background(), "Bearer dev-key")
	if err != nil {
		t.Fatalf("machine key in OIDC mode: %v", err)
	}
	if !id.Machine {
		t.Fatal("must be machine identity")
	}
	if id.HasRole(RolePublish) {
		t.Fatal("machine key must not hold operator roles in OIDC mode")
	}
}

func TestVerifyJWTRoles(t *testing.T) {
	rsa := newRSAKey(t, "rsa-1")
	ec := newECKey(t, "ec-1")
	srv, _ := jwksServer(t, []testKey{rsa, ec})
	defer srv.Close()
	v := New("dev-key", srv.URL, "")
	ctx := context.Background()

	id, err := v.Verify(ctx, "Bearer "+sign(t, rsa, map[string]any{
		"sub": "op-1", "iss": srv.URL, "exp": time.Now().Add(time.Hour).Unix(),
		"roles": []string{"fleet", "publish"},
	}))
	if err != nil {
		t.Fatalf("rs256: %v", err)
	}
	if id.Subject != "op-1" || !id.HasRole(RoleFleet) || !id.HasRole(RolePublish) {
		t.Fatalf("rs256 identity: %+v", id)
	}
	if id.HasRole(RoleOps) || id.HasRole(RoleAdmin) {
		t.Fatalf("roles must be exact: %+v", id.Roles)
	}

	id, err = v.Verify(ctx, "Bearer "+sign(t, ec, map[string]any{
		"sub": "op-2", "iss": srv.URL, "exp": time.Now().Add(time.Hour).Unix(),
		"role": "ops",
	}))
	if err != nil {
		t.Fatalf("es256: %v", err)
	}
	if !id.HasRole(RoleOps) || id.HasRole(RolePublish) {
		t.Fatalf("es256 identity: %+v", id)
	}
}

func TestVerifyJWTAdminGrantsAll(t *testing.T) {
	rsa := newRSAKey(t, "rsa-admin")
	srv, _ := jwksServer(t, []testKey{rsa})
	defer srv.Close()
	v := New("dev-key", srv.URL, "")
	id, err := v.Verify(context.Background(), "Bearer "+sign(t, rsa, map[string]any{
		"sub": "admin-1", "iss": srv.URL, "exp": time.Now().Add(time.Hour).Unix(),
		"roles": []string{"admin"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range AllRoles {
		if !id.HasRole(r) {
			t.Fatalf("admin must grant %s", r)
		}
	}
}

func TestVerifyJWTRejectionsAndCooldown(t *testing.T) {
	rsa := newRSAKey(t, "rsa-rej")
	other := newRSAKey(t, "rsa-other")
	srv, hits := jwksServer(t, []testKey{rsa})
	defer srv.Close()
	v := New("dev-key", srv.URL, "relando-portal")
	ctx := context.Background()
	future := time.Now().Add(time.Hour).Unix()

	cases := []struct {
		name   string
		claims map[string]any
	}{
		{"expired", map[string]any{"sub": "x", "iss": srv.URL, "aud": "relando-portal", "exp": time.Now().Add(-time.Hour).Unix()}},
		{"no exp never expires", map[string]any{"sub": "x", "iss": srv.URL, "aud": "relando-portal"}},
		{"missing issuer (C-01)", map[string]any{"sub": "x", "aud": "relando-portal", "exp": future}},
		{"empty issuer (C-01)", map[string]any{"sub": "x", "iss": "", "aud": "relando-portal", "exp": future}},
		{"wrong issuer", map[string]any{"sub": "x", "iss": "https://evil.example", "aud": "relando-portal", "exp": future}},
		{"audience mismatch", map[string]any{"sub": "x", "iss": srv.URL, "aud": "other", "exp": future}},
		{"no audience", map[string]any{"sub": "x", "iss": srv.URL, "exp": future}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.Verify(ctx, "Bearer "+sign(t, rsa, tc.claims)); err == nil {
				t.Fatalf("%s must be rejected", tc.name)
			}
		})
	}
	// Invalid ECDSA point off-curve must be rejected.
	offCurve := jwksKey{Kty: "EC", Kid: "bad-ec", Crv: "P-256", X: b64([]byte{1}), Y: b64([]byte{2})}
	if _, ok := offCurve.ecdsa(); ok {
		t.Fatal("off-curve ECDSA point must be rejected")
	}

	// Signed by an untrusted key (unknown kid) — repeated calls must NOT trigger JWKS HTTP flood.
	beforeHits := hits.Load()
	for i := 0; i < 5; i++ {
		if _, err := v.Verify(ctx, "Bearer "+sign(t, other, map[string]any{
			"sub": "x", "iss": srv.URL, "aud": "relando-portal", "exp": future, "roles": []string{"admin"},
		})); err == nil {
			t.Fatal("unknown kid must be rejected")
		}
	}
	if delta := hits.Load() - beforeHits; delta > 1 {
		t.Fatalf("expected JWKS cooldown to prevent flood on unknown kid, got %d fetches", delta)
	}

	// Tampered signature.
	tok := sign(t, rsa, map[string]any{"sub": "x", "iss": srv.URL, "aud": "relando-portal", "exp": future, "roles": []string{"admin"}})
	if _, err := v.Verify(ctx, "Bearer "+tok[:len(tok)-4]+"AAAA"); err == nil {
		t.Fatal("tampered signature must be rejected")
	}
	// Valid token with matching iss + aud.
	good := sign(t, rsa, map[string]any{"sub": "x", "iss": srv.URL, "aud": "relando-portal", "exp": future, "roles": []string{"fleet"}})
	id, err := v.Verify(ctx, "Bearer "+good)
	if err != nil {
		t.Fatalf("aud match: %v", err)
	}
	if !id.HasRole(RoleFleet) {
		t.Fatal("aud match must resolve roles")
	}
}
