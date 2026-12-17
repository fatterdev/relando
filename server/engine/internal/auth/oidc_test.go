package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestOIDCDiscoveryPKCEAndExchange(t *testing.T) {
	rsaKey := newRSAKey(t, "rsa-oidc")
	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/auth",
			"token_endpoint":         issuer + "/token",
			"jwks_uri":               issuer + "/keys",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []jwksKey{rsaKey.jwks}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Form.Get("grant_type") != "authorization_code" ||
			r.Form.Get("code") != "code-1" ||
			r.Form.Get("redirect_uri") != issuer+"/cb" ||
			r.Form.Get("code_verifier") == "" {
			http.Error(w, "bad exchange", http.StatusBadRequest)
			return
		}
		idToken := sign(t, rsaKey, map[string]any{
			"sub": "op-1", "iss": issuer, "aud": "relando-portal",
			"exp": time.Now().Add(time.Hour).Unix(), "nonce": "n-1",
			"roles": []string{"ops"},
		})
		_ = json.NewEncoder(w).Encode(map[string]any{"id_token": idToken})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	issuer = srv.URL

	v := New("", issuer, "", WithClientID("relando-portal"))
	c := NewOIDCClient(OIDCConfig{
		Issuer: issuer, ClientID: "relando-portal", ClientSecret: "secret",
		RedirectURL: issuer + "/cb",
	}, v)
	ctx := context.Background()

	verifier, challenge, err := NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	authURL, err := c.AuthCodeURL(ctx, "state-1", "n-1", verifier, issuer+"/cb")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("state") != "state-1" || q.Get("nonce") != "n-1" ||
		q.Get("code_challenge") != challenge || q.Get("code_challenge_method") != "S256" ||
		q.Get("client_id") != "relando-portal" {
		t.Fatalf("authorize url params: %v", q)
	}

	idToken, err := c.Exchange(ctx, "code-1", verifier, issuer+"/cb")
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.VerifyIDToken(ctx, idToken, "n-1")
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "op-1" || !id.HasRole(RoleOps) {
		t.Fatalf("identity: %+v", id)
	}
	if _, err := c.VerifyIDToken(ctx, idToken, "wrong"); err == nil {
		t.Fatal("wrong nonce must fail")
	}
}

func TestOIDCDiscoveryIssuerMismatchFailsClosed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 "https://evil.example",
			"authorization_endpoint": "https://evil.example/auth",
			"token_endpoint":         "https://evil.example/token",
			"jwks_uri":               "https://evil.example/keys",
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewOIDCClient(OIDCConfig{Issuer: srv.URL, ClientID: "x"}, New("", srv.URL, ""))
	if _, err := c.Discover(context.Background()); err == nil {
		t.Fatal("issuer mismatch must fail closed")
	}
}

func TestOIDCEndpointOverridesSkipDiscovery(t *testing.T) {
	var discoveryHits int
	mux := http.NewServeMux()
	mux.HandleFunc("/discovery", func(w http.ResponseWriter, r *http.Request) {
		discoveryHits++
		http.Error(w, "should not be called", http.StatusInternalServerError)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := NewOIDCClient(OIDCConfig{
		Issuer:       "https://issuer.example",
		ClientID:     "x",
		DiscoveryURL: srv.URL + "/discovery",
		AuthURL:      srv.URL + "/auth",
		TokenURL:     srv.URL + "/token",
		JWKSURL:      srv.URL + "/keys",
	}, New("", "https://issuer.example", ""))
	ep, err := c.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if discoveryHits != 0 {
		t.Fatalf("discovery must be skipped when all endpoints are overridden, hits=%d", discoveryHits)
	}
	if !strings.HasSuffix(ep.JWKSURI, "/keys") {
		t.Fatalf("endpoints: %+v", ep)
	}
}
