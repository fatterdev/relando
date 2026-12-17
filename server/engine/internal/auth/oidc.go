package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OIDCConfig is the Engine's OIDC relying-party configuration.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURL  string
	Scopes       string
	DiscoveryURL string
	AuthURL      string
	TokenURL     string
	JWKSURL      string
}

// OIDCEndpoints are the resolved authorization/token/JWKS endpoints.
type OIDCEndpoints struct {
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURI               string
}

// OIDCClient performs discovery, code+PKCE exchange, and ID-token verification.
type OIDCClient struct {
	cfg      OIDCConfig
	http     *http.Client
	verifier *Verifier

	mu        sync.Mutex
	endpoints OIDCEndpoints
	at        time.Time
}

const (
	oidcDiscoveryTTL = 10 * time.Minute
	oidcHTTPTimeout  = 10 * time.Second
)

// NewOIDCClient builds a client. A nil/empty issuer leaves OIDC disabled.
func NewOIDCClient(cfg OIDCConfig, v *Verifier) *OIDCClient {
	if strings.TrimSpace(cfg.Scopes) == "" {
		cfg.Scopes = "openid profile email"
	}
	return &OIDCClient{
		cfg:      cfg,
		http:     &http.Client{Timeout: oidcHTTPTimeout},
		verifier: v,
	}
}

// Enabled reports whether the Engine is configured for OIDC.
func (c *OIDCClient) Enabled() bool {
	return c != nil && strings.TrimSpace(c.cfg.Issuer) != ""
}

// Config returns a copy of the static configuration (no secrets are logged).
func (c *OIDCClient) Config() OIDCConfig { return c.cfg }

// NewPKCE returns a verifier and its S256 challenge.
func NewPKCE() (verifier, challenge string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// RandomURLToken returns n random bytes as base64url without padding.
func RandomURLToken(n int) (string, error) {
	if n <= 0 {
		return "", errors.New("token size must be positive")
	}
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// Discover resolves endpoints, using the configured overrides before any
// network call. The discovery document's issuer must match the configured one.
func (c *OIDCClient) Discover(ctx context.Context) (OIDCEndpoints, error) {
	if !c.Enabled() {
		return OIDCEndpoints{}, errors.New("oidc disabled")
	}
	c.mu.Lock()
	if c.endpoints.AuthorizationEndpoint != "" && c.endpoints.TokenEndpoint != "" &&
		c.endpoints.JWKSURI != "" && time.Since(c.at) < oidcDiscoveryTTL {
		ep := c.endpoints
		c.mu.Unlock()
		return ep, nil
	}
	c.mu.Unlock()

	ep := OIDCEndpoints{
		Issuer:                c.cfg.Issuer,
		AuthorizationEndpoint: strings.TrimSpace(c.cfg.AuthURL),
		TokenEndpoint:         strings.TrimSpace(c.cfg.TokenURL),
		JWKSURI:               strings.TrimSpace(c.cfg.JWKSURL),
	}
	if ep.AuthorizationEndpoint == "" || ep.TokenEndpoint == "" || ep.JWKSURI == "" {
		doc, err := c.fetchDiscovery(ctx)
		if err != nil {
			return OIDCEndpoints{}, err
		}
		if doc.Issuer != "" && doc.Issuer != c.cfg.Issuer {
			return OIDCEndpoints{}, fmt.Errorf("oidc discovery issuer %q does not match %q", doc.Issuer, c.cfg.Issuer)
		}
		if ep.AuthorizationEndpoint == "" {
			ep.AuthorizationEndpoint = doc.AuthorizationEndpoint
		}
		if ep.TokenEndpoint == "" {
			ep.TokenEndpoint = doc.TokenEndpoint
		}
		if ep.JWKSURI == "" {
			ep.JWKSURI = doc.JWKSURI
		}
	}
	for name, raw := range map[string]string{
		"authorization_endpoint": ep.AuthorizationEndpoint,
		"token_endpoint":         ep.TokenEndpoint,
		"jwks_uri":               ep.JWKSURI,
	} {
		if err := validateEndpointURL(raw); err != nil {
			return OIDCEndpoints{}, fmt.Errorf("oidc %s: %w", name, err)
		}
	}
	if c.cfg.JWKSURL == "" && c.verifier != nil {
		c.verifier.SetJWKSURL(ep.JWKSURI)
	}
	c.mu.Lock()
	c.endpoints = ep
	c.at = time.Now()
	c.mu.Unlock()
	return ep, nil
}

type discoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

func (c *OIDCClient) fetchDiscovery(ctx context.Context) (discoveryDoc, error) {
	discoveryURL := strings.TrimSpace(c.cfg.DiscoveryURL)
	if discoveryURL == "" {
		discoveryURL = strings.TrimRight(c.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	}
	if err := validateEndpointURL(discoveryURL); err != nil {
		return discoveryDoc{}, fmt.Errorf("oidc discovery url: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return discoveryDoc{}, err
	}
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return discoveryDoc{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return discoveryDoc{}, fmt.Errorf("oidc discovery: %s", res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return discoveryDoc{}, err
	}
	var doc discoveryDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return discoveryDoc{}, err
	}
	return doc, nil
}

func validateEndpointURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid endpoint %q", raw)
	}
	return nil
}

// AuthCodeURL builds the browser authorization URL.
func (c *OIDCClient) AuthCodeURL(ctx context.Context, state, nonce, codeVerifier, redirectURL string) (string, error) {
	ep, err := c.Discover(ctx)
	if err != nil {
		return "", err
	}
	if c.cfg.ClientID == "" || redirectURL == "" {
		return "", errors.New("oidc client id and redirect url are required")
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	params := url.Values{
		"response_type":         {"code"},
		"client_id":             {c.cfg.ClientID},
		"redirect_uri":          {redirectURL},
		"scope":                 {c.cfg.Scopes},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	sep := "?"
	if strings.Contains(ep.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return ep.AuthorizationEndpoint + sep + params.Encode(), nil
}

// Exchange redeems an authorization code and returns the raw ID token.
func (c *OIDCClient) Exchange(ctx context.Context, code, codeVerifier, redirectURL string) (string, error) {
	ep, err := c.Discover(ctx)
	if err != nil {
		return "", err
	}
	if code == "" || codeVerifier == "" || redirectURL == "" {
		return "", errors.New("oidc code, verifier, and redirect url are required")
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURL},
		"client_id":     {c.cfg.ClientID},
		"code_verifier": {codeVerifier},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.cfg.ClientSecret != "" {
		req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("oidc token exchange: %s: %s", res.Status, strings.TrimSpace(string(body)))
	}
	var out struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return "", err
	}
	if out.IDToken == "" {
		if out.Error != "" {
			return "", fmt.Errorf("oidc token exchange: %s", out.Error)
		}
		return "", errors.New("oidc token exchange: missing id_token")
	}
	return out.IDToken, nil
}

// VerifyIDToken resolves discovery (so JWKS uses the advertised endpoint) and
// verifies signature, issuer, audience, expiry, and nonce.
func (c *OIDCClient) VerifyIDToken(ctx context.Context, idToken, nonce string) (Identity, error) {
	if _, err := c.Discover(ctx); err != nil {
		return Identity{}, err
	}
	if c.verifier == nil {
		return Identity{}, errors.New("oidc verifier missing")
	}
	return c.verifier.VerifyIDToken(ctx, idToken, nonce)
}
