// Package auth resolves Engine identities: the Agent machine key and
// operator OIDC bearer JWTs with role claims (fleet, publish, ops, admin).
//
// Lab mode (no issuer configured) treats the shared API key as a machine
// identity that also holds every operator role (unless narrowed per-request via
// X-Relando-Lab-Role). With ENGINE_OIDC_ISSUER set, the key authenticates
// machine endpoints only; operator endpoints require a verified JWT
// (RS256/ES256) with role claims.
package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Role string

const (
	RoleFleet   Role = "fleet"
	RolePublish Role = "publish"
	RoleOps     Role = "ops"
	RoleAdmin   Role = "admin"
)

// AllRoles is the complete role set (lab machine key grants all of them).
var AllRoles = []Role{RoleFleet, RolePublish, RoleOps, RoleAdmin}

// ParseRole validates a single operator role name.
func ParseRole(raw string) (Role, bool) {
	switch Role(strings.TrimSpace(raw)) {
	case RoleFleet:
		return RoleFleet, true
	case RolePublish:
		return RolePublish, true
	case RoleOps:
		return RoleOps, true
	case RoleAdmin:
		return RoleAdmin, true
	default:
		return "", false
	}
}

// Identity is the authenticated caller.
type Identity struct {
	Subject string
	Roles   []Role
	Machine bool
	// HostID is set for per-host machine keys. Empty means unbound (shared lab
	// key or operator identity).
	HostID string
	// KeyID is the host key id used for authentication (machine keys only).
	KeyID string
	// Via records how the identity was authenticated: bearer, session, ticket.
	Via string
}

// AllowsHost reports whether a machine identity may act on hostID. Operator and
// unbound machine identities are not restricted; a per-host key is.
func (id Identity) AllowsHost(hostID string) bool {
	if !id.Machine || id.HostID == "" {
		return true
	}
	return id.HostID == hostID
}

// HostKeyPrefix identifies per-host machine credentials (rmk_<keyId>_<secret>).
const HostKeyPrefix = "rmk_"

// HostKeyResolver resolves an active host key id to its host and secret hash.
// Implementations must fail closed (return an error) for unknown, revoked, or
// expired keys.
type HostKeyResolver interface {
	ResolveHostKey(ctx context.Context, keyID string) (hostID, secretHash string, err error)
}

// Option customizes a Verifier.
type Option func(*Verifier)

// WithHostKeys enables per-host machine key verification.
func WithHostKeys(r HostKeyResolver) Option {
	return func(v *Verifier) { v.HostKeys = r }
}

// WithJWKSURL overrides the JWKS endpoint (split-horizon deployments).
func WithJWKSURL(url string) Option {
	return func(v *Verifier) { v.SetJWKSURL(url) }
}

// WithClientID sets the OIDC client id used as the ID-token audience.
func WithClientID(id string) Option {
	return func(v *Verifier) { v.ClientID = strings.TrimSpace(id) }
}

// GenerateHostKey mints a host credential. The plaintext token is returned once;
// only the SHA-256 secret hash is stored by the caller.
func GenerateHostKey() (keyID, token, secretHash string, err error) {
	idBytes := make([]byte, 8)
	if _, err = rand.Read(idBytes); err != nil {
		return "", "", "", err
	}
	secretBytes := make([]byte, 32)
	if _, err = rand.Read(secretBytes); err != nil {
		return "", "", "", err
	}
	keyID = hex.EncodeToString(idBytes)
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	return keyID, HostKeyPrefix + keyID + "_" + secret, HashHostKeySecret(secret), nil
}

// ParseHostKeyToken validates the host-key shape and returns its parts.
func ParseHostKeyToken(token string) (keyID, secret string, ok bool) {
	rest, found := strings.CutPrefix(strings.TrimSpace(token), HostKeyPrefix)
	if !found {
		return "", "", false
	}
	keyID, secret, found = strings.Cut(rest, "_")
	if !found || len(keyID) != 16 || len(secret) != 43 {
		return "", "", false
	}
	if _, err := hex.DecodeString(keyID); err != nil {
		return "", "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(raw) != 32 {
		return "", "", false
	}
	return keyID, secret, true
}

// HashHostKeySecret is the one-way digest stored for a host key.
func HashHostKeySecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// HasRole reports whether the identity holds the role (admin grants all).
func (id Identity) HasRole(r Role) bool {
	if id.Machine && sameRoles(id.Roles, AllRoles) {
		return true
	}
	for _, have := range id.Roles {
		if have == RoleAdmin || have == r {
			return true
		}
	}
	return false
}

// ApplyLabRoleOverride narrows a lab identity when X-Relando-Lab-Role is
// provided and OIDC is not enabled. Only identities that already hold every
// role (the shared lab key or a lab session) may be narrowed, so a per-host
// machine key can never gain operator roles from the header.
func ApplyLabRoleOverride(id Identity, oidcEnabled bool, headerRole string) Identity {
	if oidcEnabled || headerRole == "" || !sameRoles(id.Roles, AllRoles) {
		return id
	}
	r, ok := ParseRole(headerRole)
	if !ok {
		return id
	}
	if r == RoleAdmin {
		return Identity{
			Subject: "lab:admin", Roles: AllRoles, Machine: id.Machine,
			HostID: id.HostID, KeyID: id.KeyID, Via: id.Via,
		}
	}
	return Identity{
		Subject: "lab:" + string(r),
		Roles:   []Role{r},
		Machine: false,
		HostID:  id.HostID,
		KeyID:   id.KeyID,
		Via:     id.Via,
	}
}

func sameRoles(a, b []Role) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ErrUnauthorized maps to HTTP 401; ErrForbidden to 403.
var (
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
)

// Verifier authenticates bearer tokens: shared lab key, per-host machine key,
// or OIDC operator JWT.
type Verifier struct {
	APIKey   string
	Issuer   string
	Audience string
	ClientID string
	HostKeys HostKeyResolver

	client          *http.Client
	jwksMu          sync.Mutex
	jwks            map[string]jwksKey
	jwksAt          time.Time
	jwksAttemptedAt time.Time
	jwksURL         atomic.Value // string
}

// New builds a Verifier. Empty issuer = lab mode.
func New(apiKey, issuer, audience string, opts ...Option) *Verifier {
	v := &Verifier{
		APIKey:   apiKey,
		Issuer:   issuer,
		Audience: audience,
		client:   &http.Client{Timeout: 10 * time.Second},
	}
	for _, opt := range opts {
		opt(v)
	}
	return v
}

// OIDCEnabled reports whether operator JWT verification is active.
func (v *Verifier) OIDCEnabled() bool {
	return v != nil && v.Issuer != ""
}

// Verify resolves an "Authorization: Bearer ..." value to an Identity.
func (v *Verifier) Verify(ctx context.Context, authorization string) (Identity, error) {
	if !strings.HasPrefix(authorization, "Bearer ") {
		return Identity{}, ErrUnauthorized
	}
	token := strings.TrimPrefix(authorization, "Bearer ")
	if token == "" {
		return Identity{}, ErrUnauthorized
	}
	if strings.HasPrefix(token, HostKeyPrefix) {
		return v.verifyHostKey(ctx, token)
	}
	if v.APIKey != "" && subtle.ConstantTimeCompare([]byte(token), []byte(v.APIKey)) == 1 {
		if v.Issuer == "" {
			// Lab mode: shared key is machine + full operator access.
			return Identity{Subject: "machine", Machine: true, Roles: AllRoles, Via: "bearer"}, nil
		}
		return Identity{Subject: "machine", Machine: true, Via: "bearer"}, nil
	}
	if v.Issuer == "" {
		return Identity{}, ErrUnauthorized
	}
	id, err := v.verifyJWT(ctx, token, verifyOptions{})
	if err != nil {
		return Identity{}, err
	}
	id.Via = "bearer"
	return id, nil
}

func (v *Verifier) verifyHostKey(ctx context.Context, token string) (Identity, error) {
	keyID, secret, ok := ParseHostKeyToken(token)
	if !ok || v.HostKeys == nil {
		return Identity{}, ErrUnauthorized
	}
	hostID, secretHash, err := v.HostKeys.ResolveHostKey(ctx, keyID)
	if err != nil || hostID == "" || secretHash == "" {
		return Identity{}, ErrUnauthorized
	}
	got := HashHostKeySecret(secret)
	if subtle.ConstantTimeCompare([]byte(got), []byte(secretHash)) != 1 {
		return Identity{}, ErrUnauthorized
	}
	return Identity{
		Subject: "host:" + hostID,
		Machine: true,
		HostID:  hostID,
		KeyID:   keyID,
		Via:     "bearer",
	}, nil
}

// VerifyIDToken verifies an OIDC ID token: same signature/issuer rules as a
// bearer JWT, plus mandatory audience (the configured client id) and nonce.
func (v *Verifier) VerifyIDToken(ctx context.Context, token, nonce string) (Identity, error) {
	if strings.TrimSpace(token) == "" || strings.TrimSpace(nonce) == "" {
		return Identity{}, ErrUnauthorized
	}
	return v.verifyJWT(ctx, token, verifyOptions{nonce: nonce, requireAudience: true})
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

// audList accepts aud as string or array (both are standard JWT forms).
type audList []string

func (a *audList) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*a = []string{s}
		return nil
	}
	var arr []string
	if err := json.Unmarshal(b, &arr); err != nil {
		return err
	}
	*a = arr
	return nil
}

type jwtClaims struct {
	Sub         string   `json:"sub"`
	Iss         string   `json:"iss"`
	Aud         audList  `json:"aud"`
	Exp         int64    `json:"exp"`
	Nbf         int64    `json:"nbf"`
	Nonce       string   `json:"nonce"`
	Roles       []string `json:"roles"`
	Role        string   `json:"role"`
	RealmAccess struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

type verifyOptions struct {
	nonce           string
	requireAudience bool
}

func (v *Verifier) verifyJWT(ctx context.Context, token string, opts verifyOptions) (Identity, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, ErrUnauthorized
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Identity{}, ErrUnauthorized
	}
	var h jwtHeader
	if err := json.Unmarshal(rawHeader, &h); err != nil || h.Kid == "" {
		return Identity{}, ErrUnauthorized
	}
	key, err := v.keyFor(ctx, h.Kid)
	if err != nil {
		return Identity{}, ErrUnauthorized
	}
	signed := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, ErrUnauthorized
	}
	digest := sha256.Sum256([]byte(signed))
	switch h.Alg {
	case "RS256":
		pub, ok := key.rsa()
		if !ok {
			return Identity{}, ErrUnauthorized
		}
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
			return Identity{}, ErrUnauthorized
		}
	case "ES256":
		pub, ok := key.ecdsa()
		if !ok {
			return Identity{}, ErrUnauthorized
		}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return Identity{}, ErrUnauthorized
		}
	default:
		return Identity{}, ErrUnauthorized
	}

	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, ErrUnauthorized
	}
	var c jwtClaims
	if err := json.Unmarshal(rawClaims, &c); err != nil {
		return Identity{}, ErrUnauthorized
	}
	now := time.Now()
	// Fail-closed: a token without exp never expires.
	if c.Exp <= 0 || !now.Before(time.Unix(c.Exp, 0)) {
		return Identity{}, ErrUnauthorized
	}
	if c.Nbf > 0 && now.Before(time.Unix(c.Nbf, 0)) {
		return Identity{}, ErrUnauthorized
	}
	// Fail-closed: iss claim is mandatory and must match v.Issuer exactly.
	if c.Iss == "" || c.Iss != v.Issuer {
		return Identity{}, ErrUnauthorized
	}
	wantAud := v.Audience
	if opts.requireAudience {
		wantAud = v.ClientID
		if wantAud == "" {
			wantAud = v.Audience
		}
		if wantAud == "" || !containsAudience(c.Aud, wantAud) {
			return Identity{}, ErrUnauthorized
		}
	} else if wantAud != "" && !containsAudience(c.Aud, wantAud) {
		return Identity{}, ErrUnauthorized
	}
	if opts.nonce != "" && subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(opts.nonce)) != 1 {
		return Identity{}, ErrUnauthorized
	}
	seen := map[Role]struct{}{}
	var roles []Role
	addRole := func(raw string) {
		if parsed, ok := ParseRole(raw); ok {
			if _, dup := seen[parsed]; !dup {
				seen[parsed] = struct{}{}
				roles = append(roles, parsed)
			}
		}
	}
	for _, r := range c.Roles {
		addRole(r)
	}
	addRole(c.Role)
	for _, r := range c.RealmAccess.Roles {
		addRole(r)
	}
	sub := strings.TrimSpace(c.Sub)
	if sub == "" {
		sub = "operator"
	}
	return Identity{Subject: sub, Roles: roles}, nil
}

func containsAudience(aud []string, want string) bool {
	for _, a := range aud {
		if a == want {
			return true
		}
	}
	return false
}

// jwksKey is a parsed JWK (RSA or EC P-256 only, fail-closed otherwise).
type jwksKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (k jwksKey) rsa() (*rsa.PublicKey, bool) {
	if k.Kty != "RSA" || k.N == "" || k.E == "" {
		return nil, false
	}
	nb, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil || len(nb) < 128 {
		return nil, false
	}
	eb, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil || len(eb) == 0 || len(eb) > 8 {
		return nil, false
	}
	e := 0
	for _, b := range eb {
		e = e<<8 | int(b)
	}
	if e < 3 || e%2 == 0 {
		return nil, false
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}, true
}

func (k jwksKey) ecdsa() (*ecdsa.PublicKey, bool) {
	if k.Kty != "EC" || k.Crv != "P-256" || k.X == "" || k.Y == "" {
		return nil, false
	}
	xb, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(xb) == 0 || len(xb) > 32 {
		return nil, false
	}
	yb, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil || len(yb) == 0 || len(yb) > 32 {
		return nil, false
	}
	// ParseUncompressedPublicKey validates the point lies on NIST P-256
	// (rejects invalid curve attacks) without touching the deprecated raw
	// X/Y coordinates.
	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1+32-len(xb):33], xb)
	copy(uncompressed[33+32-len(yb):65], yb)
	pk, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed)
	if err != nil {
		return nil, false
	}
	return pk, true
}

const (
	jwksCacheTTL           = 10 * time.Minute
	jwksMinRefreshInterval = 30 * time.Second
)

// keyFor returns the JWK for kid, refreshing the JWKS cache on miss with a cooldown
// so random unknown kid headers cannot trigger outbound HTTP floods.
func (v *Verifier) keyFor(ctx context.Context, kid string) (jwksKey, error) {
	v.jwksMu.Lock()
	defer v.jwksMu.Unlock()
	fresh := !v.jwksAt.IsZero() && time.Since(v.jwksAt) < jwksCacheTTL
	if k, ok := v.jwks[kid]; ok && fresh {
		return k, nil
	}
	canRefresh := v.jwksAttemptedAt.IsZero() || time.Since(v.jwksAttemptedAt) >= jwksMinRefreshInterval || !fresh
	if canRefresh {
		v.jwksAttemptedAt = time.Now()
		if err := v.refreshJWKS(ctx); err != nil {
			return jwksKey{}, err
		}
	}
	k, ok := v.jwks[kid]
	if !ok {
		return jwksKey{}, fmt.Errorf("unknown kid %q", kid)
	}
	return k, nil
}

// SetJWKSURL overrides the JWKS endpoint. Safe for concurrent use.
func (v *Verifier) SetJWKSURL(url string) {
	url = strings.TrimSpace(url)
	if url != "" {
		v.jwksURL.Store(url)
	}
}

func (v *Verifier) jwksEndpoint() string {
	if u, ok := v.jwksURL.Load().(string); ok && u != "" {
		return u
	}
	return strings.TrimRight(v.Issuer, "/") + "/.well-known/jwks.json"
}

func (v *Verifier) refreshJWKS(ctx context.Context) error {
	url := v.jwksEndpoint()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	res, err := v.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks: %s", res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	var set struct {
		Keys []jwksKey `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return err
	}
	out := make(map[string]jwksKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kid == "" {
			continue
		}
		out[k.Kid] = k
	}
	v.jwks = out
	v.jwksAt = time.Now()
	return nil
}
