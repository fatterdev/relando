// Package packsig implements Ed25519 detached signatures for Relando
// extension pack bundles (ADR-0010 §10 supply chain follow-up F3).
//
// A signature covers a domain-separated message built from the pack identity
// and the canonical bundle content hash:
//
//	relando.ext/v1\n<packId>@<rev>\n<lowercase contentHash>\n
//
// The content hash remains the identity and trust anchor. A signature only
// binds a publisher key to that hash; the control plane is an index, while the
// host-local trust store (AGENT_PACK_TRUST) is the execution authority.
package packsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	// Algorithm is the only signature algorithm understood by this version.
	Algorithm = "ed25519"
	// Domain separates pack signatures from any other use of the same key.
	Domain = "relando.ext/v1"
	// VocabularyDomain separates C5b vocabulary documents from pack signatures.
	VocabularyDomain = "relando.vocabulary/v1"
	// SelfUpdateDomain separates signed Agent self-update artifacts.
	SelfUpdateDomain = "relando.agent/v1"
)

// Signature is a detached Ed25519 signature over the canonical pack message.
// Value is standard base64 (padding optional on input).
type Signature struct {
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"keyId"`
	Value     string `json:"value"`
}

// Message returns the domain-separated bytes signed for one pack revision.
// contentHash is normalized to lowercase so the registry's canonical form is
// the only accepted preimage.
func Message(packID string, rev int, contentHash string) []byte {
	return []byte(fmt.Sprintf("%s\n%s@%d\n%s\n", Domain, packID, rev, canonicalHash(contentHash)))
}

// KeyID derives a stable, self-describing key id from an Ed25519 public key:
// "ed25519:" followed by the full SHA-256 hex digest of the key bytes.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return Algorithm + ":" + hex.EncodeToString(sum[:])
}

// Sign signs the canonical pack message with priv and returns the signature
// with a derived key id. Callers that need a friendly key id may override
// Signature.KeyID, but the trust store must use the same id.
func Sign(priv ed25519.PrivateKey, packID string, rev int, contentHash string) Signature {
	return SignWithKeyID(priv, "", packID, rev, contentHash)
}

// SignWithKeyID is Sign with an explicit key id. An empty keyID derives one
// from the public key.
func SignWithKeyID(priv ed25519.PrivateKey, keyID, packID string, rev int, contentHash string) Signature {
	if len(priv) != ed25519.PrivateKeySize {
		panic("packsig: invalid Ed25519 private key length")
	}
	if keyID == "" {
		keyID = KeyID(priv.Public().(ed25519.PublicKey))
	}
	return Signature{
		Algorithm: Algorithm,
		KeyID:     keyID,
		Value:     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, Message(packID, rev, contentHash))),
	}
}

// Validate checks the signature shape without verifying it against a key:
// algorithm, non-empty key id, and a well-formed Ed25519 signature value.
func (s Signature) Validate() error {
	if got := strings.ToLower(strings.TrimSpace(s.Algorithm)); got != Algorithm {
		return fmt.Errorf("pack signature: unsupported algorithm %q (want %q; fail-closed)", s.Algorithm, Algorithm)
	}
	if strings.TrimSpace(s.KeyID) == "" {
		return fmt.Errorf("pack signature: empty key id (fail-closed)")
	}
	raw, err := decodeBase64(strings.TrimSpace(s.Value))
	if err != nil {
		return fmt.Errorf("pack signature: value is not standard base64: %w (fail-closed)", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("pack signature: %d signature bytes, want %d (fail-closed)", len(raw), ed25519.SignatureSize)
	}
	return nil
}

// Verify checks sig against pub over the canonical pack message.
func Verify(pub ed25519.PublicKey, packID string, rev int, contentHash string, sig Signature) error {
	if err := sig.Validate(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("pack signature: invalid Ed25519 public key length %d (fail-closed)", len(pub))
	}
	raw, err := decodeBase64(strings.TrimSpace(sig.Value))
	if err != nil {
		return fmt.Errorf("pack signature: value is not standard base64: %w (fail-closed)", err)
	}
	if !ed25519.Verify(pub, Message(packID, rev, contentHash), raw) {
		return fmt.Errorf("pack signature for %s@%d does not verify against key %q (fail-closed)", packID, rev, sig.KeyID)
	}
	return nil
}

// TrustStore maps a key id to an Ed25519 public key trusted by this host.
type TrustStore map[string]ed25519.PublicKey

// Lookup resolves a key id. Unknown, empty, or malformed keys fail closed.
func (t TrustStore) Lookup(keyID string) (ed25519.PublicKey, error) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return nil, fmt.Errorf("pack trust: empty key id (fail-closed)")
	}
	pub, ok := t[keyID]
	if !ok {
		return nil, fmt.Errorf("pack trust: key id %q is not trusted on this host (fail-closed)", keyID)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pack trust: key %q is not a valid Ed25519 public key (fail-closed)", keyID)
	}
	return pub, nil
}

// Verify resolves sig.KeyID in the trust store and verifies the signature.
func (t TrustStore) Verify(packID string, rev int, contentHash string, sig Signature) error {
	pub, err := t.Lookup(sig.KeyID)
	if err != nil {
		return err
	}
	return Verify(pub, packID, rev, contentHash, sig)
}

// VocabularyMessage is the domain-separated preimage for a vocabulary document
// digest: "relando.vocabulary/v1\n<digest>\n". The digest is normalized to
// lowercase so a document has exactly one signed form.
func VocabularyMessage(digest string) []byte {
	return []byte(VocabularyDomain + "\n" + canonicalHash(digest) + "\n")
}

// SignVocabulary signs a vocabulary digest with the existing Ed25519 key.
func SignVocabulary(priv ed25519.PrivateKey, keyID, digest string) Signature {
	if len(priv) != ed25519.PrivateKeySize {
		panic("packsig: invalid Ed25519 private key length")
	}
	if keyID == "" {
		keyID = KeyID(priv.Public().(ed25519.PublicKey))
	}
	return Signature{
		Algorithm: Algorithm,
		KeyID:     keyID,
		Value:     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, VocabularyMessage(digest))),
	}
}

// VerifyVocabulary checks a vocabulary signature against pub.
func VerifyVocabulary(pub ed25519.PublicKey, digest string, sig Signature) error {
	if err := sig.Validate(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("vocabulary signature: invalid Ed25519 public key length %d (fail-closed)", len(pub))
	}
	raw, err := decodeBase64(strings.TrimSpace(sig.Value))
	if err != nil {
		return fmt.Errorf("vocabulary signature: value is not standard base64: %w (fail-closed)", err)
	}
	if !ed25519.Verify(pub, VocabularyMessage(digest), raw) {
		return fmt.Errorf("vocabulary signature for %s does not verify against key %q (fail-closed)", digest, sig.KeyID)
	}
	return nil
}

// VerifyVocabulary resolves sig.KeyID in the same pack trust store and verifies
// the vocabulary signature. There is no vocabulary-specific key list (A12).
func (t TrustStore) VerifyVocabulary(digest string, sig Signature) error {
	pub, err := t.Lookup(sig.KeyID)
	if err != nil {
		return err
	}
	return VerifyVocabulary(pub, digest, sig)
}

// SelfUpdateMessage is the domain-separated preimage for an Agent binary
// content hash: "relando.agent/v1\n<contentHash>\n".
func SelfUpdateMessage(contentHash string) []byte {
	return []byte(SelfUpdateDomain + "\n" + canonicalHash(contentHash) + "\n")
}

// SignSelfUpdate signs an Agent binary content hash.
func SignSelfUpdate(priv ed25519.PrivateKey, keyID, contentHash string) Signature {
	if len(priv) != ed25519.PrivateKeySize {
		panic("packsig: invalid Ed25519 private key length")
	}
	if keyID == "" {
		keyID = KeyID(priv.Public().(ed25519.PublicKey))
	}
	return Signature{
		Algorithm: Algorithm,
		KeyID:     keyID,
		Value:     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, SelfUpdateMessage(contentHash))),
	}
}

// VerifySelfUpdate checks a self-update signature against pub.
func VerifySelfUpdate(pub ed25519.PublicKey, contentHash string, sig Signature) error {
	if err := sig.Validate(); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("self-update signature: invalid Ed25519 public key length %d (fail-closed)", len(pub))
	}
	raw, err := decodeBase64(strings.TrimSpace(sig.Value))
	if err != nil {
		return fmt.Errorf("self-update signature: value is not standard base64: %w (fail-closed)", err)
	}
	if !ed25519.Verify(pub, SelfUpdateMessage(contentHash), raw) {
		return fmt.Errorf("self-update signature for %s does not verify against key %q (fail-closed)", contentHash, sig.KeyID)
	}
	return nil
}

// VerifySelfUpdate resolves sig.KeyID in the same pack trust store.
func (t TrustStore) VerifySelfUpdate(contentHash string, sig Signature) error {
	pub, err := t.Lookup(sig.KeyID)
	if err != nil {
		return err
	}
	return VerifySelfUpdate(pub, contentHash, sig)
}

// ParsePrivateKey parses a base64 32-byte seed or 64-byte Ed25519 private key,
// or a file containing one. It is used by the control plane to sign vocabulary
// documents; the public key must already be in the Agents' trust store.
func ParsePrivateKey(raw string) (ed25519.PrivateKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("signing key: empty configuration (fail-closed)")
	}
	rawKey, err := decodeBase64(trimmed)
	if err != nil {
		data, fileErr := os.ReadFile(trimmed)
		if fileErr != nil {
			return nil, fmt.Errorf("signing key is neither base64 nor a readable file: %w (fail-closed)", err)
		}
		rawKey, err = decodeBase64(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("signing key file is not standard base64: %w (fail-closed)", err)
		}
	}
	switch len(rawKey) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(rawKey), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(rawKey), nil
	default:
		return nil, fmt.Errorf("signing key is %d bytes, want %d or %d (fail-closed)", len(rawKey), ed25519.SeedSize, ed25519.PrivateKeySize)
	}
}

// ParseTrust parses a trust configuration: either inline JSON or a path to a
// JSON file. The document is a flat object mapping key id to either a base64
// Ed25519 public key string or an object {"algorithm":"ed25519","publicKey":
// "<base64>"}. Empty ids, duplicate ids, unknown algorithms, and malformed
// keys are rejected (fail-closed).
func ParseTrust(raw string) (TrustStore, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, fmt.Errorf("pack trust: empty configuration (fail-closed)")
	}
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		data, err := os.ReadFile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("pack trust: read %s: %w", trimmed, err)
		}
		trimmed = string(data)
	}
	return parseTrustJSON([]byte(trimmed))
}

func parseTrustJSON(data []byte) (TrustStore, error) {
	keys, err := trustObjectKeys(data)
	if err != nil {
		return nil, err
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("pack trust: %w", err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("pack trust: no keys configured (fail-closed)")
	}
	trust := make(TrustStore, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, rawKey := range keys {
		keyID := strings.TrimSpace(rawKey)
		if keyID == "" {
			return nil, fmt.Errorf("pack trust: empty key id (fail-closed)")
		}
		if _, dup := seen[keyID]; dup {
			return nil, fmt.Errorf("pack trust: duplicate key id %q (fail-closed)", keyID)
		}
		seen[keyID] = struct{}{}
		encoded, err := decodeTrustEntry(keyID, entries[rawKey])
		if err != nil {
			return nil, err
		}
		pub, err := decodePublicKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("pack trust: key %q: %w", keyID, err)
		}
		trust[keyID] = pub
	}
	return trust, nil
}

// trustObjectKeys returns the top-level object keys in document order so
// duplicate JSON members are rejected instead of silently last-wins.
func trustObjectKeys(data []byte) ([]string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("pack trust: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("pack trust: document must be a JSON object (fail-closed)")
	}
	var keys []string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("pack trust: %w", err)
		}
		key, ok := tok.(string)
		if !ok {
			return nil, fmt.Errorf("pack trust: object member name is not a string (fail-closed)")
		}
		keys = append(keys, key)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return nil, fmt.Errorf("pack trust: %w", err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("pack trust: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("pack trust: trailing JSON content (fail-closed)")
	}
	return keys, nil
}

func decodeTrustEntry(keyID string, raw json.RawMessage) (string, error) {
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err == nil {
		return encoded, nil
	}
	var doc struct {
		Algorithm string `json:"algorithm"`
		PublicKey string `json:"publicKey"`
		Key       string `json:"key"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return "", fmt.Errorf("pack trust: key %q must be a base64 string or {algorithm,publicKey}: %w (fail-closed)", keyID, err)
	}
	if doc.Algorithm != "" && strings.ToLower(strings.TrimSpace(doc.Algorithm)) != Algorithm {
		return "", fmt.Errorf("pack trust: key %q uses unsupported algorithm %q (want %q; fail-closed)", keyID, doc.Algorithm, Algorithm)
	}
	encoded = strings.TrimSpace(doc.PublicKey)
	if encoded == "" {
		encoded = strings.TrimSpace(doc.Key)
	}
	if encoded == "" {
		return "", fmt.Errorf("pack trust: key %q has no publicKey (fail-closed)", keyID)
	}
	return encoded, nil
}

func decodePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := decodeBase64(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("public key is not standard base64: %w (fail-closed)", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%d public key bytes, want %d (fail-closed)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// decodeBase64 accepts padded and unpadded standard base64. URL-safe alphabets
// are rejected so a key/signature has exactly one canonical encoding.
func decodeBase64(value string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("empty value")
	}
	if raw, err := base64.StdEncoding.DecodeString(value); err == nil {
		return raw, nil
	}
	return base64.RawStdEncoding.DecodeString(value)
}

func canonicalHash(hash string) string {
	return strings.ToLower(strings.TrimSpace(hash))
}
