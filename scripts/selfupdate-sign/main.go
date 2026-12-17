// Command selfupdate-sign produces and verifies the Relando Agent self-update
// signature document published with every release.
//
// The signature is a detached Ed25519 signature over the domain-separated
// preimage "relando.agent/v1\n<contentHash>\n" (packsig.SelfUpdateMessage), so
// the same release key and the same host-local trust store (AGENT_PACK_TRUST)
// cover extension packs, vocabulary documents, and the self-update payload.
//
// The published document is a superset of packsig.Signature: the Agent reads
// algorithm/keyId/value, while the release asset also records the exact content
// hash and version it covers, so a verifier never has to guess which bytes were
// signed.
//
// The command never prints the private key and never sends it anywhere.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/fatterdev/relando/pkg/packsig"
)

const (
	// defaultKeyName is the keygen output holding the base64 Ed25519 seed.
	defaultKeyName = "self-update.key"
	// defaultTrustName is the keygen output: a trust store document in the
	// format accepted by AGENT_PACK_TRUST/ENGINE_PACK_TRUST.
	defaultTrustName = "self-update-trust.json"
)

// versionPattern accepts the documented release version x.y.z with optional
// semver prerelease/build suffixes. The version becomes part of the default
// file name, so path separators, spaces, and other file-name hazards are
// rejected instead of sanitized.
var versionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?(?:\+[0-9A-Za-z][0-9A-Za-z.-]*)?$`)

// Document is the release asset relando-agent-<version>.sig.json. KeyID,
// Algorithm, and Value have the packsig.Signature shape the Agent already
// parses; ContentHash and Version bind the signature to the exact release.
type Document struct {
	KeyID       string `json:"keyId"`
	Algorithm   string `json:"algorithm"`
	Value       string `json:"value"`
	ContentHash string `json:"contentHash"`
	Version     string `json:"version"`
}

// Signature returns the detached signature without the release metadata, i.e.
// the value the Agent verifies against AGENT_PACK_TRUST.
func (d Document) Signature() packsig.Signature {
	return packsig.Signature{Algorithm: d.Algorithm, KeyID: d.KeyID, Value: d.Value}
}

// cli is one invocation. Exactly one of sign, verify, or keygen runs.
type cli struct {
	binary  string
	hash    string
	version string
	key     string
	keyFile string
	keyID   string
	out     string
	verify  bool
	trust   string
	keygen  bool
	outDir  string
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintf(os.Stderr, "selfupdate-sign: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	var opts cli
	fs := flag.NewFlagSet("selfupdate-sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.binary, "binary", "", "Agent binary to hash and sign (or verify)")
	fs.StringVar(&opts.hash, "hash", "", "Agent binary SHA-256, alternative to -binary")
	fs.StringVar(&opts.version, "version", "", "release version x.y.z (a leading v is stripped)")
	fs.StringVar(&opts.key, "key", "", "base64 Ed25519 seed/private key (prefer -key-file in CI)")
	fs.StringVar(&opts.keyFile, "key-file", "", "file containing the base64 Ed25519 seed/private key")
	fs.StringVar(&opts.keyID, "key-id", "", "key id override; default ed25519:<sha256(public key)>")
	fs.StringVar(&opts.out, "out", "", "signature document path; default relando-agent-<version>.sig.json")
	fs.BoolVar(&opts.verify, "verify", false, "verify a signature document instead of signing")
	fs.StringVar(&opts.trust, "trust", "", "trust store JSON or file (verify mode)")
	fs.BoolVar(&opts.keygen, "keygen", false, "generate a release key and trust store")
	fs.StringVar(&opts.outDir, "out-dir", ".", "keygen output directory")
	fs.Usage = func() {
		_, _ = fmt.Fprint(fs.Output(), `Usage:
  selfupdate-sign -binary <path> -version <x.y.z> -key-file <path> [-out <path>]
  selfupdate-sign -binary <path> -version <x.y.z> -key <base64> [-key-id <id>]
  selfupdate-sign -hash <sha256> -version <x.y.z> -key-file <path> [-out <path>]
  selfupdate-sign -verify -trust <file|json> -binary <path> [-version <x.y.z>] [-out <path>]
  selfupdate-sign -keygen [-out-dir <dir>]

Signing writes the release asset relando-agent-<version>.sig.json:
  {"keyId","algorithm","value","contentHash","version"}
Value is the Ed25519 signature over "relando.agent/v1\n<contentHash>\n".
Verification resolves keyId in the trust store (AGENT_PACK_TRUST format) and
checks that the document covers the given binary/hash.
`)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	switch {
	case opts.keygen:
		return opts.generateKey(stdout)
	case opts.verify:
		return opts.verifyDocument(stdout)
	default:
		return opts.sign(stdout)
	}
}

func (c cli) sign(stdout io.Writer) error {
	if strings.TrimSpace(c.trust) != "" {
		return fmt.Errorf("-trust is only valid with -verify (fail-closed)")
	}
	version, err := normalizeVersion(c.version, true)
	if err != nil {
		return err
	}
	hash, err := resolveHash(c.binary, c.hash)
	if err != nil {
		return err
	}
	priv, err := loadKey(c.key, c.keyFile)
	if err != nil {
		return err
	}
	out, err := resolveOut(c.out, version)
	if err != nil {
		return err
	}

	sig := packsig.SignSelfUpdate(priv, strings.TrimSpace(c.keyID), hash)
	// Verify the signature we just produced before publishing it; a mismatch
	// here means a broken key or build, never a caller mistake.
	if err := packsig.VerifySelfUpdate(priv.Public().(ed25519.PublicKey), hash, sig); err != nil {
		return fmt.Errorf("produced signature does not verify: %w", err)
	}
	doc := Document{
		KeyID:       sig.KeyID,
		Algorithm:   sig.Algorithm,
		Value:       sig.Value,
		ContentHash: hash,
		Version:     version,
	}
	if err := writeDocument(out, doc); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "signed %s\n  keyId=%s\n  algorithm=%s\n  version=%s\n  contentHash=%s\n",
		out, doc.KeyID, doc.Algorithm, doc.Version, doc.ContentHash); err != nil {
		return err
	}
	return nil
}

func (c cli) verifyDocument(stdout io.Writer) error {
	if strings.TrimSpace(c.trust) == "" {
		return fmt.Errorf("-trust is required in verify mode (fail-closed)")
	}
	if strings.TrimSpace(c.key) != "" || strings.TrimSpace(c.keyFile) != "" || strings.TrimSpace(c.keyID) != "" {
		return fmt.Errorf("-key, -key-file, and -key-id are not used in verify mode (fail-closed)")
	}
	version, err := normalizeVersion(c.version, false)
	if err != nil {
		return err
	}
	hash, err := resolveHash(c.binary, c.hash)
	if err != nil {
		return err
	}
	out, err := resolveOut(c.out, version)
	if err != nil {
		return err
	}
	doc, err := readDocument(out)
	if err != nil {
		return err
	}
	if strings.TrimSpace(doc.ContentHash) == "" {
		return fmt.Errorf("signature document %s has no contentHash (fail-closed)", out)
	}
	docHash, err := normalizeHash(doc.ContentHash)
	if err != nil {
		return fmt.Errorf("signature document %s: %w", out, err)
	}
	if docHash != hash {
		return fmt.Errorf("signature document %s covers %s, but the artifact hash is %s (fail-closed)", out, docHash, hash)
	}
	if strings.TrimSpace(doc.Version) == "" {
		return fmt.Errorf("signature document %s has no version (fail-closed)", out)
	}
	if version != "" && doc.Version != version {
		return fmt.Errorf("signature document %s version %q does not match %q (fail-closed)", out, doc.Version, version)
	}
	trust, err := packsig.ParseTrust(c.trust)
	if err != nil {
		return err
	}
	if err := trust.VerifySelfUpdate(hash, doc.Signature()); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "verified %s\n  keyId=%s\n  algorithm=%s\n  version=%s\n  contentHash=%s\n",
		out, doc.KeyID, doc.Algorithm, doc.Version, docHash); err != nil {
		return err
	}
	return nil
}

// generateKey creates a fresh Ed25519 release key. The trust store uses the
// same document format as AGENT_PACK_TRUST, so the public half is distributed
// without rewriting it.
func (c cli) generateKey(stdout io.Writer) error {
	if strings.TrimSpace(c.binary) != "" || strings.TrimSpace(c.hash) != "" || strings.TrimSpace(c.version) != "" ||
		strings.TrimSpace(c.key) != "" || strings.TrimSpace(c.keyFile) != "" || strings.TrimSpace(c.keyID) != "" ||
		strings.TrimSpace(c.trust) != "" || strings.TrimSpace(c.out) != "" || c.verify {
		return fmt.Errorf("-keygen does not combine with signing/verification flags (fail-closed)")
	}
	dir := strings.TrimSpace(c.outDir)
	if dir == "" {
		dir = "."
	}
	keyPath := filepath.Join(dir, defaultKeyName)
	trustPath := filepath.Join(dir, defaultTrustName)
	if _, err := os.Stat(keyPath); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite a signing key (fail-closed)", keyPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check %s: %w", keyPath, err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate Ed25519 key: %w", err)
	}
	keyID := packsig.KeyID(pub)
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600); err != nil {
		return err
	}
	trust := map[string]string{keyID: base64.StdEncoding.EncodeToString(pub)}
	raw, err := json.MarshalIndent(trust, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(trustPath, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "generated %s (secret: never commit, never paste into an issue)\n  keyId=%s\n  trust=%s\n",
		keyPath, keyID, trustPath); err != nil {
		return err
	}
	return nil
}

// resolveHash accepts exactly one of -binary or -hash and returns the lowercase
// hex SHA-256 of the artifact.
func resolveHash(binaryPath, hashFlag string) (string, error) {
	binary := strings.TrimSpace(binaryPath)
	rawHash := strings.TrimSpace(hashFlag)
	switch {
	case binary != "" && rawHash != "":
		return "", fmt.Errorf("-binary and -hash are mutually exclusive (fail-closed)")
	case binary != "":
		return hashFile(binary)
	case rawHash != "":
		return normalizeHash(rawHash)
	default:
		return "", fmt.Errorf("one of -binary or -hash is required (fail-closed)")
	}
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func normalizeHash(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimPrefix(value, "sha256:")
	if value == "" {
		return "", fmt.Errorf("empty content hash (fail-closed)")
	}
	if len(value) != sha256.Size*2 {
		return "", fmt.Errorf("content hash %q is not a SHA-256 hex digest (fail-closed)", raw)
	}
	if _, err := hex.DecodeString(value); err != nil {
		return "", fmt.Errorf("content hash %q is not hexadecimal (fail-closed)", raw)
	}
	return value, nil
}

func normalizeVersion(raw string, required bool) (string, error) {
	value := strings.TrimSpace(raw)
	value = strings.TrimPrefix(value, "v")
	value = strings.TrimPrefix(value, "V")
	if value == "" {
		if required {
			return "", fmt.Errorf("-version is required (x.y.z; fail-closed)")
		}
		return "", nil
	}
	if !versionPattern.MatchString(value) {
		return "", fmt.Errorf("version %q is not x.y.z with an optional prerelease/build suffix (fail-closed)", raw)
	}
	return value, nil
}

func resolveOut(outFlag, version string) (string, error) {
	if value := strings.TrimSpace(outFlag); value != "" {
		return value, nil
	}
	if version == "" {
		return "", fmt.Errorf("-out is required when -version is empty (fail-closed)")
	}
	return "relando-agent-" + version + ".sig.json", nil
}

func loadKey(raw, file string) (ed25519.PrivateKey, error) {
	inline := strings.TrimSpace(raw)
	path := strings.TrimSpace(file)
	switch {
	case inline != "" && path != "":
		return nil, fmt.Errorf("-key and -key-file are mutually exclusive (fail-closed)")
	case inline != "":
		return packsig.ParsePrivateKey(inline)
	case path != "":
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read signing key %s: %w", path, err)
		}
		return packsig.ParsePrivateKey(string(data))
	default:
		return nil, fmt.Errorf("a signing key is required (-key or -key-file; fail-closed)")
	}
}

func writeDocument(path string, doc Document) error {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".selfupdate-sign-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func readDocument(path string) (Document, error) {
	var doc Document
	data, err := os.ReadFile(path)
	if err != nil {
		return doc, fmt.Errorf("read signature document %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	// Unknown fields fail closed: a document written by a different tool must
	// not be verified as if it carried this schema.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return doc, fmt.Errorf("parse signature document %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return doc, fmt.Errorf("signature document %s has trailing content (fail-closed)", path)
	}
	return doc, nil
}
