package capability

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// EnvEvidenceDir overrides the local content-addressed evidence directory.
const EnvEvidenceDir = "AGENT_EVIDENCE_DIR"

// EnvEvidenceRetention sets how long evidence blobs are kept before a prune
// removes them. It is a Go duration (for example "720h"). Empty or "0" keeps
// evidence forever; negative or malformed values fail closed.
const EnvEvidenceRetention = "AGENT_EVIDENCE_RETENTION"

// MaxEvidenceBytes caps one evidence payload emitted by a guest.
const MaxEvidenceBytes = 4 << 20

// EvidenceRef is a content-addressed evidence record. Hash is the sha256 of
// the blob; Path is the local blob path (diagnostics only).
type EvidenceRef struct {
	Hash string `json:"hash"`
	Kind string `json:"kind"`
	Size int    `json:"size"`
	Path string `json:"path,omitempty"`
}

// EvidenceStore is the local content-addressed evidence blob store.
type EvidenceStore struct {
	Dir string
}

// PruneResult reports what one Prune pass removed.
type PruneResult struct {
	// Blobs is the number of .bin payload files removed.
	Blobs int
	// Metadata is the number of .json metadata files removed.
	Metadata int
}

// NewEvidenceStore returns a store rooted at dir.
func NewEvidenceStore(dir string) *EvidenceStore {
	return &EvidenceStore{Dir: dir}
}

// DefaultEvidenceDir returns AGENT_EVIDENCE_DIR or a lab-friendly temp path.
func DefaultEvidenceDir() string {
	if dir := strings.TrimSpace(os.Getenv(EnvEvidenceDir)); dir != "" {
		return dir
	}
	return filepath.Join(os.TempDir(), "relando-evidence")
}

// RetentionFromEnv parses AGENT_EVIDENCE_RETENTION. Empty and zero mean "keep
// forever"; malformed or negative values fail closed.
func RetentionFromEnv() (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(EnvEvidenceRetention))
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("%w: %s=%q must be a non-negative Go duration (fail-closed)", ErrInvalid, EnvEvidenceRetention, raw)
	}
	return d, nil
}

// Put writes data content-addressed (sha256) and returns its reference. Writes
// are atomic (temp file + rename); identical content deduplicates.
func (s *EvidenceStore) Put(kind string, data []byte) (EvidenceRef, error) {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return EvidenceRef{}, fmt.Errorf("%w: evidence store directory not configured", ErrUnavailable)
	}
	if strings.TrimSpace(kind) == "" {
		return EvidenceRef{}, fmt.Errorf("%w: evidence kind required (fail-closed)", ErrInvalid)
	}
	if strings.ContainsRune(kind, '\x00') || len(kind) > 128 {
		return EvidenceRef{}, fmt.Errorf("%w: invalid evidence kind (fail-closed)", ErrInvalid)
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return EvidenceRef{}, fmt.Errorf("%w: evidence dir: %v", ErrIO, err)
	}
	blobPath := s.BlobPath(hash)
	if _, err := os.Stat(blobPath); err != nil {
		if !os.IsNotExist(err) {
			return EvidenceRef{}, fmt.Errorf("%w: evidence stat: %v", ErrIO, err)
		}
		if err := writeFileAtomic(blobPath, data); err != nil {
			return EvidenceRef{}, fmt.Errorf("%w: evidence write: %v", ErrIO, err)
		}
	}
	meta, err := json.Marshal(EvidenceRef{Hash: hash, Kind: kind, Size: len(data)})
	if err != nil {
		return EvidenceRef{}, fmt.Errorf("%w: evidence metadata: %v", ErrIO, err)
	}
	if err := writeFileAtomic(s.MetaPath(hash), meta); err != nil {
		return EvidenceRef{}, fmt.Errorf("%w: evidence metadata write: %v", ErrIO, err)
	}
	return EvidenceRef{Hash: hash, Kind: kind, Size: len(data), Path: blobPath}, nil
}

// Get reads an evidence blob by hash.
func (s *EvidenceStore) Get(hash string) ([]byte, error) {
	if !validEvidenceHash(hash) {
		return nil, fmt.Errorf("%w: invalid evidence hash %q (fail-closed)", ErrInvalid, hash)
	}
	data, err := os.ReadFile(s.BlobPath(hash))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: evidence %s", ErrNotFound, hash)
		}
		return nil, fmt.Errorf("%w: evidence read: %v", ErrIO, err)
	}
	return data, nil
}

// BlobPath returns the local blob path for a content hash.
func (s *EvidenceStore) BlobPath(hash string) string {
	return filepath.Join(s.Dir, hash+".bin")
}

// MetaPath returns the local metadata path for a content hash.
func (s *EvidenceStore) MetaPath(hash string) string {
	return filepath.Join(s.Dir, hash+".json")
}

func validEvidenceHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	_, err := hex.DecodeString(hash)
	return err == nil
}

// Prune removes content-addressed evidence pairs older than the cutoff. A
// pair's age is the newest modification time of its members, so a re-emitted
// (deduplicated) payload whose metadata was rewritten stays; a missing member
// is ignored. Prune only considers names produced by this store (64 hex chars
// plus .bin/.json); every other file is left untouched. It is idempotent and
// safe to call repeatedly: a file that disappears between listing and removal
// is ignored. It is not a transactional collector, so schedule it outside
// active apply windows.
func (s *EvidenceStore) Prune(before time.Time) (PruneResult, error) {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return PruneResult{}, fmt.Errorf("%w: evidence store directory not configured", ErrUnavailable)
	}
	if before.IsZero() {
		return PruneResult{}, fmt.Errorf("%w: evidence prune needs a non-zero cutoff (fail-closed)", ErrInvalid)
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return PruneResult{}, nil
		}
		return PruneResult{}, fmt.Errorf("%w: evidence prune: %v", ErrIO, err)
	}

	type evidenceFile struct {
		path string
		mod  time.Time
	}
	type pair struct {
		blob *evidenceFile
		meta *evidenceFile
	}
	pairs := make(map[string]*pair, len(entries)/2)
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		hash, meta, ok := parseEvidenceFileName(entry.Name())
		if !ok {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return PruneResult{}, fmt.Errorf("%w: evidence prune stat %q: %v", ErrIO, entry.Name(), err)
		}
		p := pairs[hash]
		if p == nil {
			p = &pair{}
			pairs[hash] = p
		}
		f := &evidenceFile{path: filepath.Join(s.Dir, entry.Name()), mod: info.ModTime()}
		if meta {
			p.meta = f
		} else {
			p.blob = f
		}
	}

	hashes := make([]string, 0, len(pairs))
	for hash := range pairs {
		hashes = append(hashes, hash)
	}
	sort.Strings(hashes)

	var result PruneResult
	for _, hash := range hashes {
		p := pairs[hash]
		age := time.Time{}
		if p.blob != nil {
			age = p.blob.mod
		}
		if p.meta != nil && p.meta.mod.After(age) {
			age = p.meta.mod
		}
		if !age.Before(before) {
			continue
		}
		if p.blob != nil {
			if err := removeEvidenceFile(p.blob.path); err != nil {
				return result, err
			}
			result.Blobs++
		}
		if p.meta != nil {
			if err := removeEvidenceFile(p.meta.path); err != nil {
				return result, err
			}
			result.Metadata++
		}
	}
	metrics.Add("relando_agent_evidence_pruned_blobs_total", int64(result.Blobs))
	metrics.Add("relando_agent_evidence_pruned_metadata_total", int64(result.Metadata))
	return result, nil
}

// parseEvidenceFileName classifies a store file name. It accepts only the
// content-addressed grammar shared with Get: a valid hash plus .bin or .json.
func parseEvidenceFileName(name string) (hash string, meta bool, ok bool) {
	switch {
	case strings.HasSuffix(name, ".bin"):
		hash = strings.TrimSuffix(name, ".bin")
	case strings.HasSuffix(name, ".json"):
		hash = strings.TrimSuffix(name, ".json")
		meta = true
	default:
		return "", false, false
	}
	if !validEvidenceHash(hash) {
		return "", false, false
	}
	return hash, meta, true
}

func removeEvidenceFile(path string) error {
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("%w: evidence prune remove %q: %v", ErrIO, path, err)
	}
	return nil
}

// EmitEvidence stores a content-addressed evidence blob through the
// emit_evidence capability policy and records the reference for the caller.
func (b *Broker) EmitEvidence(kind string, data []byte) (EvidenceRef, error) {
	if !b.granted(packmanifest.CapEmitEvidence) {
		metrics.Inc("relando_agent_broker_denials_total")
		return EvidenceRef{}, fmt.Errorf("%w: emit_evidence not granted to pack %q by host profile", ErrDenied, b.packID())
	}
	metrics.Inc("relando_agent_evidence_emits_total")
	if len(data) > b.maxEvidenceBytes {
		return EvidenceRef{}, fmt.Errorf("%w: evidence %d bytes exceeds cap %d", ErrLimit, len(data), b.maxEvidenceBytes)
	}
	store := b.evidence
	if store == nil {
		store = NewEvidenceStore(DefaultEvidenceDir())
	}
	ref, err := store.Put(kind, data)
	if err != nil {
		return EvidenceRef{}, err
	}
	b.mu.Lock()
	b.evidenceRefs = append(b.evidenceRefs, ref)
	b.mu.Unlock()
	return ref, nil
}

// EvidenceUploader uploads one evidence blob and returns its URI. The Engine
// client satisfies it (UploadEvidence), so Task 8 can pass the Agent client
// directly to UploadEvidence.
type EvidenceUploader interface {
	UploadEvidence(ctx context.Context, data []byte) (string, error)
}

// UploadEvidence uploads every evidence blob captured by this invocation and
// returns the URIs in emission order. It is the OpsJob upload hook (ADR-0010
// §6.5).
func (b *Broker) UploadEvidence(ctx context.Context, uploader EvidenceUploader) ([]string, error) {
	if uploader == nil {
		return nil, fmt.Errorf("%w: nil evidence uploader", ErrInvalid)
	}
	store := b.evidence
	if store == nil {
		store = NewEvidenceStore(DefaultEvidenceDir())
	}
	b.mu.Lock()
	refs := append([]EvidenceRef(nil), b.evidenceRefs...)
	b.mu.Unlock()

	seen := make(map[string]struct{}, len(refs))
	uris := make([]string, 0, len(refs))
	for _, ref := range refs {
		if _, dup := seen[ref.Hash]; dup {
			continue
		}
		seen[ref.Hash] = struct{}{}
		data, err := store.Get(ref.Hash)
		if err != nil {
			return uris, err
		}
		uri, err := uploader.UploadEvidence(ctx, data)
		if err != nil {
			return uris, fmt.Errorf("%w: upload evidence %s: %v", ErrIO, ref.Hash, err)
		}
		uris = append(uris, uri)
	}
	return uris, nil
}

// EvidenceRefs returns the evidence records emitted by this invocation.
func (b *Broker) EvidenceRefs() []EvidenceRef {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]EvidenceRef(nil), b.evidenceRefs...)
}

// EvidenceHashes returns the emitted evidence hashes in stable (sorted)
// order, deduplicated by content hash.
func (b *Broker) EvidenceHashes() []string {
	refs := b.EvidenceRefs()
	out := make([]string, 0, len(refs))
	seen := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if _, dup := seen[ref.Hash]; dup {
			continue
		}
		seen[ref.Hash] = struct{}{}
		out = append(out, ref.Hash)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
