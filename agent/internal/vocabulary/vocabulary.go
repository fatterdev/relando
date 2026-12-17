// Package vocabulary implements the C5b/M7 signed runtime vocabulary
// supplement.
//
// The Agent fetches the Engine's canonical catalog revision by digest, verifies
// the detached Ed25519 signature with the existing pack trust store, checks the
// digest and parses/validates the whole document, then caches it in SQLite.
// Evaluation uses floor ∪ verified supplements; a rejected document is rejected
// whole and the last known good revision stays. Fetching is lazy, has a short
// deadline and backoff, and never blocks the tick.
package vocabulary

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/agent/internal/store"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// Document is the wire shape of GET /vocabulary/{digest} and the offline import
// file. Document is the canonical revision JSON; Signature is detached.
type Document struct {
	Digest        string            `json:"digest"`
	SchemaVersion int               `json:"schemaVersion,omitempty"`
	Document      json.RawMessage   `json:"document"`
	Signature     packsig.Signature `json:"signature"`
	SigningKeyID  string            `json:"signingKeyId,omitempty"`
	Source        string            `json:"source,omitempty"`
	Active        bool              `json:"active,omitempty"`
}

// Fetcher retrieves a signed document from the Engine.
type Fetcher interface {
	FetchVocabulary(ctx context.Context, digest string) (Document, error)
}

// Manager owns the verified supplement set and the derived matcher vocabulary.
type Manager struct {
	store *store.Store
	trust packsig.TrustStore
	fetch Fetcher

	mu           sync.RWMutex
	revisions    []*paramcatalog.Catalog
	digests      []string
	sources      []string
	current      *paramcatalog.Catalog
	vocab        *matcher.Vocabulary
	digest       string
	source       string
	backoffUntil time.Time

	trigger chan string
	stop    chan struct{}
	wg      sync.WaitGroup
	now     func() time.Time
}

// New builds a manager, loads and verifies the SQLite cache, and returns it.
// The trust store must be the existing AGENT_PACK_TRUST (no second store).
func New(st *store.Store, trust packsig.TrustStore, fetch Fetcher) *Manager {
	m := &Manager{
		store:   st,
		trust:   trust,
		fetch:   fetch,
		trigger: make(chan string, 8),
		stop:    make(chan struct{}),
		now:     time.Now,
	}
	m.loadCached()
	return m
}

// Start launches the lazy fetch goroutine.
func (m *Manager) Start(ctx context.Context) {
	if m == nil {
		return
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.run(ctx)
	}()
}

// Stop cancels and waits for the fetch goroutine.
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	select {
	case <-m.stop:
	default:
		close(m.stop)
	}
	m.wg.Wait()
}

// Trigger requests a digest in the background. It never blocks the tick. The
// embedded floor is already known, so it is never fetched.
func (m *Manager) Trigger(digest string) {
	if m == nil || digest == "" || digest == paramcatalog.EmbeddedVersion() {
		return
	}
	m.mu.RLock()
	known := digest == m.digest
	backoff := m.now().Before(m.backoffUntil)
	m.mu.RUnlock()
	if known || backoff {
		return
	}
	select {
	case m.trigger <- digest:
	default:
	}
}

// Catalog returns floor ∪ verified supplements. It never returns nil.
func (m *Manager) Catalog() *paramcatalog.Catalog {
	if m != nil {
		m.mu.RLock()
		if m.current != nil {
			c := m.current
			m.mu.RUnlock()
			return c
		}
		m.mu.RUnlock()
	}
	catalog, err := paramcatalog.Load()
	if err != nil {
		// The embedded floor is compile-time data; a failure is a broken build.
		panic("vocabulary: embedded floor is invalid: " + err.Error())
	}
	return catalog
}

// Vocabulary returns the matcher vocabulary for the merged catalog.
func (m *Manager) Vocabulary() *matcher.Vocabulary {
	if m != nil {
		m.mu.RLock()
		if m.vocab != nil {
			v := m.vocab
			m.mu.RUnlock()
			return v
		}
		m.mu.RUnlock()
	}
	return matcher.DefaultVocabulary()
}

// Current returns the newest verified digest and its source (floor|fetch|import).
func (m *Manager) Current() (digest, source string) {
	if m == nil {
		return paramcatalog.EmbeddedVersion(), "floor"
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.digest == "" {
		return paramcatalog.EmbeddedVersion(), "floor"
	}
	return m.digest, m.source
}

// Import verifies and stores an offline document. It is the same format as the
// Engine export, so the air-gapped path has no second format.
func (m *Manager) Import(ctx context.Context, data []byte) (string, error) {
	if m == nil {
		return "", fmt.Errorf("vocabulary: nil manager")
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", fmt.Errorf("vocabulary import: %w", err)
	}
	catalog, err := m.verify(doc)
	if err != nil {
		return "", err
	}
	if err := m.persist(ctx, doc, "import"); err != nil {
		return "", err
	}
	m.add(catalog, doc.Digest, "import")
	metrics.IncLabeled("relando_agent_vocabulary_fetch_total", "import")
	return doc.Digest, nil
}

// ImportFile imports a signed document from a local file.
func (m *Manager) ImportFile(ctx context.Context, path string) (string, error) {
	data, err := osReadFile(path)
	if err != nil {
		return "", fmt.Errorf("vocabulary import: %w", err)
	}
	return m.Import(ctx, data)
}

func (m *Manager) run(ctx context.Context) {
	for {
		select {
		case <-m.stop:
			return
		case <-ctx.Done():
			return
		case digest := <-m.trigger:
			m.fetchOnce(ctx, digest)
		}
	}
}

func (m *Manager) fetchOnce(parent context.Context, digest string) {
	if m.fetch == nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	doc, err := m.fetch.FetchVocabulary(ctx, digest)
	if err != nil {
		metrics.IncLabeled("relando_agent_vocabulary_fetch_total", "error")
		m.setBackoff()
		log.Printf("vocabulary fetch %s: %v", digest, err)
		return
	}
	if doc.Digest != digest {
		metrics.IncLabeled("relando_agent_vocabulary_fetch_total", "digest-mismatch")
		m.setBackoff()
		log.Printf("vocabulary fetch: requested %s got %s (fail-closed)", digest, doc.Digest)
		return
	}
	catalog, err := m.verify(doc)
	if err != nil {
		metrics.IncLabeled("relando_agent_vocabulary_fetch_total", "rejected")
		m.setBackoff()
		log.Printf("vocabulary fetch %s rejected: %v", digest, err)
		return
	}
	if err := m.persist(parent, doc, "fetch"); err != nil {
		metrics.IncLabeled("relando_agent_vocabulary_fetch_total", "cache-error")
		log.Printf("vocabulary cache %s: %v", digest, err)
		return
	}
	m.add(catalog, doc.Digest, "fetch")
	metrics.IncLabeled("relando_agent_vocabulary_fetch_total", "ok")
	log.Printf("vocabulary verified revision=%s source=fetch", doc.Digest)
}

func (m *Manager) setBackoff() {
	m.mu.Lock()
	m.backoffUntil = m.now().Add(30 * time.Second)
	m.mu.Unlock()
}

func (m *Manager) verify(doc Document) (*paramcatalog.Catalog, error) {
	if doc.Digest == "" || len(doc.Document) == 0 {
		return nil, fmt.Errorf("vocabulary: digest and document are required (fail-closed)")
	}
	if len(m.trust) == 0 {
		return nil, fmt.Errorf("vocabulary: no AGENT_PACK_TRUST (fail-closed)")
	}
	if err := m.trust.VerifyVocabulary(doc.Digest, doc.Signature); err != nil {
		return nil, fmt.Errorf("vocabulary signature: %w", err)
	}
	catalog, err := paramcatalog.Parse(doc.Document)
	if err != nil {
		return nil, fmt.Errorf("vocabulary document: %w", err)
	}
	canonical, err := paramcatalog.Canonical(catalog)
	if err != nil {
		return nil, fmt.Errorf("vocabulary canonical: %w", err)
	}
	if !bytes.Equal(canonical, doc.Document) {
		return nil, fmt.Errorf("vocabulary document is not canonical (fail-closed)")
	}
	digest, err := paramcatalog.Digest(catalog)
	if err != nil {
		return nil, fmt.Errorf("vocabulary digest: %w", err)
	}
	if digest != doc.Digest {
		return nil, fmt.Errorf("vocabulary digest %s does not match document %s (fail-closed)", doc.Digest, digest)
	}
	return catalog, nil
}

func (m *Manager) persist(ctx context.Context, doc Document, source string) error {
	if m.store == nil {
		return nil
	}
	sig, err := json.Marshal(doc.Signature)
	if err != nil {
		return err
	}
	return m.store.UpsertVocabularyRevision(ctx, store.VocabularyRevision{
		Digest:        doc.Digest,
		DocumentJSON:  string(doc.Document),
		SignatureJSON: string(sig),
		SigningKeyID:  doc.Signature.KeyID,
		VerifiedAt:    m.now().UTC().Format(time.RFC3339Nano),
		Source:        source,
	})
}

func (m *Manager) loadCached() {
	if m.store == nil {
		m.rebuild()
		return
	}
	rows, err := m.store.ListVocabularyRevisions(context.Background(), 3)
	if err != nil {
		log.Printf("vocabulary cache read: %v", err)
		m.rebuild()
		return
	}
	for _, row := range rows {
		doc := Document{
			Digest:    row.Digest,
			Document:  json.RawMessage(row.DocumentJSON),
			Signature: packsig.Signature{},
			Source:    row.Source,
		}
		if err := json.Unmarshal([]byte(row.SignatureJSON), &doc.Signature); err != nil {
			_ = m.store.DeleteVocabularyRevision(context.Background(), row.Digest)
			continue
		}
		catalog, err := m.verify(doc)
		if err != nil {
			log.Printf("vocabulary cache %s rejected: %v", row.Digest, err)
			_ = m.store.DeleteVocabularyRevision(context.Background(), row.Digest)
			continue
		}
		m.revisions = append(m.revisions, catalog)
		m.digests = append(m.digests, row.Digest)
		source := row.Source
		if source == "" {
			source = "fetch"
		}
		m.sources = append(m.sources, source)
	}
	m.rebuild()
}

func (m *Manager) add(catalog *paramcatalog.Catalog, digest, source string) {
	m.mu.Lock()
	for i, existing := range m.digests {
		if existing == digest {
			m.revisions[i] = catalog
			m.sources[i] = source
			m.mu.Unlock()
			m.rebuild()
			return
		}
	}
	m.revisions = append([]*paramcatalog.Catalog{catalog}, m.revisions...)
	m.digests = append([]string{digest}, m.digests...)
	m.sources = append([]string{source}, m.sources...)
	if len(m.revisions) > 3 {
		m.revisions = m.revisions[:3]
		m.digests = m.digests[:3]
		m.sources = m.sources[:3]
	}
	m.mu.Unlock()
	m.rebuild()
}

func (m *Manager) rebuild() {
	m.mu.Lock()
	defer m.mu.Unlock()
	floor, err := paramcatalog.Load()
	if err != nil {
		return
	}
	merged, err := mergeCatalogs(floor, m.revisions)
	if err != nil {
		log.Printf("vocabulary merge rejected: %v", err)
		merged = floor
	}
	version := paramcatalog.EmbeddedVersion()
	source := "floor"
	digest := ""
	if len(m.digests) > 0 {
		version = m.digests[0]
		digest = m.digests[0]
		source = m.sources[0]
	}
	vocab, err := matcher.NewVocabulary(version, merged.Dims(), merged.Aliases())
	if err != nil {
		log.Printf("vocabulary build rejected: %v", err)
		vocab = matcher.DefaultVocabulary()
		merged = floor
		source = "floor"
		digest = ""
	}
	m.current = merged
	m.vocab = vocab
	m.digest = digest
	m.source = source
	metrics.SetGauge("relando_agent_vocabulary_revision", 1)
	metrics.SetLabel("vocabulary_revision", version)
	metrics.SetLabel("vocabulary_source", source)
}

// mergeCatalogs unions the embedded floor and verified supplements. A
// supplement wins on the same (id, schemaVersion); an alias conflict is
// rejected whole (never a partial merge).
func mergeCatalogs(floor *paramcatalog.Catalog, supplements []*paramcatalog.Catalog) (*paramcatalog.Catalog, error) {
	type key struct {
		id      string
		version int
	}
	params := map[key]paramcatalog.Parameter{}
	for _, p := range floor.Parameters {
		params[key{p.ID, p.SchemaVersion}] = p
	}
	dims := map[string]struct{}{}
	for _, d := range floor.LegacyDims {
		dims[d] = struct{}{}
	}
	aliases := map[string]string{}
	for from, to := range floor.Aliases() {
		aliases[from] = to
	}
	for _, supplement := range supplements {
		for _, p := range supplement.Parameters {
			params[key{p.ID, p.SchemaVersion}] = p
		}
		for _, d := range supplement.LegacyDims {
			dims[d] = struct{}{}
		}
		for from, to := range supplement.Aliases() {
			if existing, ok := aliases[from]; ok && existing != to {
				return nil, fmt.Errorf("alias %q maps to both %q and %q (fail-closed)", from, existing, to)
			}
			aliases[from] = to
		}
	}
	paramList := make([]paramcatalog.Parameter, 0, len(params))
	for _, p := range params {
		paramList = append(paramList, p)
	}
	sort.Slice(paramList, func(i, j int) bool {
		if paramList[i].ID != paramList[j].ID {
			return paramList[i].ID < paramList[j].ID
		}
		return paramList[i].SchemaVersion < paramList[j].SchemaVersion
	})
	dimList := make([]string, 0, len(dims))
	for d := range dims {
		dimList = append(dimList, d)
	}
	sort.Strings(dimList)
	aliasList := make([]paramcatalog.Alias, 0, len(aliases))
	for from, to := range aliases {
		aliasList = append(aliasList, paramcatalog.Alias{From: from, To: to, Lifecycle: "active"})
	}
	sort.Slice(aliasList, func(i, j int) bool { return aliasList[i].From < aliasList[j].From })
	doc := map[string]any{
		"schemaVersion": floor.SchemaVersion,
		"parameters":    paramList,
		"legacyDims":    dimList,
		"aliases":       aliasList,
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return paramcatalog.Parse(raw)
}

// osReadFile is a tiny seam so tests can avoid a real file.
var osReadFile = func(path string) ([]byte, error) {
	return os.ReadFile(path)
}
