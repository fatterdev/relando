package httpserver

// C5b/M7 signed vocabulary supplement.
//
// The Engine serves the canonical control-plane revision document plus a
// detached Ed25519 signature over the domain-separated vocabulary digest
// (relando.vocabulary/v1). Any retained revision is served, not only the active
// one, so a plan/lock built on revision R still resolves after R+1 is active.
// The trust store is the existing pack trust path; there is no second key list.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

const (
	envVocabularySigningKey = "ENGINE_VOCABULARY_SIGNING_KEY"
	envVocabularyKeyID      = "ENGINE_VOCABULARY_SIGNING_KEY_ID"
)

type vocabularySigner struct {
	once sync.Once
	priv ed25519.PrivateKey
	err  error
}

// sign returns the deterministic detached signature for digest. A missing or
// malformed key is an explicit 503, never an unsigned document.
func (s *Server) signVocabulary(digest string) (packsig.Signature, error) {
	s.vocabSigner.once.Do(func() {
		raw := strings.TrimSpace(os.Getenv(envVocabularySigningKey))
		if raw == "" {
			s.vocabSigner.err = fmt.Errorf("vocabulary signing is not configured (%s is unset)", envVocabularySigningKey)
			return
		}
		priv, err := packsig.ParsePrivateKey(raw)
		if err != nil {
			s.vocabSigner.err = err
			return
		}
		s.vocabSigner.priv = priv
	})
	if s.vocabSigner.err != nil {
		return packsig.Signature{}, s.vocabSigner.err
	}
	keyID := strings.TrimSpace(os.Getenv(envVocabularyKeyID))
	return packsig.SignVocabulary(s.vocabSigner.priv, keyID, digest), nil
}

func (s *Server) getVocabularyByDigest(w http.ResponseWriter, r *http.Request) {
	digest := strings.ToLower(strings.TrimSpace(r.PathValue("digest")))
	if digest == "" {
		http.Error(w, "digest required", http.StatusBadRequest)
		return
	}
	rev, found, err := s.DB.GetCatalogRevision(r.Context(), digest)
	if err != nil {
		if errors.Is(err, store.ErrCatalogRevisionInvalid) {
			http.Error(w, "catalog revision is not the canonical form of its digest (fail-closed)", http.StatusUnprocessableEntity)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "vocabulary revision not found", http.StatusNotFound)
		return
	}
	s.writeVocabularyDocument(w, r, rev)
}

func (s *Server) getActiveVocabulary(w http.ResponseWriter, r *http.Request) {
	rev, found, err := s.DB.ActiveCatalogRevision(r.Context())
	if err != nil {
		if errors.Is(err, store.ErrCatalogRevisionInvalid) {
			http.Error(w, "active catalog revision is not canonical (fail-closed)", http.StatusUnprocessableEntity)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		// Diagnostics still work without a control-plane row: serve the floor.
		catalog, err := paramcatalog.Load()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		canonical, err := paramcatalog.Canonical(catalog)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		digest, err := paramcatalog.Digest(catalog)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		rev = store.CatalogRevision{
			Digest: digest, SchemaVersion: catalog.SchemaVersion,
			DocumentJSON: canonical, Source: "floor", IsActive: true,
		}
	}
	s.writeVocabularyDocument(w, r, rev)
}

func (s *Server) writeVocabularyDocument(w http.ResponseWriter, r *http.Request, rev store.CatalogRevision) {
	sig, err := s.signVocabulary(rev.Digest)
	if err != nil {
		http.Error(w, "vocabulary signing unavailable: "+err.Error(), http.StatusServiceUnavailable)
		return
	}
	// Re-validate the stored bytes at serve time: a row that stopped being the
	// canonical form of its digest is never distributed (whole-document reject).
	catalog, err := paramcatalog.Parse(rev.DocumentJSON)
	if err != nil {
		http.Error(w, "stored vocabulary is invalid (fail-closed)", http.StatusUnprocessableEntity)
		return
	}
	canonical, err := paramcatalog.Canonical(catalog)
	if err != nil || string(canonical) != string(rev.DocumentJSON) {
		http.Error(w, "stored vocabulary is not canonical (fail-closed)", http.StatusUnprocessableEntity)
		return
	}
	if got, _ := paramcatalog.Digest(catalog); got != rev.Digest {
		http.Error(w, "stored vocabulary digest mismatch (fail-closed)", http.StatusUnprocessableEntity)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"digest":        rev.Digest,
		"schemaVersion": rev.SchemaVersion,
		"document":      json.RawMessage(rev.DocumentJSON),
		"signature":     sig,
		"signingKeyId":  sig.KeyID,
		"source":        rev.Source,
		"active":        rev.IsActive,
	})
}
