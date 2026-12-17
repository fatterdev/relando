package httpserver

// Control-plane parameter catalog revisions (C5/M2).
//
// A revision is an immutable, content-addressed catalog document. The read
// surface is metadata-only for the list and includes the canonical document for
// one digest; activation is an admin rollback affordance that audits
// {from,to}, invalidates the fleet snapshot (the serving catalog changed) and
// never edits a document.

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/store"
)

// catalogRevisionSummary is one revision's metadata. The canonical document is
// served only by the detail endpoint.
type catalogRevisionSummary struct {
	Digest           string    `json:"digest"`
	SchemaVersion    int       `json:"schemaVersion"`
	Source           string    `json:"source"`
	MigrationVersion string    `json:"migrationVersion,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
	CreatedBy        string    `json:"createdBy,omitempty"`
	IsActive         bool      `json:"isActive"`
}

func catalogRevisionSummaryFrom(rev store.CatalogRevision) catalogRevisionSummary {
	return catalogRevisionSummary{
		Digest:           rev.Digest,
		SchemaVersion:    rev.SchemaVersion,
		Source:           rev.Source,
		MigrationVersion: rev.MigrationVersion,
		CreatedAt:        rev.CreatedAt.UTC(),
		CreatedBy:        rev.CreatedBy,
		IsActive:         rev.IsActive,
	}
}

// listCatalogRevisions serves the revision metadata newest first.
func (s *Server) listCatalogRevisions(w http.ResponseWriter, r *http.Request) {
	revs, err := s.DB.ListCatalogRevisions(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := make([]catalogRevisionSummary, 0, len(revs))
	for _, rev := range revs {
		out = append(out, catalogRevisionSummaryFrom(rev))
	}
	writeJSON(w, http.StatusOK, out)
}

// getCatalogRevision serves one revision's metadata and its canonical document.
// An unknown digest is 404; a stored row whose bytes are not the canonical form
// of its digest is 422 (the row exists but is never served as vocabulary).
func (s *Server) getCatalogRevision(w http.ResponseWriter, r *http.Request) {
	digest := r.PathValue("digest")
	rev, found, err := s.DB.GetCatalogRevision(r.Context(), digest)
	if err != nil {
		if errors.Is(err, store.ErrCatalogRevisionInvalid) {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "catalog revision not found", http.StatusNotFound)
		return
	}
	// The envelope is encoded without HTML escaping so the `document` member is
	// byte-identical to the canonical document the digest covers: the M7
	// vocabulary fetch verifies those bytes, and an escaped `<`/`&` would break
	// the digest.
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		catalogRevisionSummary
		Document json.RawMessage `json:"document"`
	}{
		catalogRevisionSummary: catalogRevisionSummaryFrom(rev),
		Document:               json.RawMessage(rev.DocumentJSON),
	})
}

// activateCatalogRevision makes one retained revision the serving catalog. It
// is the admin rollback affordance: the audit records the previous and the new
// digest, the fleet snapshot is invalidated so every read path observes the new
// catalog on its next request, and no document is modified.
func (s *Server) activateCatalogRevision(w http.ResponseWriter, r *http.Request) {
	digest := r.PathValue("digest")
	ctx := r.Context()
	from := ""
	if active, found, err := s.DB.ActiveCatalogRevision(ctx); err != nil {
		// A corrupt active row is replaced by this activation; record that the
		// previous digest could not be read rather than failing the rollback.
		log.Printf("engine: activating catalog revision %s with an unreadable active row: %v", digest, err)
	} else if found {
		from = active.Digest
	}
	if err := s.DB.ActivateCatalogRevision(ctx, digest); err != nil {
		switch {
		case errors.Is(err, store.ErrCatalogRevisionNotFound):
			http.Error(w, err.Error(), http.StatusNotFound)
		case errors.Is(err, store.ErrCatalogRevisionInvalid):
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		default:
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
		return
	}
	s.invalidateFleetCache()
	actor := s.actorFromRequest(r, "")
	_ = s.DB.Audit(ctx, actor, "catalog.revision.activate", digest, map[string]any{
		"from": from,
		"to":   digest,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"digest": digest,
		"source": catalogSourceControlPlane,
	})
}
