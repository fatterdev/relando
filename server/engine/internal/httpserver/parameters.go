package httpserver

import (
	"net/http"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// parametersResponse is the read-only catalog surface for Portal authoring and
// coverage (C1). It serves the active control-plane revision when one exists,
// otherwise the embedded floor (I4).
//
// vocabularyVersion stays the floor identity (informational, pre-v3
// compatibility reference); revision/source/floorVersion are additive (C5/M2).
type parametersResponse struct {
	SchemaVersion     int                      `json:"schemaVersion"`
	VocabularyVersion string                   `json:"vocabularyVersion"`
	Revision          string                   `json:"revision"`
	Source            string                   `json:"source"`
	FloorVersion      string                   `json:"floorVersion"`
	Parameters        []paramcatalog.Parameter `json:"parameters"`
	LegacyDims        []string                 `json:"legacyDims"`
	LegacyAliases     []string                 `json:"legacyAliases,omitempty"`
}

// vocabularyBlock is the additive /due serving-revision identity (C5 M6). It is
// informational: the probe plan's vocabularyVersion stays the floor
// compatibility identity, and each probe request pins its contractDigest.
// Revision and Digest are the same content digest in v1.
type vocabularyBlock struct {
	Revision     string `json:"revision"`
	Digest       string `json:"digest"`
	Source       string `json:"source"`
	FloorVersion string `json:"floorVersion"`
}

func (s *Server) listParameters(w http.ResponseWriter, r *http.Request) {
	snap, err := s.servingSnapshot(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	revision, source := snap.catalogIdentity()
	writeJSON(w, http.StatusOK, parametersResponse{
		SchemaVersion:     catalog.SchemaVersion,
		VocabularyVersion: matcher.VocabularyVersion,
		Revision:          revision,
		Source:            source,
		FloorVersion:      matcher.VocabularyVersion,
		Parameters:        catalog.Parameters,
		LegacyDims:        catalog.LegacyDims,
		LegacyAliases:     catalog.LegacyAliases,
	})
}
