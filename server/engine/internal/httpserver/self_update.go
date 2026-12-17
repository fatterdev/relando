package httpserver

// O6 self-update control surface. The Agent applies the update through a normal
// OpsJob with executorRef exec.self_update; the Engine only records the request
// and exposes the status/evidence. It never runs a shell or an unsigned binary.

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/fatterdev/relando/server/engine/internal/store"
)

const selfUpdateExecutorID = "exec.self_update"

type selfUpdateRequest struct {
	EntryID     string          `json:"entryId"`
	Rev         int             `json:"rev"`
	ContentHash string          `json:"contentHash"`
	Signature   json.RawMessage `json:"signature"`
	FromVersion string          `json:"fromVersion"`
	ToVersion   string          `json:"toVersion"`
	TargetPath  string          `json:"targetPath"`
	HealthURL   string          `json:"healthUrl"`
}

func (s *Server) postSelfUpdate(w http.ResponseWriter, r *http.Request) {
	hostID := strings.TrimSpace(r.PathValue("hostId"))
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	var body selfUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	hash := strings.ToLower(strings.TrimSpace(body.ContentHash))
	if hash == "" {
		http.Error(w, "contentHash is required (fail-closed)", http.StatusBadRequest)
		return
	}
	if len(body.Signature) == 0 || string(body.Signature) == "null" {
		http.Error(w, "a detached signature is required (fail-closed)", http.StatusBadRequest)
		return
	}
	if err := s.verifyBlobExists(r.Context(), hash); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	params, _ := json.Marshal(map[string]any{
		"entryId":     body.EntryID,
		"rev":         body.Rev,
		"contentHash": hash,
		"signature":   json.RawMessage(body.Signature),
		"fromVersion": body.FromVersion,
		"toVersion":   body.ToVersion,
		"targetPath":  body.TargetPath,
		"healthURL":   body.HealthURL,
	})
	actor := s.actorFromRequest(r, "")
	ref := store.ExecutorRef{ID: selfUpdateExecutorID, Rev: 1}
	opsID, err := s.DB.CreateOps(r.Context(), store.OpsCreate{
		HostID: hostID, ExecutorRef: &ref, RequestedBy: actor,
		ArchiveHash: hash, ParamsDoc: params,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.DB.Audit(r.Context(), actor, "self-update.create", opsID.String(), map[string]any{
		"hostId": hostID, "entryId": body.EntryID, "rev": body.Rev,
		"contentHash": hash, "toVersion": body.ToVersion,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"opsId": opsID, "phase": "staged"})
}

func (s *Server) getSelfUpdate(w http.ResponseWriter, r *http.Request) {
	hostID := strings.TrimSpace(r.PathValue("hostId"))
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	doc, found, err := s.DB.GetLatestSelfUpdate(r.Context(), hostID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.Error(w, "no self-update recorded for this host", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, doc)
}
