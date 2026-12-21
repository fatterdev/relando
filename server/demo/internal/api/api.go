// Package api exposes the demo service's internal cycle API (for the Cloudflare
// Worker) and a small dev API the local UI can call directly.
package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/fatterdev/relando/server/demo/internal/engine"
	"github.com/fatterdev/relando/server/demo/internal/scenario"
)

// Server is the demo HTTP surface.
type Server struct {
	Service *scenario.Service
	Secret  string
	Dev     bool
	Origins []string
}

// Handler returns the demo mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("POST /cycle/start", s.requireSecret(s.start))
	mux.HandleFunc("GET /cycle/{id}/state", s.requireSecret(s.state))
	mux.HandleFunc("GET /cycle/{id}/hosts/{hostId}", s.requireSecret(s.host))
	mux.HandleFunc("POST /cycle/{id}/confirm", s.requireSecret(s.confirm))
	mux.HandleFunc("POST /cycle/{id}/reset", s.requireSecret(s.reset))
	mux.HandleFunc("POST /cycle/{id}/stop", s.requireSecret(s.stop))

	if s.Dev {
		mux.HandleFunc("POST /v1/session", s.devSession)
		mux.HandleFunc("GET /v1/session/status", s.devStatus)
		mux.HandleFunc("GET /v1/state", s.devState)
		mux.HandleFunc("GET /v1/hosts/{hostId}", s.devHost)
		mux.HandleFunc("POST /v1/confirm", s.devConfirm)
		mux.HandleFunc("POST /v1/reset", s.devReset)
		mux.HandleFunc("POST /v1/end", s.devEnd)
		mux.HandleFunc("GET /v1/health", s.health)
	}
	return s.cors(mux)
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.originAllowed(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Demo-Client")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) originAllowed(origin string) bool {
	for _, allowed := range s.Origins {
		if strings.EqualFold(strings.TrimRight(allowed, "/"), strings.TrimRight(origin, "/")) {
			return true
		}
	}
	return false
}

func (s *Server) requireSecret(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.Secret != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got != s.Secret {
				writeErr(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Service.Health(r.Context()))
}

func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	out, err := s.Service.Start(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) current(w http.ResponseWriter, r *http.Request) *scenario.Cycle {
	cycle := s.Service.CurrentCycle()
	if cycle == nil {
		writeErr(w, http.StatusNotFound, "no active cycle")
		return nil
	}
	if id := r.PathValue("id"); id != "" && id != cycle.ID {
		writeErr(w, http.StatusNotFound, "cycle not found")
		return nil
	}
	return cycle
}

func (s *Server) state(w http.ResponseWriter, r *http.Request) {
	if s.current(w, r) == nil {
		return
	}
	out, err := s.Service.State(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) host(w http.ResponseWriter, r *http.Request) {
	if s.current(w, r) == nil {
		return
	}
	out, err := s.Service.HostDetail(r.Context(), r.PathValue("hostId"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) confirm(w http.ResponseWriter, r *http.Request) {
	if s.current(w, r) == nil {
		return
	}
	var req engine.BatchConfirmRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.Service.Confirm(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) reset(w http.ResponseWriter, r *http.Request) {
	if s.current(w, r) == nil {
		return
	}
	out, err := s.Service.Reset(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) stop(w http.ResponseWriter, r *http.Request) {
	if s.current(w, r) == nil {
		return
	}
	s.Service.Stop(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// --- dev API (local UI only) ---

func (s *Server) devSession(w http.ResponseWriter, r *http.Request) {
	if s.Service.CurrentCycle() == nil {
		if _, err := s.Service.Start(r.Context()); err != nil {
			writeErr(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":     "ready",
		"expiresAt": time.Now().UTC().Add(10 * time.Minute),
		"dev":       true,
	})
}

func (s *Server) devStatus(w http.ResponseWriter, r *http.Request) {
	health := s.Service.Health(r.Context())
	state := "free"
	if s.Service.CurrentCycle() != nil {
		state = "ready"
	}
	if !health.Ready {
		state = "starting"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"state":     state,
		"expiresAt": time.Now().UTC().Add(10 * time.Minute),
		"health":    health,
	})
}

func (s *Server) devState(w http.ResponseWriter, r *http.Request) {
	out, err := s.Service.State(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) devHost(w http.ResponseWriter, r *http.Request) {
	out, err := s.Service.HostDetail(r.Context(), r.PathValue("hostId"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) devConfirm(w http.ResponseWriter, r *http.Request) {
	var req engine.BatchConfirmRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := s.Service.Confirm(r.Context(), req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) devReset(w http.ResponseWriter, r *http.Request) {
	out, err := s.Service.Reset(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) devEnd(w http.ResponseWriter, r *http.Request) {
	s.Service.Stop(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// Addr resolves the listen address (Render's PORT or DEMO_ADDR).
func Addr(addr, port string) string {
	if strings.TrimSpace(addr) != "" {
		return addr
	}
	if strings.TrimSpace(port) != "" {
		return ":" + strings.TrimSpace(port)
	}
	return ":8090"
}
