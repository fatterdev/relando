package httpserver

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/auth"
	"github.com/fatterdev/relando/server/engine/internal/blob"
	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/fatterdev/relando/server/engine/internal/policy"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

type ctxKeyIdentity struct{}

func identityFromContext(ctx context.Context) auth.Identity {
	if id, ok := ctx.Value(ctxKeyIdentity{}).(auth.Identity); ok {
		return id
	}
	return auth.Identity{}
}

type Server struct {
	DB           *store.DB
	Blob         *blob.Store
	Key          string
	Auth         *auth.Verifier
	OIDC         *auth.OIDCClient
	TicketSecret []byte
	// StaleAfter is the report-age threshold after which a FleetView row is
	// flagged stale (diagnostic signal, orthogonal to the §3.6 state).
	StaleAfter time.Duration
	// JobStuckAfter is the age threshold after which the oldest non-terminal
	// InstallJob flags the row as stuck ("dispatched but never completed").
	JobStuckAfter time.Duration
	// ProgressStuckAfter flags a non-terminal job whose last step progress is
	// older than this (O5 §8.4). No progress ever reported falls back to the
	// job updatedAt baseline.
	ProgressStuckAfter time.Duration
	// ActionStuckAfter flags an open operator intent older than this with no
	// ack (O1 §4.4, default 30m).
	ActionStuckAfter time.Duration
	// ActionAckStuckAfter flags an acknowledged operator intent older than
	// this with no completion (O1 §4.4, default 24h).
	ActionAckStuckAfter time.Duration
	// OperatorActions enables O1 intent writes/completion (kill switch
	// ENGINE_OPERATOR_ACTIONS=0; reads stay available). Default on.
	OperatorActions bool
	// PacingDisabled disables O4 pacing/backoff admission only (kill switch
	// ENGINE_PACING=0; canary/fleetCap and start/retry recording stay on).
	// Default false (pacing enabled).
	PacingDisabled bool
	// HealthTouchInterval bounds the /due lastDueAt write (O5 §8.1, default 60s).
	HealthTouchInterval time.Duration
	// SessionTTL is the Portal session lifetime (sliding).
	SessionTTL time.Duration
	// SessionCookieSecure sets the Secure flag on session/CSRF cookies.
	SessionCookieSecure bool
	// PublicURL is the browser-facing Engine/Portal base URL (optional).
	PublicURL string
	// Metrics is the lab observability registry exposed at GET /metrics.
	Metrics *Metrics
	// MetricsPublic exposes /metrics without authentication (lab only).
	MetricsPublic bool

	mux            *http.ServeMux
	ticketInitOnce sync.Once
	fallbackSecret []byte
	// fleetCache is the lazily initialised fleet snapshot cache (C6b).
	fleetCache fleetCache
	// catalogFloorLog suppresses repeated "serving the embedded floor" logs:
	// the fallback is evaluated on every fleet-snapshot rebuild, so a database
	// without the catalog revision table would otherwise log once per second
	// per filter slot. Only the first fallback (and its reason) is logged.
	catalogFloorLog sync.Once
	// collectionLog suppresses repeated collection-transition failure logs per
	// host (the metric still counts every failure).
	collectionLog collectionTransitionLog
	// projectionLog suppresses repeated host-projection failure logs per host
	// (the metric still counts every failure).
	projectionLog collectionTransitionLog
	// notificationLog suppresses repeated notification-generation failure logs
	// per host (the metric still counts every failure).
	notificationLog collectionTransitionLog
	// O5 health/progress rate limiters and the /due touch throttle.
	healthLimiter   *rateLimiter
	progressLimiter *rateLimiter
	dueTouchMu      sync.Mutex
	dueTouch        map[string]time.Time
	// vocabSigner caches the C5b vocabulary signing key.
	vocabSigner vocabularySigner
}

func New(db *store.DB, b *blob.Store) *Server {
	var ticketSecret []byte
	if raw := os.Getenv("ENGINE_TICKET_SECRET"); raw != "" {
		sum := sha256.Sum256([]byte(raw))
		ticketSecret = sum[:]
	} else {
		ticketSecret = make([]byte, 32)
		_, _ = rand.Read(ticketSecret)
	}
	apiKey := envAllowEmpty("ENGINE_API_KEY", "dev-key")
	clientID := env("ENGINE_OIDC_CLIENT_ID", "")
	audience := env("ENGINE_OIDC_AUDIENCE", "")
	authOpts := []auth.Option{
		auth.WithJWKSURL(env("ENGINE_OIDC_JWKS_URL", "")),
		auth.WithClientID(clientID),
	}
	if db != nil {
		authOpts = append(authOpts, auth.WithHostKeys(db))
	}
	s := &Server{
		DB:           db,
		Blob:         b,
		Key:          apiKey,
		TicketSecret: ticketSecret,
		Auth: auth.New(
			apiKey,
			env("ENGINE_OIDC_ISSUER", ""),
			audience,
			authOpts...,
		),
		StaleAfter:          durFromEnv("ENGINE_STALE_AFTER_S", 48*time.Hour),
		JobStuckAfter:       durFromEnv("ENGINE_JOB_STUCK_AFTER_S", 7*24*time.Hour),
		ProgressStuckAfter:  durFromEnv("ENGINE_JOB_PROGRESS_STUCK_AFTER_S", 15*time.Minute),
		ActionStuckAfter:    durFromEnv("ENGINE_ACTION_STUCK_AFTER_S", 30*time.Minute),
		ActionAckStuckAfter: durFromEnv("ENGINE_ACTION_ACK_STUCK_AFTER_S", 24*time.Hour),
		OperatorActions:     envBool("ENGINE_OPERATOR_ACTIONS", true),
		PacingDisabled:      !envBool("ENGINE_PACING", true),
		HealthTouchInterval: durFromEnv("ENGINE_HEALTH_TOUCH_INTERVAL_S", time.Minute),
		SessionTTL:          durFromEnv("ENGINE_SESSION_TTL_S", 8*time.Hour),
		SessionCookieSecure: envBool("ENGINE_SESSION_COOKIE_SECURE", false),
		PublicURL:           strings.TrimRight(env("ENGINE_PUBLIC_URL", ""), "/"),
		Metrics:             NewMetrics(),
		MetricsPublic:       envBool("ENGINE_METRICS_PUBLIC", false),
		mux:                 http.NewServeMux(),
	}
	s.OIDC = auth.NewOIDCClient(auth.OIDCConfig{
		Issuer:       env("ENGINE_OIDC_ISSUER", ""),
		ClientID:     clientID,
		ClientSecret: env("ENGINE_OIDC_CLIENT_SECRET", ""),
		RedirectURL:  env("ENGINE_OIDC_REDIRECT_URL", ""),
		Scopes:       env("ENGINE_OIDC_SCOPES", ""),
		DiscoveryURL: env("ENGINE_OIDC_DISCOVERY_URL", ""),
		AuthURL:      env("ENGINE_OIDC_AUTH_URL", ""),
		TokenURL:     env("ENGINE_OIDC_TOKEN_URL", ""),
		JWKSURL:      env("ENGINE_OIDC_JWKS_URL", ""),
	}, s.Auth)
	s.routes()
	return s
}

func envBool(k string, d bool) bool {
	raw := strings.TrimSpace(os.Getenv(k))
	if raw == "" {
		return d
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return d
	}
	return b
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// envAllowEmpty distinguishes unset (default) from explicitly empty (disabled).
func envAllowEmpty(k, d string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return d
}

// durFromEnv reads a duration threshold in seconds from the environment.
// Unset, zero, negative or unparsable values fall back to the default.
func durFromEnv(key string, d time.Duration) time.Duration {
	raw := os.Getenv(key)
	if raw == "" {
		return d
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return d
	}
	return time.Duration(n) * time.Second
}

func (s *Server) Handler() http.Handler {
	return s.metricsMiddleware(s.authorize(s.mux))
}

// metricsMiddleware records one request counter per method/status. It keeps
// the response writer's Flush/Unwrap behavior so SSE and http.ResponseController
// continue to work.
func (s *Server) metricsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if s.Metrics != nil {
			s.Metrics.IncLabel("relando_engine_http_requests_total", map[string]string{
				"method": r.Method,
				"status": strconv.Itoa(rec.status),
			})
		}
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// authorize authenticates every non-healthz request (Bearer, Portal session
// cookie, or the SSE ticket fallback), applies optional lab-role narrowing
// (only when ENGINE_OIDC_ISSUER is empty), enforces CSRF on unsafe session
// requests, and applies the endpoint/role matrix.
func (s *Server) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || s.isPublicAuthPath(r) ||
			(r.URL.Path == "/metrics" && s.MetricsPublic) {
			next.ServeHTTP(w, r)
			return
		}
		id, sess, err := s.authenticateRequest(r)
		if err != nil {
			if s.Metrics != nil {
				s.Metrics.Inc("relando_engine_auth_failures_total")
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		id = auth.ApplyLabRoleOverride(id, s.Auth.OIDCEnabled(), r.Header.Get("X-Relando-Lab-Role"))
		if sess != nil && isUnsafeMethod(r.Method) {
			got := strings.TrimSpace(r.Header.Get("X-Relando-CSRF"))
			if got == "" || subtle.ConstantTimeCompare([]byte(hashToken(got)), []byte(sess.CSRFHash)) != 1 {
				if s.Metrics != nil {
					s.Metrics.Inc("relando_engine_auth_failures_total")
				}
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}
		if hostID := hostIDFromPath(r.URL.Path); hostID != "" && !id.AllowsHost(hostID) {
			if s.Metrics != nil {
				s.Metrics.Inc("relando_engine_auth_failures_total")
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !s.allowed(r, id) {
			if s.Metrics != nil {
				s.Metrics.Inc("relando_engine_auth_failures_total")
			}
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKeyIdentity{}, id)))
	})
}

// hostIDFromPath extracts the {hostId} segment from host-scoped Engine paths.
func hostIDFromPath(p string) string {
	const prefix = "/api/rm/v1/hosts/"
	rest, ok := strings.CutPrefix(p, prefix)
	if !ok {
		return ""
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// allowed resolves the §role matrix for one request.
func (s *Server) allowed(r *http.Request, id auth.Identity) bool {
	p := r.URL.Path
	switch {
	case p == "/metrics" && r.Method == http.MethodGet:
		return id.Machine || id.HasRole(auth.RoleOps) || id.HasRole(auth.RoleAdmin)
	case p == "/api/rm/v1/me" && r.Method == http.MethodGet:
		return id.Machine || len(id.Roles) > 0 || id.Subject != ""
	case p == "/api/rm/v1/auth/logout" && r.Method == http.MethodPost:
		return id.Subject != ""
	case p == "/api/rm/v1/fleet" || p == "/api/rm/v1/fleet/stream":
		return id.HasRole(auth.RoleFleet)
	case p == "/api/rm/v1/fleet/ticket" && r.Method == http.MethodPost:
		return id.HasRole(auth.RoleFleet)
	case p == "/api/rm/v1/fleet/confirm" && r.Method == http.MethodPost:
		return id.HasRole(auth.RoleOps)
	case p == "/api/rm/v1/operator-actions" && r.Method == http.MethodGet:
		// Operator-action reads are a fleet-diagnosis surface. The write surface
		// is batch confirm (ops) and the O4 override endpoints (ops/admin).
		return id.HasRole(auth.RoleFleet)
	case strings.HasPrefix(p, "/api/rm/v1/operator-actions/") && r.Method == http.MethodGet:
		return id.HasRole(auth.RoleFleet)
	case p == "/api/rm/v1/notifications" || p == "/api/rm/v1/notifications/unacked-count":
		// The inbox and its badge are fleet reads; only an operator with ops
		// (or admin, which implies ops) may ack (A12). A roleless machine key
		// fails both checks.
		return id.HasRole(auth.RoleFleet)
	case strings.HasPrefix(p, "/api/rm/v1/notifications/") && r.Method == http.MethodPost:
		return id.HasRole(auth.RoleOps)
	case p == "/api/rm/v1/parameters" && r.Method == http.MethodGet:
		return id.Machine || id.HasRole(auth.RoleFleet) || id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleOps)
	case strings.HasPrefix(p, "/api/rm/v1/releases/") && strings.HasSuffix(p, "/supply-lock/resolve") && r.Method == http.MethodPost:
		return id.HasRole(auth.RoleOps)
	case strings.HasPrefix(p, "/api/rm/v1/releases/") && strings.HasSuffix(p, "/flow") && r.Method == http.MethodGet:
		// O3 flow is a fleet reporting read, not a publishing read: publish and
		// ops may read the release itself, but rollout telemetry belongs to the
		// fleet surface. Admin grants every role.
		return id.HasRole(auth.RoleFleet)
	case strings.HasPrefix(p, "/api/rm/v1/hosts/"):
		if strings.HasSuffix(p, "/due") && r.Method == http.MethodGet {
			return id.HasRole(auth.RoleFleet) || id.Machine
		}
		if strings.HasSuffix(p, "/observations") && r.Method == http.MethodPost {
			return id.Machine
		}
		if strings.HasSuffix(p, "/parameters") && r.Method == http.MethodGet {
			return id.HasRole(auth.RoleFleet) || id.Machine
		}
		if strings.HasSuffix(p, "/state") && r.Method == http.MethodGet {
			return id.HasRole(auth.RoleFleet) || id.Machine
		}
		if strings.HasSuffix(p, "/state") && r.Method == http.MethodPut {
			return id.Machine
		}
		if strings.HasSuffix(p, "/health") {
			if r.Method == http.MethodPost {
				return id.Machine
			}
			if r.Method == http.MethodGet {
				return id.HasRole(auth.RoleFleet) || id.HasRole(auth.RoleOps) || id.Machine
			}
			return false
		}
		if strings.Contains(p, "/jobs/") && strings.HasSuffix(p, "/progress") && r.Method == http.MethodPost {
			return id.Machine
		}
		if strings.HasSuffix(p, "/self-update") {
			if r.Method == http.MethodPost {
				return id.HasRole(auth.RoleOps) || id.HasRole(auth.RoleAdmin)
			}
			if r.Method == http.MethodGet {
				return id.HasRole(auth.RoleFleet) || id.HasRole(auth.RoleOps) || id.Machine
			}
			return false
		}
		if strings.HasSuffix(p, "/history") && r.Method == http.MethodGet {
			return id.HasRole(auth.RoleFleet) || id.Machine
		}
		if strings.HasSuffix(p, "/transitions") && r.Method == http.MethodGet {
			// O3 state transitions are a Fleet/Diagnosis read; a host-bound
			// machine key may read its own timeline (host binding is enforced
			// before this matrix).
			return id.HasRole(auth.RoleFleet) || id.Machine
		}
		if strings.HasSuffix(p, "/operator-actions") && r.Method == http.MethodGet {
			return id.HasRole(auth.RoleFleet) || id.Machine
		}
		if strings.HasSuffix(p, "/overrides") && r.Method == http.MethodPost {
			// O4 overrides are admission control actions: role-gated to
			// ops/admin (a role-less OIDC machine key is denied).
			return id.HasRole(auth.RoleOps) || id.HasRole(auth.RoleAdmin)
		}
		if strings.Contains(p, "/overrides/") && r.Method == http.MethodDelete {
			return id.HasRole(auth.RoleOps) || id.HasRole(auth.RoleAdmin)
		}
		if strings.HasSuffix(p, "/keys") && (r.Method == http.MethodGet || r.Method == http.MethodPost) {
			return id.HasRole(auth.RoleOps)
		}
		if strings.HasSuffix(p, "/keys/rotate") && r.Method == http.MethodPost {
			return id.HasRole(auth.RoleOps) || id.Machine
		}
		if strings.Contains(p, "/keys/") && strings.HasSuffix(p, "/revoke") && r.Method == http.MethodPost {
			return id.HasRole(auth.RoleOps)
		}
		if strings.HasSuffix(p, "/plan/confirm") && r.Method == http.MethodPost {
			return id.HasRole(auth.RoleOps)
		}
		if strings.Contains(p, "/jobs/") && strings.HasSuffix(p, "/confirm") && r.Method == http.MethodPost {
			// Confirmation is strictly an operator control action (never machine-only in OIDC mode).
			return id.HasRole(auth.RoleOps)
		}
		if strings.Contains(p, "/jobs/") && strings.HasSuffix(p, "/transitions") && r.Method == http.MethodPost {
			return id.HasRole(auth.RoleOps) || id.Machine
		}
		return false
	case p == "/api/rm/v1/ops" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		return id.HasRole(auth.RoleOps)
	case strings.HasPrefix(p, "/api/rm/v1/ops/"):
		if r.Method == http.MethodPost && strings.HasSuffix(p, "/transition") {
			return id.HasRole(auth.RoleOps) || id.Machine
		}
		if r.Method == http.MethodGet {
			return id.HasRole(auth.RoleOps) || id.HasRole(auth.RoleFleet)
		}
		return false
	case strings.HasPrefix(p, "/api/rm/v1/artifacts"):
		if r.Method == http.MethodGet {
			return id.Machine || id.HasRole(auth.RoleFleet) || id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleOps)
		}
		if r.Method == http.MethodPost {
			return id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleOps) || id.Machine
		}
		return false
	case strings.HasPrefix(p, "/api/rm/v1/executors"):
		if r.Method == http.MethodGet {
			return id.Machine || id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleFleet) || id.HasRole(auth.RoleOps)
		}
		return id.HasRole(auth.RolePublish)
	case strings.HasPrefix(p, "/api/rm/v1/catalog/entries"):
		if r.Method == http.MethodGet {
			return id.Machine || id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleFleet) || id.HasRole(auth.RoleOps)
		}
		return id.HasRole(auth.RolePublish)
	case strings.HasPrefix(p, "/api/rm/v1/vocabulary"):
		// The signed supplement is fetched by Agents (machine) and inspected
		// by operators (fleet/publish/ops) for diagnosis. No write surface.
		return r.Method == http.MethodGet &&
			(id.Machine || id.HasRole(auth.RoleFleet) || id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleOps))
	case strings.HasPrefix(p, "/api/rm/v1/catalog/revisions"):
		// The revision read surface is fleet/publish/ops (diagnosis, authoring,
		// rollback evidence) plus machine; activation is admin-only.
		if r.Method == http.MethodGet {
			return id.Machine || id.HasRole(auth.RoleFleet) || id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleOps)
		}
		if r.Method == http.MethodPost && strings.HasSuffix(p, "/activate") {
			return id.HasRole(auth.RoleAdmin)
		}
		return false
	case strings.HasPrefix(p, "/api/rm/v1/catalog/admissions"):
		// Reads are fleet/publish/ops: Diagnosis shows the admission state and
		// the reason behind an ineligible entry. Decisions stay human
		// publishing decisions (C5 §1.5): publish role plus the contract owner,
		// with an admin override; a machine key is always denied.
		if r.Method == http.MethodGet {
			return !id.Machine && (id.HasRole(auth.RoleFleet) || id.HasRole(auth.RolePublish) ||
				id.HasRole(auth.RoleOps) || id.HasRole(auth.RoleAdmin))
		}
		return !id.Machine && (id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleAdmin))
	case p == "/api/rm/v1/catalog/proposals" ||
		strings.HasPrefix(p, "/api/rm/v1/catalog/providers/"):
		// Admission is a human publishing decision (C5 §1.5): the publish role
		// plus the contract owner, with an admin override. A machine key is
		// always denied — no Agent may propose, admit, or retire a contract.
		return !id.Machine && (id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleAdmin))
	case strings.HasPrefix(p, "/api/rm/v1/releases"):
		if r.Method == http.MethodGet {
			return id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleFleet) || id.HasRole(auth.RoleOps)
		}
		return id.HasRole(auth.RolePublish)
	case strings.HasPrefix(p, "/api/rm/v1/extensions"):
		if r.Method == http.MethodGet {
			return id.HasRole(auth.RoleAdmin) || id.HasRole(auth.RolePublish) || id.HasRole(auth.RoleFleet)
		}
		return id.HasRole(auth.RoleAdmin)
	}
	return false
}

func (s *Server) actorFromRequest(r *http.Request, bodyFallback string) string {
	id := identityFromContext(r.Context())
	if s.Auth != nil && s.Auth.OIDCEnabled() && id.Subject != "" {
		return id.Subject
	}
	if id.Subject != "" && id.Subject != "machine" {
		return id.Subject
	}
	if strings.TrimSpace(bodyFallback) != "" {
		return strings.TrimSpace(bodyFallback)
	}
	if id.Subject == "machine" && (s.Auth == nil || !s.Auth.OIDCEnabled()) {
		return "lab:admin"
	}
	if id.Subject != "" {
		return id.Subject
	}
	return "operator"
}

func (s *Server) getMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if s.Metrics == nil {
		return
	}
	s.Metrics.RefreshRuntimeGauges()
	s.refreshFleetCacheGauges()
	s.Metrics.WritePrometheus(w)
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	s.mux.HandleFunc("GET /metrics", s.getMetrics)
	s.mux.HandleFunc("GET /api/rm/v1/me", s.getMe)
	s.mux.HandleFunc("GET /api/rm/v1/auth/config", s.getAuthConfig)
	s.mux.HandleFunc("POST /api/rm/v1/auth/lab", s.labLogin)
	s.mux.HandleFunc("GET /api/rm/v1/auth/login", s.oidcLogin)
	s.mux.HandleFunc("GET /api/rm/v1/auth/callback", s.oidcCallback)
	s.mux.HandleFunc("POST /api/rm/v1/auth/logout", s.logout)
	s.mux.HandleFunc("GET /api/rm/v1/catalog/entries", s.listCatalog)
	s.mux.HandleFunc("POST /api/rm/v1/catalog/entries", s.publishCatalog)
	s.mux.HandleFunc("POST /api/rm/v1/catalog/entries/preview", s.previewCatalogEntry)
	s.mux.HandleFunc("POST /api/rm/v1/catalog/entries/{entryId}/revs/{rev}/disable", s.disableCatalogEntry)
	s.mux.HandleFunc("GET /api/rm/v1/catalog/revisions", s.listCatalogRevisions)
	s.mux.HandleFunc("GET /api/rm/v1/catalog/revisions/{digest}", s.getCatalogRevision)
	s.mux.HandleFunc("POST /api/rm/v1/catalog/revisions/{digest}/activate", s.activateCatalogRevision)
	s.mux.HandleFunc("GET /api/rm/v1/vocabulary", s.getActiveVocabulary)
	s.mux.HandleFunc("GET /api/rm/v1/vocabulary/{digest}", s.getVocabularyByDigest)
	s.mux.HandleFunc("GET /api/rm/v1/catalog/admissions", s.listAdmissions)
	s.mux.HandleFunc("GET /api/rm/v1/catalog/admissions/{parameterId}/{schemaVersion}", s.getAdmission)
	s.mux.HandleFunc("POST /api/rm/v1/catalog/admissions/{parameterId}/{schemaVersion}/transition", s.transitionAdmission)
	s.mux.HandleFunc("POST /api/rm/v1/catalog/proposals", s.proposeParameter)
	s.mux.HandleFunc("POST /api/rm/v1/catalog/providers/{parameterId}/{schemaVersion}/{packId}/{rev}/transition", s.transitionProvider)
	s.mux.HandleFunc("GET /api/rm/v1/parameters", s.listParameters)
	s.mux.HandleFunc("POST /api/rm/v1/artifacts", s.uploadArtifact)
	s.mux.HandleFunc("GET /api/rm/v1/artifacts/{contentHash}", s.getArtifact)
	s.mux.HandleFunc("GET /api/rm/v1/artifacts/{contentHash}/blob", s.getArtifact)
	s.mux.HandleFunc("GET /api/rm/v1/executors/{executorId}/revs/{rev}", s.getExecutor)
	s.mux.HandleFunc("POST /api/rm/v1/executors", s.publishExecutor)
	s.mux.HandleFunc("GET /api/rm/v1/releases", s.listReleases)
	s.mux.HandleFunc("POST /api/rm/v1/releases", s.createRelease)
	s.mux.HandleFunc("POST /api/rm/v1/releases/preview", s.previewRelease)
	s.mux.HandleFunc("GET /api/rm/v1/releases/{releaseId}", s.getRelease)
	s.mux.HandleFunc("GET /api/rm/v1/releases/{releaseId}/flow", s.getReleaseFlow)
	s.mux.HandleFunc("PATCH /api/rm/v1/releases/{releaseId}/policy", s.patchReleasePolicy)
	s.mux.HandleFunc("GET /api/rm/v1/releases/{releaseId}/pacing", s.releasePacingGauge)
	s.mux.HandleFunc("POST /api/rm/v1/releases/{releaseId}/close", s.closeRelease)
	s.mux.HandleFunc("POST /api/rm/v1/releases/{releaseId}/supply-lock/resolve", s.resolveReleaseSupplyLock)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/keys", s.issueHostKey)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/keys", s.listHostKeys)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/keys/rotate", s.rotateHostKey)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/keys/{keyId}/revoke", s.revokeHostKey)
	s.mux.HandleFunc("PUT /api/rm/v1/hosts/{hostId}/state", s.putHostState)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/state", s.getHostState)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/health", s.postHostHealth)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/health", s.getHostHealth)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/jobs/{jobId}/progress", s.postJobProgress)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/self-update", s.postSelfUpdate)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/self-update", s.getSelfUpdate)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/observations", s.postObservations)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/parameters", s.getHostParameters)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/due", s.getDue)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/history", s.getHostHistory)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/transitions", s.getHostTransitions)
	s.mux.HandleFunc("GET /api/rm/v1/hosts/{hostId}/operator-actions", s.listHostOperatorActions)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/overrides", s.createHostOverride)
	s.mux.HandleFunc("DELETE /api/rm/v1/hosts/{hostId}/overrides/{kind}", s.deleteHostOverride)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/plan/confirm", s.confirmHostPlan)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/jobs/{jobId}/transitions", s.transitionJob)
	s.mux.HandleFunc("POST /api/rm/v1/hosts/{hostId}/jobs/{jobId}/confirm", s.confirmJob)
	s.mux.HandleFunc("POST /api/rm/v1/ops", s.createOps)
	s.mux.HandleFunc("GET /api/rm/v1/ops", s.listOps)
	s.mux.HandleFunc("GET /api/rm/v1/ops/{opsId}", s.getOps)
	s.mux.HandleFunc("POST /api/rm/v1/ops/{opsId}/transition", s.transitionOps)
	s.mux.HandleFunc("GET /api/rm/v1/extensions", s.listExtensions)
	s.mux.HandleFunc("GET /api/rm/v1/extensions/{packId}/revs/{rev}/admission", s.extensionAdmission)
	s.mux.HandleFunc("PUT /api/rm/v1/extensions/{packId}/pin", s.pinExtension)
	s.mux.HandleFunc("GET /api/rm/v1/fleet", s.fleet)
	s.mux.HandleFunc("POST /api/rm/v1/fleet/confirm", s.confirmFleetBatch)
	s.mux.HandleFunc("GET /api/rm/v1/fleet/stream", s.fleetSSE)
	s.mux.HandleFunc("POST /api/rm/v1/fleet/ticket", s.fleetTicket)
	s.mux.HandleFunc("GET /api/rm/v1/operator-actions", s.listOperatorActions)
	s.mux.HandleFunc("GET /api/rm/v1/operator-actions/{actionId}", s.getOperatorAction)
	s.mux.HandleFunc("GET /api/rm/v1/notifications", s.listNotifications)
	s.mux.HandleFunc("GET /api/rm/v1/notifications/unacked-count", s.getUnackedNotificationCount)
	s.mux.HandleFunc("POST /api/rm/v1/notifications/{notificationId}/ack", s.ackNotification)
	s.mux.HandleFunc("POST /api/rm/v1/notifications/ack-all", s.ackAllNotifications)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrConflict):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, store.ErrNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, store.ErrCatalogDocumentInvalid):
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}

func (s *Server) verifyBlobExists(ctx context.Context, hash string) error {
	h := strings.ToLower(strings.TrimSpace(hash))
	if len(h) != 64 {
		return fmt.Errorf("contentHash must be 64-char sha256 hex")
	}
	if _, err := hex.DecodeString(h); err != nil {
		return fmt.Errorf("contentHash must be valid sha256 hex")
	}
	if s.Blob != nil && s.Blob.Client != nil {
		if !s.Blob.Exists(ctx, h) {
			return fmt.Errorf("artifact blob %s missing in object store (upload via POST /artifacts first)", h)
		}
		return nil
	}
	if s.DB != nil {
		ok, err := s.DB.HasArtifactMeta(ctx, h)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("artifact metadata %s missing (upload via POST /artifacts first)", h)
		}
	}
	return nil
}

func (s *Server) getMe(w http.ResponseWriter, r *http.Request) {
	id := identityFromContext(r.Context())
	roles := make([]string, 0, len(id.Roles))
	// Expand admin to full role visibility for UI gating convenience.
	effective := []auth.Role{auth.RoleFleet, auth.RolePublish, auth.RoleOps, auth.RoleAdmin}
	for _, cand := range effective {
		if id.HasRole(cand) {
			roles = append(roles, string(cand))
		}
	}
	via := id.Via
	if via == "" {
		via = "bearer"
	}
	csrfToken := ""
	if c, err := r.Cookie(csrfCookieName); err == nil {
		csrfToken = c.Value
	}
	resp := map[string]any{
		"subject":  id.Subject,
		"actor":    s.actorFromRequest(r, ""),
		"roles":    roles,
		"machine":  id.Machine,
		"authMode": s.authMode(),
		"via":      via,
		// catalogOwner is the seat part of the admission owner gate: admin or a
		// subject in ENGINE_CATALOG_OWNERS. The Portal uses it to disable a
		// decision with the owner reason; the transition endpoint re-checks it.
		"catalogOwner": catalogSeatOwner(id),
	}
	if id.HostID != "" {
		resp["hostId"] = id.HostID
	}
	if csrfToken != "" {
		resp["csrfToken"] = csrfToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) issueHostKey(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		Label string `json:"label"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	keyID, token, secretHash, err := auth.GenerateHostKey()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	actor := s.actorFromRequest(r, hostID)
	info, err := s.DB.CreateHostKey(r.Context(), hostID, keyID, secretHash, strings.TrimSpace(body.Label), actor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.DB.Audit(r.Context(), actor, "hostkey.issue", hostID, map[string]any{
		"keyId": keyID, "label": info.Label,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"keyId":     keyID,
		"hostId":    hostID,
		"token":     token,
		"label":     info.Label,
		"createdAt": info.CreatedAt,
	})
}

func (s *Server) listHostKeys(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	rows, err := s.DB.ListHostKeys(r.Context(), hostID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) rotateHostKey(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var body struct {
		GraceSeconds int    `json:"graceSeconds"`
		KeyID        string `json:"keyId"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	grace := body.GraceSeconds
	if grace == 0 {
		grace = 300
	}
	if grace < 0 || grace > 86400 {
		http.Error(w, "graceSeconds must be between 0 and 86400", http.StatusBadRequest)
		return
	}

	id := identityFromContext(r.Context())
	oldKeyID := strings.TrimSpace(body.KeyID)
	all := false
	if id.Machine && id.HostID != "" {
		if id.KeyID == "" {
			http.Error(w, "machine key id missing", http.StatusForbidden)
			return
		}
		oldKeyID = id.KeyID
	} else {
		all = oldKeyID == ""
	}

	keyID, token, secretHash, err := auth.GenerateHostKey()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	actor := s.actorFromRequest(r, hostID)
	retired, err := s.DB.RotateHostKey(r.Context(), hostID, oldKeyID, keyID, secretHash, "rotated", actor,
		time.Duration(grace)*time.Second, all)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	_ = s.DB.Audit(r.Context(), actor, "hostkey.rotate", hostID, map[string]any{
		"keyId": keyID, "retiredKeyIds": retired, "graceSeconds": grace,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"keyId":         keyID,
		"hostId":        hostID,
		"token":         token,
		"createdAt":     time.Now().UTC(),
		"graceSeconds":  grace,
		"retiredKeyIds": retired,
	})
}

func (s *Server) revokeHostKey(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	keyID := r.PathValue("keyId")
	if hostID == "" || keyID == "" {
		http.Error(w, "hostId and keyId required", http.StatusBadRequest)
		return
	}
	if err := s.DB.RevokeHostKey(r.Context(), hostID, keyID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	actor := s.actorFromRequest(r, hostID)
	_ = s.DB.Audit(r.Context(), actor, "hostkey.revoke", hostID, map[string]any{"keyId": keyID})
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "keyId": keyID})
}

func (s *Server) listCatalog(w http.ResponseWriter, r *http.Request) {
	incDis := r.URL.Query().Get("includeDisabled") == "true"
	rows, err := s.DB.ListCatalogFiltered(r.Context(), r.URL.Query().Get("family"), incDis)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !incDis {
		writeJSON(w, http.StatusOK, rows)
		return
	}
	// Preserve store.CatalogRow's json:"-" on IsDisabled while exposing isDisabled when requested.
	type catalogWithDisabled struct {
		store.CatalogRow
		IsDisabled bool `json:"isDisabled,omitempty"`
	}
	out := make([]catalogWithDisabled, len(rows))
	for i, row := range rows {
		out[i] = catalogWithDisabled{CatalogRow: row, IsDisabled: row.IsDisabled}
	}
	writeJSON(w, http.StatusOK, out)
}

type catalogPublishBody struct {
	EntryID       string            `json:"entryId"`
	Rev           int               `json:"rev"`
	Family        string            `json:"family"`
	WhenDoc       json.RawMessage   `json:"whenDoc"`
	RequiresDoc   json.RawMessage   `json:"requiresDoc"`
	AdvancesDoc   json.RawMessage   `json:"advancesDoc"`
	OfferMode     string            `json:"offerMode"`
	StartMode     string            `json:"startMode"`
	Priority      int               `json:"priority"`
	ArtifactURI   *string           `json:"artifactUri"`
	ContentHash   *string           `json:"contentHash"`
	ExecutorRef   store.ExecutorRef `json:"executorRef"`
	ParamsDoc     json.RawMessage   `json:"paramsDoc"`
	Ownership     *string           `json:"ownership"`
	Replaces      []string          `json:"replaces"`
	SchemaVersion int               `json:"schemaVersion"`
	PublishedBy   string            `json:"publishedBy"`
	// O6 compensation declaration (optional). A compensable entry must name a
	// recovery executor; the Agent runs it as a normal step after a failure.
	Compensable     bool               `json:"compensable"`
	CompensationRef *store.ExecutorRef `json:"compensationRef"`
	CompensationOps json.RawMessage    `json:"compensationOps"`
}

func (b *catalogPublishBody) toCatalogRow(actor string) store.CatalogRow {
	offer := b.OfferMode
	if offer == "" {
		offer = "always"
	}
	start := b.StartMode
	if start == "" {
		start = "unattended"
	}
	schemaVersion := b.SchemaVersion
	if schemaVersion <= 0 {
		schemaVersion = matcher.PredicateSchemaVersion
	}
	var hashPtr, uriPtr *string
	if b.ContentHash != nil && strings.TrimSpace(*b.ContentHash) != "" {
		norm := strings.ToLower(strings.TrimSpace(*b.ContentHash))
		hashPtr = &norm
		if b.ArtifactURI == nil || strings.TrimSpace(*b.ArtifactURI) == "" {
			defURI := "/api/rm/v1/artifacts/" + norm
			uriPtr = &defURI
		} else {
			u := strings.TrimSpace(*b.ArtifactURI)
			uriPtr = &u
		}
	} else if b.ArtifactURI != nil && strings.TrimSpace(*b.ArtifactURI) != "" {
		u := strings.TrimSpace(*b.ArtifactURI)
		uriPtr = &u
	}
	var compRef json.RawMessage
	if b.CompensationRef != nil {
		raw, _ := json.Marshal(b.CompensationRef)
		compRef = raw
	}
	return store.CatalogRow{
		EntryID: b.EntryID, Rev: b.Rev, Family: b.Family,
		WhenDoc: b.WhenDoc, RequiresDoc: b.RequiresDoc, AdvancesDoc: b.AdvancesDoc,
		OfferMode: offer, StartMode: start, Priority: b.Priority,
		ArtifactURI: uriPtr, ContentHash: hashPtr,
		ExecutorRef: b.ExecutorRef, ParamsDoc: b.ParamsDoc,
		Ownership: b.Ownership, Replaces: b.Replaces, SchemaVersion: schemaVersion,
		PublishedBy:     &actor,
		Compensable:     b.Compensable || b.CompensationRef != nil,
		CompensationRef: compRef,
		CompensationOps: b.CompensationOps,
	}
}

func (s *Server) publishCatalog(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_catalog_publishes_total")
	}
	var body catalogPublishBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.ExecutorRef.ID == "" {
		http.Error(w, "executorRef.id is required", http.StatusBadRequest)
		return
	}
	if body.Compensable && (body.CompensationRef == nil || strings.TrimSpace(body.CompensationRef.ID) == "") {
		http.Error(w, "compensable requires compensationRef.id (fail-closed)", http.StatusBadRequest)
		return
	}
	if body.CompensationRef != nil && strings.TrimSpace(body.CompensationRef.ID) == "" {
		http.Error(w, "compensationRef.id is required (fail-closed)", http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, body.PublishedBy)
	row := body.toCatalogRow(actor)
	if row.ContentHash != nil && *row.ContentHash != "" {
		if err := s.verifyBlobExists(r.Context(), *row.ContentHash); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}
	snap, err := s.servingSnapshot(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// C5/M4: the admission pre-scan runs before the vocabulary validator so a
	// proposed/retired contract names its precise reason instead of a generic
	// unknown dimension.
	if block, blocked := admissionEntryBlock(snap, row); blocked {
		writeAdmissionBlock(w, block)
		return
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := s.DB.PublishCatalogWithCatalog(r.Context(), row, snap.servingVocabulary(), catalog); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.invalidateFleetCache()
	_ = s.DB.Audit(r.Context(), actor, "catalog.publish", fmt.Sprintf("%s@%d", row.EntryID, row.Rev), row)
	writeJSON(w, http.StatusCreated, row)
}

func (s *Server) disableCatalogEntry(w http.ResponseWriter, r *http.Request) {
	entryID := r.PathValue("entryId")
	rev, err := strconv.Atoi(r.PathValue("rev"))
	if err != nil || entryID == "" {
		http.Error(w, "invalid entryId or rev", http.StatusBadRequest)
		return
	}
	if err := s.DB.DisableCatalogEntry(r.Context(), entryID, rev); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.invalidateFleetCache()
	actor := s.actorFromRequest(r, "")
	_ = s.DB.Audit(r.Context(), actor, "catalog.disable", fmt.Sprintf("%s@%d", entryID, rev), map[string]any{
		"entryId": entryID, "rev": rev,
	})
	writeJSON(w, http.StatusOK, map[string]any{"entryId": entryID, "rev": rev, "isDisabled": true})
}

func (s *Server) previewCatalogEntry(w http.ResponseWriter, r *http.Request) {
	var body catalogPublishBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, body.PublishedBy)
	row := body.toCatalogRow(actor)
	if strings.TrimSpace(row.EntryID) == "" || strings.TrimSpace(row.Family) == "" {
		http.Error(w, "entryId and family are required", http.StatusBadRequest)
		return
	}
	if err := matcher.ValidateOfferMode(row.OfferMode); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := matcher.ValidateStartMode(row.StartMode); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	snap, err := s.servingSnapshot(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	vocab := snap.servingVocabulary()
	if err := matcher.ValidatePredicateVocab(vocab, row.WhenDoc); err != nil {
		http.Error(w, "whenDoc: "+err.Error(), http.StatusBadRequest)
		return
	}
	if len(row.RequiresDoc) > 0 && string(row.RequiresDoc) != "null" {
		if err := matcher.ValidatePredicateVocab(vocab, row.RequiresDoc); err != nil {
			http.Error(w, "requiresDoc: "+err.Error(), http.StatusBadRequest)
			return
		}
	}

	warnings := []string{}
	var whenParsed matcher.PredicateDoc
	_ = json.Unmarshal(nullOrEmptyJSON(row.WhenDoc), &whenParsed)
	if matcher.IsEmptyExpr(whenParsed) {
		warnings = append(warnings, "whenDoc is empty: candidate matches all hosts unless constrained by requiresDoc or offerMode=when_required")
	}
	if len(row.AdvancesDoc) == 0 || string(row.AdvancesDoc) == "{}" || string(row.AdvancesDoc) == "null" {
		warnings = append(warnings, "advancesDoc is empty: ensure host collector or entryApplied prevents re-offering after apply")
	}
	if row.ContentHash != nil && *row.ContentHash != "" {
		if err := s.verifyBlobExists(r.Context(), *row.ContentHash); err != nil {
			warnings = append(warnings, err.Error())
		}
	}

	allRows, err := s.DB.ListCatalog(r.Context(), "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	activeExisting, err := store.EntriesAsMatcher(store.LatestActiveCatalog(allRows))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	candSlice, err := store.EntriesAsMatcher([]store.CatalogRow{row})
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cand := candSlice[0]
	for _, col := range matcher.DetectPublishCollisions(cand, activeExisting) {
		warnings = append(warnings, fmt.Sprintf("collision with %s: %s", col.OtherID, col.Reason))
	}

	// Build simulated catalog with candidate replacing any older rev of the same entryId.
	simCatalog := make([]matcher.Entry, 0, len(activeExisting)+1)
	replacedSelf := false
	for _, e := range activeExisting {
		if e.ID == cand.ID {
			simCatalog = append(simCatalog, cand)
			replacedSelf = true
			continue
		}
		simCatalog = append(simCatalog, e)
	}
	if !replacedSelf {
		simCatalog = append(simCatalog, cand)
	}

	hosts, err := s.DB.ListHosts(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The catalog preview builds a plan for every host against the simulated
	// catalog: the same O(hosts x entries) cost as a fleet evaluation, so it is
	// counted the same way.
	s.noteFleetEval(len(hosts))
	appliedByHost, _ := s.DB.ListAppliedEntriesByHost(r.Context())
	observationsByHost, _ := s.DB.ListAllParameterObservations(r.Context())

	// Include candidate in synthetic campaign so preview shows impact even for when_required entries.
	campaign := []string{cand.ID}
	var matchingNow, blockedByReq, needsConfirm, alreadySatisfied, unaffected int
	sample := []map[string]any{}

	for _, h := range hosts {
		trimmed := strings.TrimSpace(string(h.State))
		if trimmed == "" || trimmed == "null" || trimmed == "{}" {
			unaffected++
			if len(sample) < 25 {
				sample = append(sample, map[string]any{
					"hostId":  h.HostID,
					"outcome": "unaffected",
					"reason":  "no ObservedState reported",
				})
			}
			continue
		}
		dims := dimsFromStateWithApplied(h.State, appliedByHost[h.HostID], observationsByHost[h.HostID])
		appSet := matcher.AppliedSet(dims)
		if _, done := appSet[fmt.Sprintf("%s@%d", cand.ID, cand.Rev)]; done {
			alreadySatisfied++
			if len(sample) < 25 {
				sample = append(sample, map[string]any{
					"hostId":  h.HostID,
					"outcome": "satisfied",
					"reason":  "candidate revision already applied",
				})
			}
			continue
		}
		plan, err := matcher.BuildPlanVocab(vocab, dims, simCatalog, campaign)
		if err != nil {
			unaffected++
			continue
		}
		inSteps := false
		stepIDs := make([]string, 0, len(plan.Steps))
		for _, st := range plan.Steps {
			stepIDs = append(stepIDs, fmt.Sprintf("%s@%d", st.ID, st.Rev))
			if st.ID == cand.ID {
				inSteps = true
			}
		}
		if inSteps {
			matchingNow++
			if plan.PlanNeedsConfirm {
				needsConfirm++
			}
			if len(sample) < 25 {
				sample = append(sample, map[string]any{
					"hostId":       h.HostID,
					"outcome":      "matching",
					"planSteps":    stepIDs,
					"needsConfirm": plan.PlanNeedsConfirm,
				})
			}
			continue
		}
		blockedReason := ""
		for _, inel := range plan.Ineligible {
			if inel.EntryID == cand.ID {
				blockedReason = inel.Reason
				break
			}
		}
		if blockedReason != "" {
			blockedByReq++
			if len(sample) < 25 {
				sample = append(sample, map[string]any{
					"hostId":  h.HostID,
					"outcome": "blocked",
					"reason":  blockedReason,
				})
			}
			continue
		}
		unaffected++
		if len(sample) < 25 {
			sample = append(sample, map[string]any{
				"hostId":  h.HostID,
				"outcome": "unaffected",
				"reason":  "whenDoc predicate false on current host dimensions",
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"totalHosts":        len(hosts),
		"matchingNow":       matchingNow,
		"blockedByRequires": blockedByReq,
		"needsConfirm":      needsConfirm,
		"alreadySatisfied":  alreadySatisfied,
		"policyExcluded":    0,
		"unaffected":        unaffected,
		"warnings":          warnings,
		"sampleHosts":       sample,
	})
}

func nullOrEmptyJSON(b json.RawMessage) json.RawMessage {
	if len(b) == 0 || string(b) == "null" {
		return json.RawMessage(`{}`)
	}
	return b
}

func (s *Server) uploadArtifact(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_artifact_uploads_total")
	}
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	hash, uri, size, err := s.Blob.PutStream(r.Context(), r.Body, blob.MaxArtifactBytes, ct)
	if err != nil {
		if errors.Is(err, blob.ErrArtifactTooLarge) {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	kind := r.URL.Query().Get("kind")
	if err := s.DB.InsertArtifactMeta(r.Context(), hash, uri, kind, size); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"contentHash": hash,
		"storageUri":  uri,
		"downloadUri": "/api/rm/v1/artifacts/" + hash + "/blob",
		"size":        size,
	})
}

func (s *Server) getArtifact(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_artifact_downloads_total")
	}
	hash := strings.ToLower(strings.TrimSpace(r.PathValue("contentHash")))
	if hash == "" {
		http.Error(w, "contentHash required", http.StatusBadRequest)
		return
	}
	qPresign := r.URL.Query().Get("presign")
	usePresign := (s.Blob != nil && s.Blob.PresignRedirect && qPresign != "false") || qPresign == "true"
	if usePresign {
		urlStr, err := s.Blob.PresignGetURL(r.Context(), hash, 5*time.Minute)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		w.Header().Set("X-Content-Hash", hash)
		http.Redirect(w, r, urlStr, http.StatusTemporaryRedirect)
		return
	}
	rc, size, err := s.Blob.OpenStream(r.Context(), hash)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Hash", hash)
	if size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (s *Server) publishExecutor(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_executor_publishes_total")
	}
	var body struct {
		ID           string             `json:"id"`
		Rev          int                `json:"rev"`
		ContentHash  string             `json:"contentHash"`
		Format       string             `json:"format"`
		ParamsSchema json.RawMessage    `json:"paramsSchema"`
		Signature    *packsig.Signature `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	body.ContentHash = strings.ToLower(strings.TrimSpace(body.ContentHash))
	if body.ID == "" || body.ContentHash == "" {
		http.Error(w, "id and contentHash required", http.StatusBadRequest)
		return
	}
	if err := s.verifyBlobExists(r.Context(), body.ContentHash); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	if body.Format == "" {
		body.Format = "manifest"
	}
	body.Format = strings.ToLower(strings.TrimSpace(body.Format))
	row := store.ExecutorAssetRow{
		ID: body.ID, Rev: body.Rev, ContentHash: body.ContentHash,
		Format: body.Format, ParamsSchema: body.ParamsSchema,
	}

	// Signatures exist only for ext.* archive pack bundles: the manifest index
	// row is the only place a signature can be stored (ADR-0010 §10, F3).
	if body.Signature != nil && body.Format != "archive" {
		http.Error(w, "signature is valid only for ext.* archive pack bundles", http.StatusUnprocessableEntity)
		return
	}
	if body.Signature != nil {
		if err := body.Signature.Validate(); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}

	// ADR-0010 §8: ext.* archives are validated pack bundles; the asset and
	// manifest index rows commit in one transaction. exec.* archives are
	// rejected before anything is written.
	var (
		manifest  *store.ExtensionManifestRow
		proposals []store.ProposalInput
		edges     []store.ProviderProposal
	)
	if body.Format == "archive" {
		if !strings.HasPrefix(body.ID, "ext.") {
			http.Error(w, "format archive is valid only for ext.* pack bundles (exec.* archives are rejected)", http.StatusUnprocessableEntity)
			return
		}
		trust, requireSignature, err := packTrustFromEnv()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if err := verifyPackPublishSignature(body.ID, body.Rev, body.ContentHash, body.Signature, trust, requireSignature); err != nil {
			if s.Metrics != nil {
				s.Metrics.Inc("relando_engine_pack_signature_failures_total")
			}
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		data, err := s.readArtifactBytes(r.Context(), body.ContentHash, packmanifest.MaxBundleBytes)
		if err != nil {
			http.Error(w, "invalid pack bundle: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		bundle, err := packmanifest.ParseBundle(data, body.ID, body.Rev)
		if err != nil {
			http.Error(w, "invalid pack bundle: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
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
		actor := s.actorFromRequest(r, "")
		outcome, err := validatePackContractsForPublish(bundle.Manifest, catalog, snapshotAdmissionProjection(snap), actor)
		if err != nil {
			var contractErr *packContractError
			if errors.As(err, &contractErr) {
				extra := map[string]any{"parameterId": contractErr.ParameterID, "schemaVersion": contractErr.SchemaVersion}
				if contractErr.ReplacedBy > 0 {
					extra["replacedBy"] = contractErr.ReplacedBy
				}
				if len(contractErr.MissingFields) > 0 {
					extra["missingFields"] = contractErr.MissingFields
				}
				writeAdmissionError(w, http.StatusUnprocessableEntity, contractErr.Code, contractErr.Error(), extra)
				return
			}
			http.Error(w, "invalid pack bundle: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		indexed, err := store.BuildExtensionManifest(body.ID, body.Rev, bundle.Manifest)
		if err != nil {
			http.Error(w, "invalid pack bundle: "+err.Error(), http.StatusUnprocessableEntity)
			return
		}
		if body.Signature != nil {
			sigJSON, err := json.Marshal(body.Signature)
			if err != nil {
				http.Error(w, "signature encode: "+err.Error(), http.StatusInternalServerError)
				return
			}
			indexed.SignatureJSON = sigJSON
			indexed.SigningKeyID = body.Signature.KeyID
			indexed.SignedHash = body.ContentHash
		}
		manifest = &indexed
		proposals = outcome.Proposals
		edges = outcome.ProviderEdges
		for _, warning := range outcome.Warnings {
			log.Printf("engine: pack publish %s@%d: %s", body.ID, body.Rev, warning)
		}
	}

	if manifest != nil {
		if err := s.DB.PublishExecutorWithManifestAndProposals(r.Context(), row, *manifest, proposals, edges); err != nil {
			if errors.Is(err, store.ErrContractInvalid) {
				// A proposal the store rejected after the gate (one validator,
				// two call sites) is still a contract-invalid 422, never a 400.
				writeAdmissionError(w, http.StatusUnprocessableEntity, "contract-invalid", err.Error(), nil)
				return
			}
			writeStoreErr(w, err)
			return
		}
	} else if err := s.DB.PublishExecutor(r.Context(), row); err != nil {
		writeStoreErr(w, err)
		return
	}
	s.invalidateFleetCache()
	actor := s.actorFromRequest(r, "")
	_ = s.DB.Audit(r.Context(), actor, "executor.publish", fmt.Sprintf("%s@%d", row.ID, row.Rev), row)
	writeJSON(w, http.StatusCreated, row)
}

// verifyPackPublishSignature applies the publish-time signature policy for an
// ext.* archive bundle: a signature is required when ENGINE_PACK_TRUST is
// configured, is always shape-checked, and is cryptographically verified
// against the trust store when required. An optional signature on an untrusted
// Engine is stored by the caller but not verified (there is no key to check).
func verifyPackPublishSignature(packID string, rev int, contentHash string, sig *packsig.Signature, trust packsig.TrustStore, required bool) error {
	if sig == nil {
		if required {
			return fmt.Errorf("ENGINE_PACK_TRUST is configured: ext.* archive publishes require a signature")
		}
		return nil
	}
	if err := sig.Validate(); err != nil {
		return err
	}
	if !required {
		return nil
	}
	return trust.Verify(packID, rev, contentHash, *sig)
}

// packTrustFromEnv loads ENGINE_PACK_TRUST. Unset means pack signatures are
// stored when supplied but not required (lab and legacy behavior); set means
// ext.* archive publishes must carry a valid signature. The value is inline
// JSON or a file path in the packsig.ParseTrust format.
func packTrustFromEnv() (packsig.TrustStore, bool, error) {
	raw := strings.TrimSpace(os.Getenv("ENGINE_PACK_TRUST"))
	if raw == "" {
		return nil, false, nil
	}
	trust, err := packsig.ParseTrust(raw)
	if err != nil {
		return nil, true, fmt.Errorf("ENGINE_PACK_TRUST: %w", err)
	}
	return trust, true, nil
}

// readArtifactBytes loads a content-addressed blob bounded to max bytes and
// re-verifies its SHA-256 digest. Archive pack validation must never buffer an
// unbounded object.
func (s *Server) readArtifactBytes(ctx context.Context, hash string, max int64) ([]byte, error) {
	if s.Blob == nil || s.Blob.Client == nil {
		return nil, fmt.Errorf("object store unavailable (archive validation requires the blob backend)")
	}
	rc, size, err := s.Blob.OpenStream(ctx, hash)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	if size > max {
		return nil, fmt.Errorf("%d bytes exceeds cap %d (fail-closed)", size, max)
	}
	data, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("bundle exceeds cap %d bytes (fail-closed)", max)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != hash {
		return nil, fmt.Errorf("blob hash mismatch: got %s want %s", got, hash)
	}
	return data, nil
}

func (s *Server) getExecutor(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("executorId")
	rev, err := strconv.Atoi(r.PathValue("rev"))
	if err != nil {
		http.Error(w, "bad rev", http.StatusBadRequest)
		return
	}
	row, err := s.DB.GetExecutor(r.Context(), id, rev)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, row)
}

func (s *Server) listReleases(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.ListReleases(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

type releaseCreateBody struct {
	Label        string                     `json:"label"`
	CreatedBy    string                     `json:"createdBy"`
	PolicyDoc    json.RawMessage            `json:"policyDoc"`
	Requirements []store.ReleaseRequirement `json:"requirements"`
}

func (s *Server) createRelease(w http.ResponseWriter, r *http.Request) {
	var body releaseCreateBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, body.CreatedBy)
	snap, err := s.servingSnapshot(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if block, blocked := admissionRequirementsBlock(snap, body.Requirements); blocked {
		writeAdmissionBlock(w, block)
		return
	}
	id, err := s.DB.CreateReleaseFullVocab(r.Context(), body.Label, actor, body.PolicyDoc, body.Requirements, snap.servingVocabulary())
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.invalidateFleetCache()
	_ = s.DB.Audit(r.Context(), actor, "release.open", id.String(), body)
	writeJSON(w, http.StatusCreated, map[string]any{"releaseId": id})
}

func (s *Server) previewRelease(w http.ResponseWriter, r *http.Request) {
	var body releaseCreateBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := policy.ValidateReleasePolicy(body.PolicyDoc); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	snap, err := s.servingSnapshot(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if block, blocked := admissionRequirementsBlock(snap, body.Requirements); blocked {
		writeAdmissionBlock(w, block)
		return
	}
	vocab := snap.servingVocabulary()
	var entryIDs []string
	var preds []matcher.PredicateDoc
	warnings := []string{}
	for _, req := range body.Requirements {
		if req.CatalogEntryID != nil && strings.TrimSpace(*req.CatalogEntryID) != "" {
			entryIDs = append(entryIDs, strings.TrimSpace(*req.CatalogEntryID))
		} else if len(req.PredicateDoc) > 0 && string(req.PredicateDoc) != "null" && string(req.PredicateDoc) != "{}" {
			if err := matcher.ValidatePredicateVocab(vocab, req.PredicateDoc); err != nil {
				http.Error(w, "requirement predicateDoc: "+err.Error(), http.StatusBadRequest)
				return
			}
			var doc matcher.PredicateDoc
			_ = json.Unmarshal(req.PredicateDoc, &doc)
			preds = append(preds, doc)
		}
	}
	if len(entryIDs) == 0 && len(preds) == 0 {
		warnings = append(warnings, "release has no requirements: all reporting hosts will immediately appear satisfied")
	}

	catRows, err := s.DB.ListCatalog(r.Context(), "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	entries, err := store.EntriesAsMatcher(store.LatestActiveCatalog(catRows))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	hosts, err := s.DB.ListHosts(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// The release preview runs the same whole-fleet evaluation as /due, one
	// increment per evaluation.
	s.noteFleetEval(len(hosts))
	appliedByHost, _ := s.DB.ListAppliedEntriesByHost(r.Context())
	observationsByHost, _ := s.DB.ListAllParameterObservations(r.Context())

	simRel := store.OpenRelease{
		ReleaseID:  "preview:" + strings.TrimSpace(body.Label),
		Policy:     body.PolicyDoc,
		EntryIDs:   entryIDs,
		Predicates: preds,
	}
	pass, err := evaluateReleasesAcrossFleetWithFilter(hosts, entries, []store.OpenRelease{simRel}, appliedByHost, observationsByHost, nil, vocab)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	evals := pass.evals

	var matchingNow, blockedByReq, needsConfirm, alreadySatisfied, policyExcluded, unaffected int
	sample := []map[string]any{}
	for _, h := range hosts {
		trimmed := strings.TrimSpace(string(h.State))
		if trimmed == "" || trimmed == "null" || trimmed == "{}" {
			unaffected++
			if len(sample) < 25 {
				sample = append(sample, map[string]any{"hostId": h.HostID, "outcome": "unaffected", "reason": "no ObservedState reported"})
			}
			continue
		}
		ev := evals[h.HostID]
		if ev.policyReason != "" {
			policyExcluded++
			if len(sample) < 25 {
				sample = append(sample, map[string]any{"hostId": h.HostID, "outcome": "policy-excluded", "reason": "release policy: " + ev.policyReason})
			}
			continue
		}
		if len(ev.plan.Steps) > 0 {
			matchingNow++
			if ev.plan.PlanNeedsConfirm {
				needsConfirm++
			}
			stepIDs := make([]string, 0, len(ev.plan.Steps))
			for _, st := range ev.plan.Steps {
				stepIDs = append(stepIDs, fmt.Sprintf("%s@%d", st.ID, st.Rev))
			}
			if len(sample) < 25 {
				sample = append(sample, map[string]any{
					"hostId":       h.HostID,
					"outcome":      "matching",
					"planSteps":    stepIDs,
					"needsConfirm": ev.plan.PlanNeedsConfirm,
				})
			}
			continue
		}
		if len(ev.plan.Ineligible) > 0 {
			blockedByReq++
			if len(sample) < 25 {
				sample = append(sample, map[string]any{
					"hostId":  h.HostID,
					"outcome": "blocked",
					"reason":  ev.plan.Ineligible[0].Reason,
				})
			}
			continue
		}
		alreadySatisfied++
		if len(sample) < 25 {
			sample = append(sample, map[string]any{
				"hostId":  h.HostID,
				"outcome": "satisfied",
				"reason":  "already satisfies release target state",
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"totalHosts":        len(hosts),
		"matchingNow":       matchingNow,
		"blockedByRequires": blockedByReq,
		"needsConfirm":      needsConfirm,
		"alreadySatisfied":  alreadySatisfied,
		"policyExcluded":    policyExcluded,
		"unaffected":        unaffected,
		"warnings":          warnings,
		"sampleHosts":       sample,
	})
}

func releaseDetailJSON(d store.ReleaseDetail) map[string]any {
	resp := map[string]any{
		"releaseId":    d.ReleaseID.String(),
		"label":        d.Label,
		"createdBy":    d.CreatedBy,
		"openedAt":     d.OpenedAt.UTC(),
		"closedAt":     nil,
		"entryIds":     d.EntryIDs,
		"requirements": d.Requirements,
	}
	if len(d.Policy) > 0 {
		resp["policyDoc"] = d.Policy
	}
	if d.ClosedAt != nil {
		resp["closedAt"] = d.ClosedAt.UTC()
	}
	return resp
}

func (s *Server) getRelease(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("releaseId"))
	if err != nil {
		http.Error(w, "bad releaseId", http.StatusBadRequest)
		return
	}
	d, err := s.DB.GetReleaseDetail(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, releaseDetailJSON(d))
}

func (s *Server) resolveReleaseSupplyLock(w http.ResponseWriter, r *http.Request) {
	releaseID := r.PathValue("releaseId")
	if releaseID == "" {
		http.Error(w, "releaseId required", http.StatusBadRequest)
		return
	}
	if err := s.DB.DeleteReleaseSupplyLock(r.Context(), releaseID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.invalidateFleetCache()
	actor := s.actorFromRequest(r, "")
	_ = s.DB.Audit(r.Context(), actor, "release.supply_lock.resolve", releaseID, map[string]string{"status": "cleared"})
	writeJSON(w, http.StatusOK, map[string]any{"releaseId": releaseID, "status": "cleared"})
}

func (s *Server) patchReleasePolicy(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("releaseId"))
	if err != nil {
		http.Error(w, "bad releaseId", http.StatusBadRequest)
		return
	}
	var body struct {
		PolicyDoc json.RawMessage `json:"policyDoc"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// O4 policy fields are validated before the store write so an out-of-range
	// start budget or retry delay is a 422 (never a silent default or a 400
	// that hides which field is wrong).
	if _, err := policy.ValidateReleasePolicy(body.PolicyDoc); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	d, err := s.DB.UpdateReleasePolicy(r.Context(), id, body.PolicyDoc)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.invalidateFleetCache()
	actor := s.actorFromRequest(r, "")
	_ = s.DB.Audit(r.Context(), actor, "release.policy", id.String(), body.PolicyDoc)
	writeJSON(w, http.StatusOK, releaseDetailJSON(d))
}

func (s *Server) closeRelease(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("releaseId"))
	if err != nil {
		http.Error(w, "bad releaseId", http.StatusBadRequest)
		return
	}
	if err := s.DB.CloseRelease(r.Context(), id); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.invalidateFleetCache()
	actor := s.actorFromRequest(r, "")
	_ = s.DB.Audit(r.Context(), actor, "release.close", id.String(), map[string]string{"status": "closed"})
	writeJSON(w, http.StatusOK, map[string]string{"status": "closed"})
}

func (s *Server) putHostState(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.DB.UpsertHostState(r.Context(), hostID, raw); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// O1: a host that reports a satisfied state completes an outstanding
	// plan.confirm intent. The EXISTS gate keeps the normal report cheap; this
	// never changes the 204 response (the intent is a control record, D2).
	s.completePlanConfirmsIfSatisfied(r.Context(), hostID)
	// O3: the report path projects the host after the ObservedState upsert.
	// The projection is additive telemetry: a failure is counted and logged,
	// never returned, so state reporting cannot depend on it.
	s.recordHostReportProjection(r.Context(), hostID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getHostState(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	raw, err := s.DB.GetHostState(r.Context(), hostID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func dimsFromStateWithApplied(raw json.RawMessage, extraApplied map[string]struct{}, observations []supply.Observation) matcher.DimMap {
	return dimsFromStateWithAppliedFiltered(raw, extraApplied, observations, nil)
}

func dimsFromStateWithAppliedFiltered(raw json.RawMessage, extraApplied map[string]struct{}, observations []supply.Observation, allowed map[string]supply.ProviderIdentity) matcher.DimMap {
	var wrap struct {
		Dimensions     map[string]any            `json:"dimensions"`
		AppliedEntries []store.AppliedEntryState `json:"appliedEntries"`
		Endpoints      []supply.Endpoint         `json:"endpoints"`
	}
	_ = json.Unmarshal(raw, &wrap)
	var dims matcher.DimMap
	if wrap.Dimensions != nil {
		dims = matcher.DimMap(wrap.Dimensions)
	} else {
		var flat map[string]any
		_ = json.Unmarshal(raw, &flat)
		if flat == nil {
			flat = map[string]any{}
		}
		dims = matcher.DimMap(flat)
	}
	for _, ae := range wrap.AppliedEntries {
		if ae.EntryID != "" {
			matcher.RecordApplied(dims, ae.EntryID, ae.Rev)
		}
	}
	for eid := range extraApplied {
		set := matcher.AppliedSet(dims)
		if _, ok := set[eid]; !ok {
			matcher.RecordApplied(dims, eid, 0)
		}
	}
	if catalog, err := paramcatalog.Load(); err == nil {
		supply.ApplyObservationsFiltered(dims, observations, catalog, wrap.Endpoints, time.Now().UTC(), allowed)
	}
	return dims
}

// hostReleaseEval is one host's share of the fleet pass: the selected release,
// the campaign assignment and the reasons that explain an empty plan. The plan
// is the matcher-only plan of the pass (FleetView reads it for every host);
// /due and /parameters recompute their own host's plan from fresh dims.
type hostReleaseEval struct {
	// releaseID is the per-host release selected by the deterministic
	// oldest-matching rule ("" when the host has no ObservedState or no release
	// is open).
	releaseID string
	campaign  []string
	// policyReason and unmetPredReason explain an empty plan; blockedIneligible
	// is the selected release's first entry requirement that fences the host
	// out (P16). overrideKind/Reason/ExpiresAt expose an applied operator
	// override (O4); an admitted override leaves policyReason empty so the
	// next-action projection never treats it as a blocking policy limit.
	policyReason      string
	unmetPredReason   string
	blockedIneligible *matcher.Ineligible
	overrideKind      string
	overrideReason    string
	overrideExpiresAt *time.Time
	// releaseEntryIDs is the selected release's campaign. It lets the Fleet
	// state keep a terminal failure visible while a policy gate (pacing,
	// backoff, retry exhaustion, canary, fleetCap) empties the executable plan.
	releaseEntryIDs []string
	// plan is the matcher-only plan of the fleet pass. FleetView reads it for
	// every host; /due and /parameters recompute their own host's plan from
	// fresh dims and this campaign assignment.
	plan matcher.PlanResult
}

// releaseSelectionHint is one host's release choice computed by the fleet pass.
// dimsHash binds it to the host inputs it was derived from: the per-host pass
// keeps the hint only while its fresh dims hash matches, so a host that reports
// a new state walks the ordered release list (read-your-writes) while a steady
// host pays one release's facts, never O(R) per request.
type releaseSelectionHint struct {
	releaseID string
	dimsHash  string
}

// dimsHash is the stable fingerprint of a host's matcher dims. Dims include the
// applied-entry overlay and the provider-filtered observation overlay, so two
// equal hashes mean the selection inputs are identical. An unmarshalable dims
// map hashes to "" and never matches a hint (fail-closed: walk the list).
func dimsHash(dims matcher.DimMap) string {
	raw, err := json.Marshal(dims)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// selectReleaseIndex applies the per-host release queue over the open releases
// in oldest-first order: the oldest predicate-true release the host is not
// satisfied for (needs campaign, partially applied, or blocked), else the oldest
// predicate-true release (stable identity for an aligned host), else the oldest
// open release (stable identity plus its unmet reason). A blocked release is
// never skipped: younger releases wait until the operator resolves or closes it.
// It returns -1 when no release is open.
func selectReleaseIndex(facts []hostReleaseFacts) int {
	firstPreds := -1
	for i := range facts {
		if !facts[i].predsOK {
			continue
		}
		if firstPreds < 0 {
			firstPreds = i
		}
		if !facts[i].satisfied {
			return i
		}
	}
	if firstPreds >= 0 {
		return firstPreds
	}
	if len(facts) > 0 {
		return 0
	}
	return -1
}

// indexOfRelease returns the position of releaseID in the oldest-first list, or
// -1.
func indexOfRelease(releases []store.OpenRelease, releaseID string) int {
	if releaseID == "" {
		return -1
	}
	for i := range releases {
		if releases[i].ReleaseID == releaseID {
			return i
		}
	}
	return -1
}

func evalReleasePredicates(vocab *matcher.Vocabulary, preds []matcher.PredicateDoc, dims matcher.DimMap) (bool, string) {
	for _, p := range preds {
		truth, reason, err := matcher.EvalExprVocab(vocab, p, dims)
		if err != nil {
			return false, "release requirement error: " + err.Error()
		}
		if truth != matcher.TruthTrue {
			if reason != "" {
				return false, "release requirement predicate not satisfied: " + reason
			}
			return false, "release requirement predicate not satisfied"
		}
	}
	return true, ""
}

func hostAppliedAnyInRelease(dims matcher.DimMap, extraApplied map[string]struct{}, entryIDs []string) bool {
	if len(entryIDs) == 0 {
		return false
	}
	appSet := matcher.AppliedSet(dims)
	for _, eid := range entryIDs {
		if _, ok := appSet[eid]; ok {
			return true
		}
		if _, ok := extraApplied[eid]; ok {
			return true
		}
	}
	return false
}

// fleetPass is the result of one fleet evaluation: the per-host release
// selection and assignment, the per-release canary-admitted wave candidates,
// and the per-host selection hint the request path re-validates. The candidates
// let the per-host pass recompute one host's campaign against fresh dims
// without re-evaluating the whole fleet.
type fleetPass struct {
	evals      map[string]hostReleaseEval
	waves      map[string][]string
	selections map[string]releaseSelectionHint
}

// hostReleaseFacts is one host's share of one release in the fleet pass.
type hostReleaseFacts struct {
	predsOK       bool
	predReason    string
	needsCampaign bool
	satisfied     bool
	appliedInRel  bool
	inCanary      bool
	blocked       *matcher.Ineligible
}

// inWavePool reports whether the host competes for a canary/fleetCap wave slot.
// A host that fails the Release predicates is not in the campaign: it must not
// consume a wave slot.
func (f hostReleaseFacts) inWavePool() bool {
	return f.predsOK && (f.needsCampaign || f.appliedInRel)
}

// releaseEntrySet is the set of entry IDs the release requires.
func releaseEntrySet(rel store.OpenRelease) map[string]struct{} {
	set := make(map[string]struct{}, len(rel.EntryIDs))
	for _, eid := range rel.EntryIDs {
		set[eid] = struct{}{}
	}
	return set
}

// hostReleaseFactsFor evaluates one host against one release: the release
// predicates, whether the release would add steps, whether the host is already
// satisfied, and the P16 blocked reason. The fleet pass and the per-host pass
// share it so both agree on campaign membership.
func hostReleaseFactsFor(
	dims matcher.DimMap,
	entries []matcher.Entry,
	rel store.OpenRelease,
	relEntries map[string]struct{},
	pol policy.ReleasePolicy,
	applied map[string]struct{},
	hostID string,
	vocab *matcher.Vocabulary,
) (hostReleaseFacts, error) {
	facts := hostReleaseFacts{
		inCanary: policy.HostInCanary(rel.ReleaseID, hostID, pol.CanaryPercent),
	}
	facts.predsOK, facts.predReason = evalReleasePredicates(vocab, rel.Predicates, dims)
	noCampPlan, err := matcher.BuildPlanVocab(vocab, dims, entries, nil)
	if err != nil {
		return facts, err
	}
	unrestricted, err := matcher.BuildPlanVocab(vocab, dims, entries, rel.EntryIDs)
	if err != nil {
		return facts, err
	}
	needsCamp := len(unrestricted.Steps) > len(noCampPlan.Steps)
	if !needsCamp {
		for _, st := range unrestricted.Steps {
			if _, inRel := relEntries[st.ID]; inRel {
				needsCamp = true
				break
			}
		}
	}
	facts.needsCampaign = needsCamp
	blockedInRel := false
	for _, inel := range unrestricted.Ineligible {
		if _, inRel := relEntries[inel.EntryID]; inRel {
			blockedInRel = true
			// P16: hosts fenced out of the release by entry requires (e.g.
			// Agent below the floor) must stay visible with the reason even
			// when they never enter the campaign wave.
			blockedCopy := inel
			facts.blocked = &blockedCopy
			break
		}
	}
	facts.satisfied = facts.predsOK && !needsCamp && !blockedInRel
	facts.appliedInRel = hostAppliedAnyInRelease(dims, applied, rel.EntryIDs)
	return facts, nil
}

// evaluateReleasesAcrossFleet evaluates open releases (with Wave Cap + Canary + standalone predicates)
// across all hosts in memory without per-host DB queries. Satisfied hosts remain satisfied and never
// flip to ineligible due to canaryPercent or fleetCap.
func evaluateReleasesAcrossFleet(
	hosts []store.HostSnapshotRow,
	entries []matcher.Entry,
	releases []store.OpenRelease,
	appliedByHost map[string]map[string]struct{},
	observationsByHost map[string][]supply.Observation,
) (fleetPass, error) {
	return evaluateReleasesAcrossFleetWithFilter(hosts, entries, releases, appliedByHost, observationsByHost, nil, matcher.DefaultVocabulary())
}

// evaluateReleasesAcrossFleetWithFilter is the fleet pass against an explicit
// evaluation vocabulary (C5/M2: the active catalog revision). The pre-v3
// compatibility fence is unchanged: it stays the floor identity carried by
// supply.ResolverInput.CurrentVocabulary, never this vocabulary.
func evaluateReleasesAcrossFleetWithFilter(
	hosts []store.HostSnapshotRow,
	entries []matcher.Entry,
	releases []store.OpenRelease,
	appliedByHost map[string]map[string]struct{},
	observationsByHost map[string][]supply.Observation,
	allowedByHost map[string]map[string]supply.ProviderIdentity,
	vocab *matcher.Vocabulary,
) (fleetPass, error) {
	return evaluateReleasesAcrossFleetWithPacing(hosts, entries, releases, appliedByHost, observationsByHost, allowedByHost, vocab, nil)
}

// evaluateReleasesAcrossFleetWithPacing is the fleet pass with the O4 pacing
// projection. A nil pacing disables the pacing/backoff gates (kill switch,
// tests, simulation) while canary/fleetCap are unchanged. The pass stays
// read-only (I4): pacing is loaded by the caller and never written here.
func evaluateReleasesAcrossFleetWithPacing(
	hosts []store.HostSnapshotRow,
	entries []matcher.Entry,
	releases []store.OpenRelease,
	appliedByHost map[string]map[string]struct{},
	observationsByHost map[string][]supply.Observation,
	allowedByHost map[string]map[string]supply.ProviderIdentity,
	vocab *matcher.Vocabulary,
	pacingByRelease *fleetPacing,
) (fleetPass, error) {
	if vocab == nil {
		vocab = matcher.DefaultVocabulary()
	}
	dimsByHost := make(map[string]matcher.DimMap, len(hosts))
	hasState := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if hasObservedState(h.State) {
			hasState[h.HostID] = true
			dimsByHost[h.HostID] = dimsFromStateWithAppliedFiltered(h.State, appliedByHost[h.HostID], observationsByHost[h.HostID], allowedByHost[h.HostID])
		}
	}

	factsByRelease := make([][]hostReleaseFacts, len(releases))
	policies := make([]policy.ReleasePolicy, len(releases))
	for ri := range releases {
		rel := releases[ri]
		pol, err := policy.ParseReleasePolicy(rel.Policy)
		if err != nil {
			return fleetPass{}, err
		}
		policies[ri] = pol
		relEntries := releaseEntrySet(rel)
		facts := make([]hostReleaseFacts, len(hosts))
		for hi := range hosts {
			h := hosts[hi]
			if !hasState[h.HostID] {
				continue
			}
			f, err := hostReleaseFactsFor(dimsByHost[h.HostID], entries, rel, relEntries, pol, appliedByHost[h.HostID], h.HostID, vocab)
			if err != nil {
				return fleetPass{}, err
			}
			facts[hi] = f
		}
		factsByRelease[ri] = facts
	}

	// Per-host selection: the oldest predicate-true release the host is not
	// satisfied for, else the oldest predicate-true release, else the oldest
	// open release. A host without ObservedState keeps no release identity.
	selected := make([]int, len(hosts))
	selections := make(map[string]releaseSelectionHint, len(hosts))
	hostFacts := make([]hostReleaseFacts, len(releases))
	for hi := range hosts {
		selected[hi] = -1
		h := hosts[hi]
		if !hasState[h.HostID] {
			continue
		}
		for ri := range releases {
			hostFacts[ri] = factsByRelease[ri][hi]
		}
		idx := selectReleaseIndex(hostFacts)
		selected[hi] = idx
		if idx >= 0 {
			selections[h.HostID] = releaseSelectionHint{
				releaseID: releases[idx].ReleaseID,
				dimsHash:  dimsHash(dimsByHost[h.HostID]),
			}
		}
	}

	// Wave pools are per release and scoped to the hosts selected for it: a
	// host campaigning release A never consumes a canary/fleetCap slot of
	// release B. The candidate list is kept so the per-host pass can re-apply
	// the fleet-wide admission to a host whose own dims changed.
	waves := make(map[string][]string, len(releases))
	waveAllowed := make([]map[string]struct{}, len(releases))
	for ri := range releases {
		rel := releases[ri]
		var candidates []string
		for hi := range hosts {
			if selected[hi] != ri {
				continue
			}
			f := factsByRelease[ri][hi]
			if f.inWavePool() && f.inCanary {
				candidates = append(candidates, hosts[hi].HostID)
			}
		}
		waves[rel.ReleaseID] = candidates
		waveAllowed[ri] = policy.ApplyFleetCap(policy.OrderHostsForRelease(rel.ReleaseID, candidates), policies[ri].FleetCap)
	}

	out := make(map[string]hostReleaseEval, len(hosts))
	for hi := range hosts {
		h := hosts[hi]
		if !hasState[h.HostID] {
			out[h.HostID] = hostReleaseEval{}
			continue
		}
		ev := hostReleaseEval{}
		if ri := selected[hi]; ri >= 0 {
			rel := releases[ri]
			f := factsByRelease[ri][hi]
			ev.releaseID = rel.ReleaseID
			ev.releaseEntryIDs = append([]string{}, rel.EntryIDs...)
			if !f.predsOK {
				ev.unmetPredReason = f.predReason
			}
			if f.blocked != nil {
				blockedCopy := *f.blocked
				ev.blockedIneligible = &blockedCopy
			}
			// A blocked release keeps the host (P16 reason) instead of
			// skipping to a younger one, so it never reaches this campaign
			// branch either.
			capAdmitted := true
			if policies[ri].FleetCap > 0 {
				_, capAdmitted = waveAllowed[ri][h.HostID]
			}
			campaign, policyReason, override := releaseCampaign(
				f, rel, f.inCanary, capAdmitted, pacingByRelease.admissionFor(rel.ReleaseID, h.HostID))
			ev.campaign = campaign
			ev.policyReason = policyReason
			if override != nil {
				ev.overrideKind = override.Kind
				ev.overrideReason = override.Reason
				ev.overrideExpiresAt = override.ExpiresAt
			}
		}
		if ev.campaign == nil {
			ev.campaign = []string{}
		}
		ev.plan = finalizeHostPlan(vocab, dimsByHost[h.HostID], entries, ev.campaign, ev.unmetPredReason, ev.policyReason, ev.blockedIneligible)
		out[h.HostID] = ev
	}
	return fleetPass{evals: out, waves: waves, selections: selections}, nil
}

// noteFleetEval records one fleet-wide evaluation and how many hosts it loaded.
// /due and the parameters read model each evaluate the whole fleet, so the
// ratio is the O(fleet)-per-request cost evidence used by the load test.
func (s *Server) noteFleetEval(hosts int) {
	if s == nil || s.Metrics == nil {
		return
	}
	s.Metrics.Inc("relando_engine_fleet_evals_total")
	s.Metrics.Add("relando_engine_fleet_eval_hosts_total", int64(hosts))
}

// computeHostEvalFiltered is the uncached per-request fleet evaluation. It is
// kept as the reference implementation for the parity tests: the cached path
// (fleetSnapshotFor + hostPlanInputsForState) must produce the same plans and
// ineligible reasons, modulo the documented matcher-only campaign
// normalization. Production reads use the snapshot.
func (s *Server) computeHostEvalFiltered(ctx context.Context, hostID string, releaseFilter *uuid.UUID, allowedByHost map[string]map[string]supply.ProviderIdentity) (hostReleaseEval, error) {
	// The reference path evaluates against the same serving revision as the
	// snapshot path it is compared with.
	_, _, _, vocab, err := s.loadServingCatalog(ctx)
	if err != nil {
		return hostReleaseEval{}, err
	}
	rows, err := s.DB.ListCatalog(ctx, "")
	if err != nil {
		return hostReleaseEval{}, err
	}
	entries, err := store.EntriesAsMatcher(store.LatestActiveCatalog(rows))
	if err != nil {
		return hostReleaseEval{}, err
	}
	hosts, err := s.DB.ListHosts(ctx)
	if err != nil {
		return hostReleaseEval{}, err
	}
	s.noteFleetEval(len(hosts))
	releases, err := s.DB.ListOpenReleases(ctx)
	if err != nil {
		return hostReleaseEval{}, err
	}
	releases = filterOpenReleases(releases, releaseFilter)
	appliedByHost, err := s.DB.ListAppliedEntriesByHost(ctx)
	if err != nil {
		return hostReleaseEval{}, err
	}
	observationsByHost, err := s.DB.ListAllParameterObservations(ctx)
	if err != nil {
		return hostReleaseEval{}, err
	}
	pass, err := evaluateReleasesAcrossFleetWithFilter(hosts, entries, releases, appliedByHost, observationsByHost, allowedByHost, vocab)
	if err != nil {
		return hostReleaseEval{}, err
	}
	return pass.evals[hostID], nil
}

func (s *Server) getDue(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_due_requests_total")
	}
	hostID := r.PathValue("hostId")
	override, err := releaseOverrideFromQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// A `?release=` drill-down is read-only: it must not write the host supply
	// lock for another release or sync (cancel/re-create) the host's install
	// jobs for the selected release. The normal path stays side-effecting.
	readOnly := override != nil
	due, err := s.DB.LoadHostDueInputs(r.Context(), hostID)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrHostNotFound) {
			status = http.StatusNotFound
		}
		http.Error(w, err.Error(), status)
		return
	}
	s.noteCollectionStateMissing(due)
	snap, err := s.fleetSnapshotForHost(r.Context(), hostID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	in, err := s.hostPlanInputsForDue(r.Context(), hostID, due, snap, override)
	if err != nil {
		http.Error(w, err.Error(), releaseSelectionStatus(err))
		return
	}
	plan := in.plan
	// The Fleet projection classifies the matcher-only plan, exactly as the
	// fleet pass does; keep it before applyResolution filters supply-blocked
	// steps out of the /due response plan.
	fleetPlan := in.plan
	if !readOnly {
		// O5: record Agent /due activity for liveness at most once per minute.
		// The touch is best-effort and never fails the plan.
		s.touchHostDue(r.Context(), hostID)
	}
	catalog, err := snap.servingCatalog()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	resolution, err := s.resolveSupplyWithInputs(r.Context(), hostID, plan, in.releaseID, in.stateRaw, in.observations, in.dims, !readOnly,
		snap.catRows, snap.entries, snap.releases, snap.packs,
		hostLockHint{digest: due.HostLockDigest, known: due.HasHostLock},
		catalog, snap.servingVocabulary(), snap.admission, snap.providerStates)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	applyResolution(&plan, resolution)
	confirmedDigest := due.ConfirmedPlanDigest
	confirmedSupply := due.ConfirmedSupplyDigest

	var jobs []map[string]any
	if readOnly {
		// Return the host's current jobs untouched; the preview plan is
		// classified from them (a step with no job is queued-or-suggested).
		jobs, err = s.DB.ListInstallJobs(r.Context(), hostID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	} else {
		supplyMatch := confirmedSupply == resolution.EffectiveLockDigest
		if len(resolution.ReleaseLock.Parameters) == 0 {
			// No catalogued parameter closure: keep legacy confirmations working.
			supplyMatch = confirmedSupply == "" || supplyMatch
		}
		isConfirmed := !plan.PlanNeedsConfirm || (plan.PlanDigest != "" && confirmedDigest == plan.PlanDigest && supplyMatch)
		jobs, err = s.DB.SyncPlanInstallJobs(r.Context(), hostID, in.releaseID, plan.Steps, plan.PlanDigest, plan.PlanNeedsConfirm, isConfirmed)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	// Durable collection transition events: only the Agent-facing /due path
	// writes, after the plan jobs are synced. A `?release=` drill-down is
	// read-only, and the fleet pass / GET /parameters never reach this hook.
	// The collection digest stays informational (P14 unchanged); a write
	// failure is counted and logged, never returned.
	// The O3/O7/ops hints are loaded only on the Agent-facing path; a
	// `?release=` drill-down is read-only and must not read or write them.
	var dueHints store.HostDueHints
	if !readOnly {
		s.recordCollectionTransition(r.Context(), hostID, due, resolution.Collection, in.releaseID)
		// C6c follow-up: one read-only hint statement supplies the O3
		// projection, the O7 attention inputs and the ops jobs response
		// (terminal job, current projection, previous attention row, open
		// intents and non-terminal ops jobs). It is read after the job sync so
		// the terminal-job hint is exactly what LatestTerminalJob would
		// return, and before the projection write so the skip comparison sees
		// the persisted row. A failure is counted and logged, never returned:
		// the writers fall back to their own reads.
		hints, hintErr := s.DB.LoadHostDueHints(r.Context(), hostID)
		if hintErr != nil {
			s.noteHostProjectionError(hostID, store.HostProjectionSourceDue, hintErr)
			hints = store.HostDueHints{}
		}
		dueHints = hints
		// O3: persist the projected Fleet state after the jobs are synced. The
		// write is conditional in the store (zero writes in steady state) and
		// a failure never fails /due.
		proj := s.recordHostProjection(r.Context(), hostProjectionObservation{
			HostID:          hostID,
			State:           due.State,
			Plan:            fleetPlan,
			Collection:      resolution.Collection,
			Jobs:            jobs,
			ConfirmedDigest: confirmedDigest,
			Campaign:        in.campaign,
			ReleaseEntryIDs: in.releaseEntryIDs,
			ReleaseID:       in.releaseID,
			PolicyReason:    in.policyReason,
			Source:          store.HostProjectionSourceDue,
		}, hints)
		// O7: notify only a transition into attention. The attention set is
		// derived from the same facts the Fleet row renders; a steady /due
		// reads the previous set and writes nothing. This is the Agent-facing
		// path only (the `?release=` drill-down returned above).
		if proj.OK {
			hostRow, _ := snap.hostRow(hostID)
			s.recordHostNotifications(r.Context(), hostNotificationInput{
				HostID:           hostID,
				State:            proj.State,
				Plan:             fleetPlan,
				Collection:       resolution.Collection,
				Jobs:             jobs,
				Terminal:         proj.Terminal,
				HasTerminal:      proj.HasTerminal,
				ConfirmedDigest:  confirmedDigest,
				Campaign:         in.campaign,
				ReleaseEntryIDs:  in.releaseEntryIDs,
				PolicyReason:     in.policyReason,
				Health:           snap.hostHealth(hostID),
				LastSeenAt:       hostRow.LastSeenAt,
				PrevAttention:    hints.Attention,
				HasPrevAttention: hints.Loaded,
				OpenActions:      s.hostOpenActions(r.Context(), hostID, hints),
				Now:              time.Now().UTC(),
			})
		}
	}
	jobState := map[string]string{}
	for _, j := range jobs {
		if id, ok := j["entryId"].(string); ok {
			if st, ok := j["state"].(string); ok {
				jobState[id] = st
			}
		}
	}
	pendingConfirm := []matcher.Entry{}
	queuedOrSuggested := []matcher.Entry{}
	for _, step := range plan.Steps {
		if jobState[step.ID] == "pending-confirm" {
			pendingConfirm = append(pendingConfirm, step)
			continue
		}
		queuedOrSuggested = append(queuedOrSuggested, step)
	}
	var opsJobs []map[string]any
	if dueHints.Loaded {
		opsJobs = dueHints.OpsJobs
	} else {
		opsJobs, err = s.DB.ListOpsJobs(r.Context(), hostID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	enabledPacks := snap.packs
	if enabledPacks == nil {
		enabledPacks = []store.EnabledPack{}
	}
	stepsOut := plan.Steps
	if stepsOut == nil {
		stepsOut = []matcher.Entry{}
	}
	inelOut := plan.Ineligible
	if inelOut == nil {
		inelOut = []matcher.Ineligible{}
	}
	var confDigestPtr any
	if confirmedDigest != "" {
		confDigestPtr = confirmedDigest
	}
	var confSupplyPtr any
	if confirmedSupply != "" {
		confSupplyPtr = confirmedSupply
	}
	var probePlan any
	if len(resolution.ProbePlan.Requests) > 0 {
		probePlan = resolution.ProbePlan
	}
	revision, catalogSource := snap.catalogIdentity()
	writeJSON(w, http.StatusOK, map[string]any{
		"schemaVersion":         matcher.PredicateSchemaVersion,
		"releaseId":             in.releaseID,
		"plan":                  stepsOut,
		"planDigest":            plan.PlanDigest,
		"confirmedPlanDigest":   confDigestPtr,
		"confirmedSupplyDigest": confSupplyPtr,
		"planNeedsConfirm":      plan.PlanNeedsConfirm,
		"campaignEntryIds":      in.campaign,
		"ineligible":            inelOut,
		"pendingConfirm":        pendingConfirm,
		"queuedOrSuggested":     queuedOrSuggested,
		"installJobs":           jobs,
		"opsJobs":               opsJobs,
		"enabledPacks":          enabledPacks,
		"probePlan":             probePlan,
		"collection":            resolution.Collection,
		"supplyLockDigest":      resolution.EffectiveLockDigest,
		"vocabularyVersion":     matcher.VocabularyVersion,
		"vocabulary": vocabularyBlock{
			Revision: revision, Digest: revision, Source: catalogSource,
			FloorVersion: matcher.VocabularyVersion,
		},
	})
}

// getHostHistory is the Diagnosis drill-down: install jobs and ops jobs
// (terminal included) plus the audit trail touching the host.
func (s *Server) getHostHistory(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	jobs, err := s.DB.ListInstallJobsHistory(r.Context(), hostID, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	opsJobs, err := s.DB.ListOpsJobsHistory(r.Context(), hostID, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	events, err := s.DB.ListHostEvents(r.Context(), hostID, 50)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hostId":      hostID,
		"installJobs": jobs,
		"opsJobs":     opsJobs,
		"events":      events,
	})
}

func (s *Server) transitionJob(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_job_transitions_total")
	}
	hostID := r.PathValue("hostId")
	jobID, err := uuid.Parse(r.PathValue("jobId"))
	if err != nil {
		http.Error(w, "bad jobId", http.StatusBadRequest)
		return
	}
	var body struct {
		ToState       string    `json:"toState"`
		TransitionID  uuid.UUID `json:"transitionId"`
		ExitCode      *int      `json:"exitCode"`
		RebootPending bool      `json:"rebootPending"`
		Error         *string   `json:"error"`
		ErrorMessage  *string   `json:"errorMessage"`
		// O6 compensation evidence (additive; absent for pre-O6 Agents).
		CompensationStatus      string `json:"compensationStatus"`
		CompensationEvidenceURI string `json:"compensationEvidenceUri"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	errMsg := body.Error
	if errMsg == nil {
		errMsg = body.ErrorMessage
	}
	var comp *store.JobCompensation
	if body.CompensationStatus != "" {
		switch body.CompensationStatus {
		case "applied", "failed", "manual-recovery", "not-declared":
		default:
			http.Error(w, "invalid compensationStatus (fail-closed)", http.StatusBadRequest)
			return
		}
		comp = &store.JobCompensation{
			Status:      body.CompensationStatus,
			EvidenceURI: body.CompensationEvidenceURI,
		}
	}
	actor := s.actorFromRequest(r, hostID)

	// O1: a cancel is a job.cancel intent; a queued transition from a terminal
	// state is a job.retry intent. A normal step transition records no new
	// intent, but a terminal transition may complete outstanding ones.
	prevState, planDigest, jobReleaseID, _, err := s.DB.GetInstallJobPacingRef(r.Context(), hostID, jobID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var actionKind intent.Kind
	switch {
	case body.ToState == "cancelled":
		actionKind = intent.KindJobCancel
	case body.ToState == "queued" && (prevState == "failed" || prevState == "cancelled"):
		actionKind = intent.KindJobRetry
	}
	actionID := uuid.Nil
	if actionKind != "" {
		payloadDoc, _, docErr := intent.BuildDoc(map[string]any{
			"jobId": jobID.String(), "fromState": prevState, "toState": body.ToState,
			"planDigest": planDigest,
		})
		if docErr == nil {
			actionID, _ = s.recordOperatorAction(r.Context(), store.OperatorAction{
				Kind: actionKind, SubjectKind: intent.SubjectHost, SubjectID: hostID,
				RequestedBy: actor, ExpectedDigest: planDigest, PayloadDoc: payloadDoc,
			}, map[string]any{
				"hostId": hostID, "jobId": jobID.String(), "kind": string(actionKind),
				"fromState": prevState, "toState": body.ToState,
			})
		}
	}

	if err := s.DB.TransitionJobWithCompensation(r.Context(), hostID, jobID, body.TransitionID, body.ToState, body.ExitCode, body.RebootPending, errMsg, comp); err != nil {
		s.failOperatorAction(r.Context(), actionID, hostID, actor, "transition-rejected", err.Error())
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// O4 pacing/retry recording. Only a real state change counts: a repeated
	// transition id (or a repeated report of the same state) is a no-op, so a
	// retry failure is never counted twice. A pacing write failure is counted
	// and logged, never returned (D2).
	if prevState != body.ToState {
		at := time.Now().UTC()
		switch body.ToState {
		case "installing":
			s.recordRolloutStartOnTransition(r.Context(), hostID, jobID, jobReleaseID, at)
		case "failed":
			s.recordRetryFailureOnTransition(r.Context(), hostID, jobID, jobReleaseID, at)
		case "queued":
			if prevState == "failed" || prevState == "cancelled" {
				s.resetRetryOnManualRetry(r.Context(), hostID, jobReleaseID)
			}
		}
	}
	if actionID != uuid.Nil {
		switch actionKind {
		case intent.KindJobCancel:
			s.completeOperatorAction(r.Context(), actionID, hostID, intent.OutcomeCancelled, "job-cancelled", map[string]any{
				"jobId": jobID.String(), "toState": "cancelled",
			})
		case intent.KindJobRetry:
			s.ackOperatorAction(r.Context(), actionID, map[string]any{
				"jobId": jobID.String(), "toState": "queued",
			})
		}
	}
	s.completePlanConfirmIntents(r.Context(), hostID, jobID, body.ToState)
	_ = s.DB.Audit(r.Context(), actor, "job.transition", jobID.String(), body)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) confirmJob(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	jobID, err := uuid.Parse(r.PathValue("jobId"))
	if err != nil {
		http.Error(w, "bad jobId", http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, "")
	digest, err := s.DB.ConfirmJob(r.Context(), hostID, jobID, actor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.DB.Audit(r.Context(), actor, "job.confirm", jobID.String(), map[string]any{
		"hostId": hostID, "jobId": jobID.String(), "planDigest": digest,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "queued", "planDigest": digest})
}

func (s *Server) confirmHostPlan(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_plan_confirms_total")
	}
	hostID := r.PathValue("hostId")
	var body struct {
		PlanDigest string `json:"planDigest"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	plan, resolution, releaseID, _, err := s.hostPlanForConfirm(r.Context(), hostID, true)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	currentDigest := plan.PlanDigest
	if body.PlanDigest != "" && currentDigest != "" && body.PlanDigest != currentDigest {
		http.Error(w, fmt.Sprintf("planDigest mismatch: host plan changed to %s", currentDigest), http.StatusConflict)
		return
	}
	if currentDigest == "" {
		http.Error(w, "host has no current eligible plan to confirm (fail-closed)", http.StatusConflict)
		return
	}
	targetDigest := currentDigest
	actor := s.actorFromRequest(r, "")
	actionID := uuid.Nil
	if s.OperatorActions {
		payloadDoc, _, err := intent.BuildDoc(map[string]any{
			"planDigest":       targetDigest,
			"releaseId":        releaseID,
			"planLen":          len(plan.Steps),
			"supplyLockDigest": resolution.EffectiveLockDigest,
			"batch":            false,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		actionID, _ = s.recordOperatorAction(r.Context(), store.OperatorAction{
			Kind: intent.KindPlanConfirm, SubjectKind: intent.SubjectHost, SubjectID: hostID,
			RequestedBy: actor, ExpectedDigest: targetDigest, PayloadDoc: payloadDoc,
		}, map[string]any{
			"hostId": hostID, "planDigest": targetDigest, "releaseId": releaseID,
			"planLen": len(plan.Steps), "batch": false,
		})
	}
	// Ensure jobs exist so confirming from Portal before /due immediately queues them.
	if _, err := s.DB.SyncPlanInstallJobs(r.Context(), hostID, releaseID, plan.Steps, targetDigest, plan.PlanNeedsConfirm, false); err != nil {
		s.failOperatorAction(r.Context(), actionID, hostID, actor, "job-sync-failed", err.Error())
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var queued int64
	if actionID != uuid.Nil {
		queued, err = s.DB.ConfirmHostPlanWithIntent(r.Context(), hostID, targetDigest, resolution.EffectiveLockDigest, actor, actionID)
	} else {
		queued, err = s.DB.ConfirmHostPlan(r.Context(), hostID, targetDigest, resolution.EffectiveLockDigest, actor)
	}
	if err != nil {
		s.failOperatorAction(r.Context(), actionID, hostID, actor, "confirm-failed", err.Error())
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.DB.Audit(r.Context(), actor, "plan.confirm", hostID, map[string]any{
		"hostId": hostID, "planDigest": targetDigest, "supplyLockDigest": resolution.EffectiveLockDigest, "jobsQueued": queued,
	})
	response := map[string]any{
		"hostId":           hostID,
		"planDigest":       targetDigest,
		"supplyLockDigest": resolution.EffectiveLockDigest,
		"jobsQueued":       queued,
	}
	if actionID != uuid.Nil {
		response["actionId"] = actionID.String()
	}
	writeJSON(w, http.StatusOK, response)
}

func (s *Server) createOps(w http.ResponseWriter, r *http.Request) {
	var body struct {
		HostID      string             `json:"hostId"`
		ExecutorRef *store.ExecutorRef `json:"executorRef"`
		ArchiveURI  string             `json:"archiveUri"`
		ArchiveHash string             `json:"archiveHash"`
		Entrypoint  string             `json:"entrypoint"`
		RequestedBy string             `json:"requestedBy"`
		ParamsDoc   json.RawMessage    `json:"paramsDoc"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(body.ArchiveHash) != "" {
		norm := strings.ToLower(strings.TrimSpace(body.ArchiveHash))
		if err := s.verifyBlobExists(r.Context(), norm); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		body.ArchiveHash = norm
		if strings.TrimSpace(body.ArchiveURI) == "" {
			body.ArchiveURI = "/api/rm/v1/artifacts/" + norm + "/blob"
		}
	}
	actor := s.actorFromRequest(r, body.RequestedBy)
	actionID := uuid.Nil
	if s.OperatorActions {
		// The archive URI may carry a presigned query; only the hash and the
		// executor reference enter the intent payload (A7).
		payloadDoc, _, docErr := intent.BuildDoc(map[string]any{
			"hostId": body.HostID, "executorRef": body.ExecutorRef,
			"archiveHash": body.ArchiveHash, "entrypoint": body.Entrypoint,
		})
		if docErr == nil {
			actionID, _ = s.recordOperatorAction(r.Context(), store.OperatorAction{
				Kind: intent.KindOpsDispatch, SubjectKind: intent.SubjectHost, SubjectID: body.HostID,
				RequestedBy: actor, PayloadDoc: payloadDoc,
			}, map[string]any{
				"hostId": body.HostID, "executorRef": body.ExecutorRef,
				"archiveHash": body.ArchiveHash, "entrypoint": body.Entrypoint,
			})
		}
	}
	var id uuid.UUID
	var err error
	if actionID != uuid.Nil {
		id, err = s.DB.CreateOpsWithIntent(r.Context(), store.OpsCreate{
			HostID: body.HostID, ExecutorRef: body.ExecutorRef,
			ArchiveURI: body.ArchiveURI, ArchiveHash: body.ArchiveHash, Entrypoint: body.Entrypoint,
			RequestedBy: actor, ParamsDoc: body.ParamsDoc,
		}, actionID)
	} else {
		id, err = s.DB.CreateOps(r.Context(), store.OpsCreate{
			HostID: body.HostID, ExecutorRef: body.ExecutorRef,
			ArchiveURI: body.ArchiveURI, ArchiveHash: body.ArchiveHash, Entrypoint: body.Entrypoint,
			RequestedBy: actor, ParamsDoc: body.ParamsDoc,
		})
	}
	if err != nil {
		s.failOperatorAction(r.Context(), actionID, body.HostID, actor, "ops-create-failed", err.Error())
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = s.DB.Audit(r.Context(), actor, "ops.create", id.String(), body)
	response := map[string]any{"opsId": id}
	if actionID != uuid.Nil {
		response["actionId"] = actionID.String()
	}
	writeJSON(w, http.StatusCreated, response)
}

func (s *Server) listOps(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			http.Error(w, "bad limit", http.StatusBadRequest)
			return
		}
		limit = n
	}
	rows, err := s.DB.ListOps(r.Context(), limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) getOps(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("opsId"))
	if err != nil {
		http.Error(w, "bad opsId", http.StatusBadRequest)
		return
	}
	row, err := s.DB.GetOps(r.Context(), id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, row)
}

func (s *Server) transitionOps(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_ops_transitions_total")
	}
	id, err := uuid.Parse(r.PathValue("opsId"))
	if err != nil {
		http.Error(w, "bad opsId", http.StatusBadRequest)
		return
	}
	hostID, hostErr := s.DB.GetOpsHostID(r.Context(), id)
	if hostErr != nil {
		http.Error(w, hostErr.Error(), http.StatusBadRequest)
		return
	}
	if ident := identityFromContext(r.Context()); ident.Machine && ident.HostID != "" {
		if !ident.AllowsHost(hostID) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}
	var body struct {
		ToState     string `json:"toState"`
		EvidenceURI string `json:"evidenceUri"`
		// Phase is the O6 self-update detail (staged|applying|healthy|
		// rolled-back|failed). Other OpsJobs leave it empty.
		Phase string `json:"phase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.DB.TransitionOpsWithPhase(r.Context(), id, body.ToState, body.EvidenceURI, body.Phase); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, "agent")
	_ = s.DB.Audit(r.Context(), actor, "ops.transition", id.String(), body)
	// O7: a self-update rollback is an event, not a per-host attention
	// transition: the signed two-phase flow reports phase=rolled-back once. The
	// dedupe index absorbs a repeated phase while the row is unacked.
	if body.Phase == "rolled-back" {
		s.notifyAgentRolledBack(r.Context(), hostID)
	}
	if s.OperatorActions && terminalJobState(body.ToState) {
		if n, err := s.DB.CompleteOpsDispatchIntentsForOps(r.Context(), hostID, id, body.ToState); err != nil {
			log.Printf("operator action: ops dispatch completion for %s/%s: %v", hostID, id, err)
		} else if n > 0 && s.Metrics != nil {
			s.Metrics.Add("relando_engine_operator_action_completed_total", int64(n))
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) listExtensions(w http.ResponseWriter, r *http.Request) {
	rows, err := s.DB.ListExtensionGallery(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) pinExtension(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_extension_pins_total")
	}
	packID := r.PathValue("packId")
	if packID == "" {
		http.Error(w, "packId required", http.StatusBadRequest)
		return
	}
	var body struct {
		PinnedRev int    `json:"pinnedRev"`
		Enabled   bool   `json:"enabled"`
		UpdatedBy string `json:"updatedBy"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.Enabled {
		asset, err := s.DB.GetExecutor(r.Context(), packID, body.PinnedRev)
		if err != nil {
			http.Error(w, fmt.Sprintf("pack %s@%d not in executor asset registry", packID, body.PinnedRev), http.StatusBadRequest)
			return
		}
		if err := s.verifyBlobExists(r.Context(), asset.ContentHash); err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		// C5/M4: a pack whose parameter edges are all non-admitted cannot be
		// enabled. Pinning never admits an edge, so a revoked edge stays
		// revoked and a proposed one stays inert.
		proposed, blocked, err := s.pinAdmissionGate(r.Context(), packID, body.PinnedRev)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if blocked {
			writeAdmissionError(w, http.StatusConflict, "no-admitted-edge",
				fmt.Sprintf("pack %s@%d declares no admitted parameter edge (fail-closed)", packID, body.PinnedRev),
				map[string]any{"proposed": proposed})
			return
		}
	}
	actor := s.actorFromRequest(r, body.UpdatedBy)
	pin := store.ExtensionPin{
		PackID: packID, PinnedRev: body.PinnedRev, Enabled: body.Enabled, UpdatedBy: &actor,
	}
	if _, err := s.DB.UpsertExtensionPin(r.Context(), pin); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.invalidateFleetCache()
	_ = s.DB.Audit(r.Context(), actor, "extension.pin", packID, pin)
	writeJSON(w, http.StatusOK, pin)
}

// fleetRowState resolves the §3.6 FleetView state for one host:
// activity states (installing, reboot-pending, failed, pending-confirm,
// queued, lease-held) take precedence over alignment states
// (satisfied, partial, missing, ineligible, collecting).
func fleetRowState(
	h store.HostSnapshotRow,
	plan matcher.PlanResult,
	collection supply.CollectionState,
	jobs []map[string]any,
	term store.TerminalJobSummary,
	hasTerminal bool,
	confirmedDigest string,
	campaign []string,
	releaseEntryIDs []string,
) (string, string) {
	trimmed := strings.TrimSpace(string(h.State))
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return "missing", "no ObservedState reported"
	}
	var installing, rebootPending, pendingConfirm, queued bool
	for _, j := range jobs {
		switch j["state"] {
		case "installing":
			installing = true
		case "pending-confirm":
			pendingConfirm = true
		case "queued":
			queued = true
		}
		if bp, ok := j["rebootPending"].(bool); ok && bp {
			rebootPending = true
		}
	}
	if installing {
		return "installing", ""
	}
	if rebootPending || obsRebootPending(h.State) {
		return "reboot-pending", ""
	}
	// If no active jobs have superseded a recent failure and the host hasn't converged past it, surface failed.
	if latestJobFailedInPlan(term, hasTerminal, plan, releaseEntryIDs) && !pendingConfirm && !queued {
		rsn := term.ErrorMessage
		if rsn == "" && term.ExitCode != nil {
			rsn = fmt.Sprintf("exit code %d", *term.ExitCode)
		}
		return "failed", rsn
	}
	if pendingConfirm {
		return "pending-confirm", ""
	}
	if queued {
		return "queued", ""
	}
	isPlanConfirmed := planIsConfirmed(plan, confirmedDigest)
	if plan.PlanNeedsConfirm && !isPlanConfirmed {
		return "pending-confirm", ""
	}
	if isPlanConfirmed && len(plan.Steps) > 0 {
		return "queued", ""
	}
	if obsInstallingJobID(h.State) != "" {
		return "lease-held", ""
	}
	// Collection phase (D11): a plan that is empty only because collectable
	// observations are missing/stale/error reads `collecting`, not
	// `ineligible`. Activity states above still win, and a host that still has
	// steps stays `partial` with the collecting badge. Collecting entries are
	// never reported as ineligible, so the reason names the first requirement.
	if len(plan.Steps) == 0 && collection.State == supply.CollectionCollecting {
		return "collecting", collectionRowReason(collection)
	}
	if len(plan.Ineligible) > 0 && len(plan.Steps) == 0 {
		inel := preferredIneligible(plan.Ineligible, campaign)
		reason := inel.Reason
		if inel.EntryID != "" {
			reason = inel.EntryID + ": " + reason
		}
		return "ineligible", reason
	}
	if len(plan.Steps) > 0 {
		return "partial", ""
	}
	return "satisfied", ""
}

// preferredIneligible explains the host's state with the most relevant reason:
// a campaign entry first, then a requires failure (a real blocker), then any
// unknown-dimension note from an unrelated catalog entry.
func preferredIneligible(items []matcher.Ineligible, campaign []string) matcher.Ineligible {
	if len(items) == 0 {
		return matcher.Ineligible{}
	}
	if len(campaign) > 0 {
		inCampaign := make(map[string]struct{}, len(campaign))
		for _, id := range campaign {
			inCampaign[id] = struct{}{}
		}
		for _, item := range items {
			if _, ok := inCampaign[item.EntryID]; ok {
				return item
			}
		}
	}
	for _, item := range items {
		if strings.HasPrefix(item.Reason, "requires") {
			return item
		}
	}
	return items[0]
}

func obsInstallingJobID(raw json.RawMessage) string {
	var obs struct {
		InstallingJobID *string `json:"installingJobId"`
	}
	_ = json.Unmarshal(raw, &obs)
	if obs.InstallingJobID != nil {
		return *obs.InstallingJobID
	}
	return ""
}

func obsRebootPending(raw json.RawMessage) bool {
	var obs struct {
		RebootPending bool `json:"rebootPending"`
	}
	_ = json.Unmarshal(raw, &obs)
	return obs.RebootPending
}

func (s *Server) fleetSnapshot(r *http.Request, releaseFilter *uuid.UUID, stateFilter, livenessFilter map[string]struct{}) (any, error) {
	ctx := r.Context()
	// The fleet pass is cached; every stream tick and page load reuses it.
	snap, err := s.fleetSnapshotFor(ctx, releaseFilter)
	if err != nil {
		return nil, err
	}
	// Install jobs are read per request: job state changes without a
	// control-plane mutation, so it is not part of the snapshot.
	activeJobsByHost, latestTermByHost, confirmedByHost, err := s.DB.BulkFleetJobs(ctx)
	if err != nil {
		return nil, err
	}
	// O3 state age: one bulk read per fleet request, never inside the cached
	// fleet pass (I4). A missing table degrades to an empty map in the store.
	stateCurrent, err := s.DB.BulkHostStateCurrent(ctx)
	if err != nil {
		return nil, err
	}
	// O1 open intents are also read per request (never cached): an ack/complete
	// changes without a control-plane mutation. A missing table degrades to an
	// empty projection (rollback before migration 017).
	openActionsByHost, err := s.DB.BulkOpenOperatorActions(ctx)
	if err != nil {
		return nil, err
	}

	type row struct {
		HostID string `json:"hostId"`
		// ReleaseID is the per-host release selected by the deterministic
		// oldest-matching rule (additive; the Agent ignores it).
		ReleaseID       string `json:"releaseId,omitempty"`
		State           string `json:"state"`
		Reason          string `json:"reason,omitempty"`
		PlanLen         int    `json:"planLen"`
		PlanDigest      string `json:"planDigest,omitempty"`
		NeedsConf       bool   `json:"planNeedsConfirm"`
		LastSeenAt      string `json:"lastSeenAt,omitempty"`
		Stale           bool   `json:"stale,omitempty"`
		StaleForSeconds int64  `json:"staleForSeconds,omitempty"`
		// O3 state age. stateSince is the durable projection's `since` when it
		// describes this row; otherwise it falls back to the oldest active job,
		// then the last report. Both fields are omitted when no source exists.
		StateSince          string `json:"stateSince,omitempty"`
		StateAgeSeconds     *int64 `json:"stateAgeSeconds,omitempty"`
		OldestJobAgeSeconds int64  `json:"oldestJobAgeSeconds,omitempty"`
		JobStuck            bool   `json:"jobStuck,omitempty"`
		// Collection phase (D11). Additive: a host without collection
		// requirements keeps its previous state and reason.
		Collecting             bool   `json:"collecting,omitempty"`
		CollectionState        string `json:"collectionState,omitempty"`
		CollectionRequirements int    `json:"collectionRequirements,omitempty"`
		CollectionDigest       string `json:"collectionDigest,omitempty"`
		CollectingEntries      int    `json:"collectingEntries,omitempty"`
		// O5 health/progress projection. liveness is always present (never /
		// unknown are explicit); the other fields are omitted when unreported.
		Liveness           string `json:"liveness"`
		HealthAgeSeconds   int64  `json:"healthAgeSeconds,omitempty"`
		TickLagSeconds     *int   `json:"tickLagSeconds,omitempty"`
		QueueDepth         *int   `json:"queueDepth,omitempty"`
		ProgressStepIndex  *int   `json:"progressStepIndex,omitempty"`
		ProgressStepTotal  *int   `json:"progressStepTotal,omitempty"`
		ProgressLabel      string `json:"progressLabel,omitempty"`
		ProgressAgeSeconds int64  `json:"progressAgeSeconds,omitempty"`
		ProgressStuck      bool   `json:"progressStuck,omitempty"`
		// O6 compensation evidence from the latest terminal job.
		CompensationStatus      string `json:"compensationStatus,omitempty"`
		CompensationEvidenceURI string `json:"compensationEvidenceUri,omitempty"`
		// O1 open operator intent (additive; omitted when none). The oldest
		// open/acknowledged intent is the representative; actionStuck is true
		// when any intent is stuck.
		OpenActionKind       string `json:"openActionKind,omitempty"`
		OpenActionStatus     string `json:"openActionStatus,omitempty"`
		OpenActionAgeSeconds int64  `json:"openActionAgeSeconds,omitempty"`
		ActionStuck          bool   `json:"actionStuck,omitempty"`
		// O2 nextaction-v1 projection (spec §5). Additive: the Queue is a
		// client-side view over these fields; attentionReasons is omitted when
		// the set is empty.
		NextAction         string   `json:"nextAction"`
		NextActionReason   string   `json:"nextActionReason"`
		NextActionSince    string   `json:"nextActionSince,omitempty"`
		NextActionPriority int      `json:"nextActionPriority"`
		AttentionReasons   []string `json:"attentionReasons,omitempty"`
		// O4 pacing admission (additive). policyReason is the blocking gate
		// (canary|fleetCap|pacing|backoff|retry-exhausted); an admitted
		// override leaves it empty and sets overrideKind/Reason/ExpiresAt.
		PolicyReason      string `json:"policyReason,omitempty"`
		OverrideKind      string `json:"overrideKind,omitempty"`
		OverrideReason    string `json:"overrideReason,omitempty"`
		OverrideExpiresAt string `json:"overrideExpiresAt,omitempty"`
	}
	out := make([]row, 0, len(snap.hosts))
	now := time.Now().UTC()
	for _, h := range snap.hosts {
		lastSeenAt, stale, staleForSeconds := s.staleRowFields(h.LastSeenAt)
		ev := snap.evals[h.HostID]
		jobs := activeJobsByHost[h.HostID]
		term, hasTerm := latestTermByHost[h.HostID]
		confDigest := confirmedByHost[h.HostID]
		collection := snap.collection[h.HostID]

		st, reason := fleetRowState(h, ev.plan, collection, jobs, term, hasTerm, confDigest, ev.campaign, ev.releaseEntryIDs)
		if len(stateFilter) > 0 {
			if _, ok := stateFilter[st]; !ok {
				continue
			}
		}
		var healthPtr *store.HostHealth
		if health, ok := snap.health[h.HostID]; ok {
			healthCopy := health
			healthPtr = &healthCopy
		}
		liveness, healthAge := deriveLiveness(healthPtr, h.LastSeenAt, now, s.StaleAfter)
		if len(livenessFilter) > 0 {
			if _, ok := livenessFilter[liveness]; !ok {
				continue
			}
		}
		oldestJobAt := oldestActiveJobAt(jobs)
		oldestJobAgeSeconds, jobStuck := s.jobAgeFieldsAt(oldestJobAt)
		progress := progressProjection(jobs, now, s.ProgressStuckAfter)
		var tickLag, queueDepth *int
		if healthPtr != nil {
			tickLag = healthPtr.TickLagSeconds
			queueDepth = healthPtr.QueueDepth
		}
		// O1 open intents: the oldest open/acknowledged intent is the
		// representative; actionStuck is true when any intent is stuck.
		openActions := openActionsByHost[h.HostID]
		var openKind, openStatus string
		var openAge int64
		var actionStuck bool
		if len(openActions) > 0 {
			openKind, openStatus, openAge, actionStuck = summarizeOpenActions(openActions, now, s.ActionStuckAfter, s.ActionAckStuckAfter)
		}
		// O3 durable projection: stateSince is the exact state entry time when
		// the projection describes this row. O2 passes it to nextaction-v1 so the
		// action's "since" agrees with the row's state age; rows without a
		// projection keep the core §5.4 fallback chain.
		current, hasCurrent := stateCurrent[h.HostID]
		projectionSince := fleetProjectionSince(current, hasCurrent, st, ev.releaseID)
		// O2 next action: every fact comes from the values this row renders,
		// so the action and the row cannot disagree.
		nextAction := projectNextAction(nextActionInput{
			state:           st,
			stateReason:     reason,
			plan:            ev.plan,
			campaign:        ev.campaign,
			collection:      collection,
			policyReason:    ev.policyReason,
			liveness:        liveness,
			stale:           stale,
			jobStuck:        jobStuck,
			progressStuck:   progress.stuck,
			actionStuck:     actionStuck,
			terminal:        term,
			hasTerminal:     hasTerm,
			releaseEntryIDs: ev.releaseEntryIDs,
			confirmedDigest: confDigest,
			activeJobs:      jobs,
			openActions:     openActions,
			lastSeenAt:      h.LastSeenAt,
			stateSince:      projectionSince,
			now:             now,
		})
		// A release-filtered view answers "how does this host relate to release
		// X", not "which release did the queue select": reporting X for every
		// met host would read as a per-host selection. Omit it there.
		releaseID := ev.releaseID
		if releaseFilter != nil {
			releaseID = ""
		}
		stateSince, stateAgeSeconds := fleetStateSince(
			current, hasCurrent, st, ev.releaseID, oldestJobAt, h.LastSeenAt, now,
		)
		r := row{
			HostID: h.HostID, ReleaseID: releaseID, State: st, Reason: reason,
			PlanLen: len(ev.plan.Steps), PlanDigest: ev.plan.PlanDigest, NeedsConf: ev.plan.PlanNeedsConfirm,
			LastSeenAt: lastSeenAt, Stale: stale, StaleForSeconds: staleForSeconds,
			StateSince: stateSince, StateAgeSeconds: stateAgeSeconds,
			OldestJobAgeSeconds: oldestJobAgeSeconds, JobStuck: jobStuck,
			Collecting:             collection.State == supply.CollectionCollecting,
			CollectionState:        collection.State,
			CollectionRequirements: len(collection.Requirements),
			CollectionDigest:       collection.Digest,
			CollectingEntries:      len(collection.Entries),
			Liveness:               liveness,
			HealthAgeSeconds:       healthAge,
			TickLagSeconds:         tickLag,
			QueueDepth:             queueDepth,
			ProgressStepIndex:      progress.stepIndex,
			ProgressStepTotal:      progress.stepTotal,
			ProgressLabel:          progress.label,
			ProgressAgeSeconds:     progress.ageSeconds,
			ProgressStuck:          progress.stuck,
			PolicyReason:           ev.policyReason,
			OverrideKind:           ev.overrideKind,
			OverrideReason:         ev.overrideReason,
			NextAction:             string(nextAction.Code),
			NextActionReason:       nextAction.Reason,
			NextActionPriority:     nextAction.Priority,
		}
		if ev.overrideExpiresAt != nil {
			r.OverrideExpiresAt = ev.overrideExpiresAt.UTC().Format(time.RFC3339)
		}
		if hasTerm {
			r.CompensationStatus = term.CompensationStatus
			r.CompensationEvidenceURI = term.CompensationEvidenceURI
		}
		if openKind != "" {
			r.OpenActionKind, r.OpenActionStatus = openKind, openStatus
			r.OpenActionAgeSeconds, r.ActionStuck = openAge, actionStuck
		}
		if !nextAction.NextActionSince.IsZero() {
			r.NextActionSince = nextAction.NextActionSince.UTC().Format(time.RFC3339)
		}
		if len(nextAction.AttentionReasons) > 0 {
			r.AttentionReasons = make([]string, len(nextAction.AttentionReasons))
			for i, attention := range nextAction.AttentionReasons {
				r.AttentionReasons[i] = string(attention)
			}
		}
		out = append(out, r)
	}
	return map[string]any{"hosts": out, "at": now}, nil
}

// oldestActiveJobAt returns the oldest non-terminal job timestamp, or the zero
// time when the host has no timestamped active job.
func oldestActiveJobAt(jobs []map[string]any) time.Time {
	var oldest time.Time
	for _, j := range jobs {
		ts, ok := j["updatedAt"].(time.Time)
		if !ok || ts.IsZero() {
			continue
		}
		if oldest.IsZero() || ts.Before(oldest) {
			oldest = ts
		}
	}
	return oldest
}

func (s *Server) jobAgeFields(jobs []map[string]any) (int64, bool) {
	return s.jobAgeFieldsAt(oldestActiveJobAt(jobs))
}

func (s *Server) jobAgeFieldsAt(oldest time.Time) (int64, bool) {
	if oldest.IsZero() {
		return 0, false
	}
	age := time.Since(oldest)
	if age < 0 {
		age = 0
	}
	secs := int64(age.Seconds())
	stuck := s.JobStuckAfter > 0 && age > s.JobStuckAfter
	return secs, stuck
}

// fleetProjectionSince returns the durable projection's `since` when it
// describes this exact row (same projected state and per-host release); the
// zero time means the projection is missing or stale, and callers apply their
// documented fallback.
func fleetProjectionSince(
	current store.HostStateCurrent,
	hasCurrent bool,
	state, releaseID string,
) time.Time {
	if hasCurrent && current.State == state && current.ReleaseID == releaseID {
		return current.Since
	}
	return time.Time{}
}

// fleetStateSince resolves the O3 state age for one Fleet row.
//
// The durable projection is authoritative when it describes this row: same
// projected state and same per-host release (the release-filtered view asks a
// release-scoped question, so a projection for another release must not lend
// its timestamp). A disagreement means the projection has not caught up with
// the live row (a fail-open write failure or a newly selected release), so the
// row falls back to the oldest active job and then the last report, exactly as
// when the projection is missing. The fallback never invents a state: it only
// picks the oldest available timestamp.
func fleetStateSince(
	current store.HostStateCurrent,
	hasCurrent bool,
	state, releaseID string,
	oldestJobAt time.Time,
	lastSeen *time.Time,
	now time.Time,
) (string, *int64) {
	since := fleetProjectionSince(current, hasCurrent, state, releaseID)
	if since.IsZero() {
		since = oldestJobAt
	}
	if since.IsZero() && lastSeen != nil {
		since = *lastSeen
	}
	if since.IsZero() {
		return "", nil
	}
	since = since.UTC()
	age := now.Sub(since)
	if age < 0 {
		age = 0
	}
	secs := int64(age.Seconds())
	return since.Format(time.RFC3339), &secs
}

func (s *Server) staleRowFields(lastSeen *time.Time) (string, bool, int64) {
	if lastSeen == nil || lastSeen.IsZero() {
		return "", false, 0
	}
	at := lastSeen.UTC().Format(time.RFC3339)
	if s.StaleAfter <= 0 {
		return at, false, 0
	}
	age := time.Since(lastSeen.UTC())
	if age <= s.StaleAfter {
		return at, false, 0
	}
	return at, true, int64(age.Seconds())
}

func releaseFilterFromQuery(r *http.Request) (*uuid.UUID, error) {
	raw := r.URL.Query().Get("releaseId")
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

// releaseOverrideFromQuery parses the optional `?release=` drill-down selector
// on /due and GET /hosts/{id}/parameters. It is an operator read-path override,
// never sent by the Agent; an invalid id is a client error.
func releaseOverrideFromQuery(r *http.Request) (*uuid.UUID, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("release"))
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("release query parameter %q is not a release id", raw)
	}
	return &id, nil
}

// releaseSelectionStatus maps a per-host read-model failure to its HTTP status:
// an unknown or closed release override is a client error (fail closed, no
// silent fallback to the per-host selection); anything else is an Engine
// failure.
func releaseSelectionStatus(err error) int {
	if errors.Is(err, errReleaseOverrideNotFound) {
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

// fleetStates is the §3.6 FleetView state set, including the collection phase.
var fleetStates = map[string]struct{}{
	"satisfied":       {},
	"partial":         {},
	"missing":         {},
	"pending-confirm": {},
	"queued":          {},
	"installing":      {},
	"reboot-pending":  {},
	"ineligible":      {},
	"failed":          {},
	"lease-held":      {},
	"collecting":      {},
}

// stateFilterFromQuery parses the optional comma-separated `state` filter
// (`?state=collecting`). An unknown state is a client error, never a silently
// empty fleet.
func stateFilterFromQuery(r *http.Request) (map[string]struct{}, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("state"))
	if raw == "" {
		return nil, nil
	}
	out := map[string]struct{}{}
	for _, part := range strings.Split(raw, ",") {
		state := strings.TrimSpace(part)
		if state == "" {
			continue
		}
		if _, ok := fleetStates[state]; !ok {
			return nil, fmt.Errorf("unknown fleet state %q", state)
		}
		out[state] = struct{}{}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func (s *Server) fleet(w http.ResponseWriter, r *http.Request) {
	filter, err := releaseFilterFromQuery(r)
	if err != nil {
		http.Error(w, "bad releaseId", http.StatusBadRequest)
		return
	}
	stateFilter, err := stateFilterFromQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	livenessFilter, err := livenessFilterFromQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	snap, err := s.fleetSnapshot(r, filter, stateFilter, livenessFilter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

const fleetTicketTTL = 60 * time.Second

func (s *Server) fleetTicket(w http.ResponseWriter, r *http.Request) {
	exp := time.Now().Add(fleetTicketTTL).Unix()
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		http.Error(w, "ticket nonce", http.StatusInternalServerError)
		return
	}
	nonceHex := hex.EncodeToString(nonce)
	payload := fmt.Sprintf("fleet-ticket|%d|%s", exp, nonceHex)
	mac := hmac.New(sha256.New, s.fleetTicketSecret())
	mac.Write([]byte(payload))
	ticket := fmt.Sprintf("%d.%s.%s", exp, nonceHex, hex.EncodeToString(mac.Sum(nil)))
	writeJSON(w, http.StatusOK, map[string]any{"ticket": ticket, "expiresIn": int(fleetTicketTTL.Seconds())})
}

func (s *Server) verifyFleetTicket(raw string) error {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return fmt.Errorf("malformed ticket")
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || exp <= time.Now().Unix() {
		return fmt.Errorf("expired or invalid ticket")
	}
	payload := fmt.Sprintf("fleet-ticket|%d|%s", exp, parts[1])
	mac := hmac.New(sha256.New, s.fleetTicketSecret())
	mac.Write([]byte(payload))
	sig, err := hex.DecodeString(parts[2])
	if err != nil || !hmac.Equal(sig, mac.Sum(nil)) {
		return fmt.Errorf("invalid ticket signature")
	}
	return nil
}

func (s *Server) fleetTicketSecret() []byte {
	if len(s.TicketSecret) > 0 {
		return s.TicketSecret
	}
	s.ticketInitOnce.Do(func() {
		s.fallbackSecret = make([]byte, 32)
		_, _ = rand.Read(s.fallbackSecret)
	})
	return s.fallbackSecret
}

func (s *Server) fleetSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "stream unsupported", http.StatusInternalServerError)
		return
	}
	filter, err := releaseFilterFromQuery(r)
	if err != nil {
		http.Error(w, "bad releaseId", http.StatusBadRequest)
		return
	}
	stateFilter, err := stateFilterFromQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	livenessFilter, err := livenessFilterFromQuery(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	send := func() bool {
		snap, err := s.fleetSnapshot(r, filter, stateFilter, livenessFilter)
		if err != nil {
			return false
		}
		b, _ := json.Marshal(snap)
		_, _ = w.Write([]byte("data: "))
		_, _ = w.Write(b)
		_, _ = w.Write([]byte("\n\n"))
		flusher.Flush()
		return true
	}
	if !send() {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			if !send() {
				return
			}
		}
	}
}
