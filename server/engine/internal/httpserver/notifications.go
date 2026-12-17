package httpserver

// Operator notification API (O7, fleet operations contract §10.1).
//
// GET /api/rm/v1/notifications              role fleet
// GET /api/rm/v1/notifications/unacked-count role fleet
// POST /api/rm/v1/notifications/{id}/ack     role ops (admin implies ops)
// POST /api/rm/v1/notifications/ack-all      role ops (admin implies ops)
//
// Ack is durable and first-wins (A3): the store only updates an unacked row, so
// a second operator reads the original acked_by/acked_at and the first actor is
// audited once. A missing or expired row is 404 on every read/ack path.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/fatterdev/relando/server/engine/internal/notification"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

// notificationListDefaultLimit and notificationListMaxLimit mirror the store's
// clamping so the API rejects an out-of-range limit instead of silently
// truncating it.
const (
	notificationListDefaultLimit = 50
	notificationListMaxLimit     = 200
)

type notificationAckResponse struct {
	Notification notification.Notification `json:"notification"`
	// Acked is true when this call performed the first ack; false means the row
	// was already acked and the response carries the original actor/time.
	Acked bool `json:"acked"`
}

type notificationAckAllResponse struct {
	// Acked is the number of rows this call changed (already acked rows keep
	// their first actor).
	Acked int64 `json:"acked"`
}

func (s *Server) listNotifications(w http.ResponseWriter, r *http.Request) {
	unacked, err := parseNotificationUnacked(r.URL.Query().Get("unacked"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	limit, err := notificationListLimit(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rows, err := s.DB.ListNotifications(r.Context(), store.NotificationFilter{
		Unacked: unacked, Limit: limit,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) getUnackedNotificationCount(w http.ResponseWriter, r *http.Request) {
	count, err := s.DB.UnackedNotificationCount(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"count": count})
}

func (s *Server) ackNotification(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("notificationId"))
	if err != nil {
		http.Error(w, "bad notificationId", http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, "")
	row, acked, err := s.DB.AckNotification(r.Context(), id, actor)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "notification not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if acked {
		// One audit event per actual ack: a retry or a second operator does not
		// rewrite the record and does not duplicate the event.
		_ = s.DB.Audit(r.Context(), actor, "notification.ack", row.ID.String(), map[string]any{
			"id": row.ID.String(), "kind": string(row.Kind),
			"subjectKind": string(row.SubjectKind), "subjectId": row.SubjectID,
		})
		if s.Metrics != nil {
			s.Metrics.IncLabel("relando_engine_notification_acks_by_kind_total", map[string]string{"kind": string(row.Kind)})
			s.Metrics.Inc("relando_engine_notification_acks_total")
		}
	}
	writeJSON(w, http.StatusOK, notificationAckResponse{Notification: row, Acked: acked})
}

func (s *Server) ackAllNotifications(w http.ResponseWriter, r *http.Request) {
	actor := s.actorFromRequest(r, "")
	acked, err := s.DB.AckAllNotifications(r.Context(), actor)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if acked > 0 {
		// One bounded batch event: the per-row notification.ack fan-out would
		// grow the audit table with an inbox action that is already attributable
		// to the actor and the ack-all request.
		_ = s.DB.Audit(r.Context(), actor, "notification.ack-all", "notifications", map[string]any{
			"acked": acked,
		})
		if s.Metrics != nil {
			s.Metrics.Add("relando_engine_notification_acks_total", acked)
		}
	}
	writeJSON(w, http.StatusOK, notificationAckAllResponse{Acked: acked})
}

// parseNotificationUnacked accepts the documented `unacked=1` filter (and the
// 0/false inverse); an unrecognized value is a client error, never a silent
// default.
func parseNotificationUnacked(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	default:
		return false, errors.New("bad unacked (want 0 or 1)")
	}
}

func notificationListLimit(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return notificationListDefaultLimit, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > notificationListMaxLimit {
		return 0, errors.New("bad limit")
	}
	return n, nil
}
