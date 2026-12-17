package httpserver

// O1 operator intents and batch preflight (fleet operations contract §4).
//
// The fleet pass is read-only (I4): open intents are read per request in
// fleetSnapshot (like BulkFleetJobs), never inside the cached fleet pass. The
// batch confirm writes one intent row per host in one batch transaction (A8)
// and keeps the per-host confirm effect in one transaction per host. A dry run
// performs no writes at all, including the supply-lock upserts.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/supply"
	"github.com/fatterdev/relando/server/engine/internal/intent"
	"github.com/fatterdev/relando/server/engine/internal/store"
	"github.com/google/uuid"
)

const (
	operatorActionBatchCap     = 500
	operatorActionListLimit    = 50
	operatorActionListMax      = 200
	operatorActionKeyMaxBytes  = 200
	operatorActionBodyMaxBytes = 1 << 20
	operatorActionSweepEvery   = 5 * time.Minute
	operatorActionSweepLimit   = 500
	operatorActionReceiptList  = 50
)

type batchConfirmRequest struct {
	HostIDs         []string          `json:"hostIds"`
	ExpectedDigests map[string]string `json:"expectedDigests"`
	DryRun          bool              `json:"dryRun"`
	IdempotencyKey  string            `json:"idempotencyKey"`
	// A body actor is intentionally not decoded: requested_by is server-derived
	// (I9). Unknown fields (including "actor") are ignored.
}

type batchConfirmSkip struct {
	HostID         string `json:"hostId"`
	Reason         string `json:"reason"`
	CurrentDigest  string `json:"currentDigest,omitempty"`
	ExpectedDigest string `json:"expectedDigest,omitempty"`
	Detail         string `json:"detail,omitempty"`
}

type batchConfirmCandidate struct {
	HostID     string `json:"hostId"`
	PlanDigest string `json:"planDigest"`
	PlanLen    int    `json:"planLen"`
	ReleaseID  string `json:"releaseId,omitempty"`
}

type batchConfirmResponse struct {
	BatchID          string                  `json:"batchId,omitempty"`
	ConfirmedHosts   []string                `json:"confirmedHosts"`
	JobsQueued       int64                   `json:"jobsQueued"`
	Skipped          []batchConfirmSkip      `json:"skipped,omitempty"`
	Confirmable      []batchConfirmCandidate `json:"confirmable,omitempty"`
	DryRun           bool                    `json:"dryRun,omitempty"`
	Truncated        bool                    `json:"truncated,omitempty"`
	IdempotentReplay bool                    `json:"idempotentReplay,omitempty"`
}

type batchConfirmTarget struct {
	hostID     string
	plan       matcher.PlanResult
	resolution supply.Resolution
	releaseID  string
	actionID   uuid.UUID
}

// confirmFleetBatch is the O1 batch preflight/confirm endpoint. It keeps the
// pre-O1 response fields (confirmedHosts/jobsQueued) and makes every skip
// explicit. expectedDigest mismatch is a `plan-changed` skip, never a 409 (A9);
// the single-host plan/confirm 409 is unchanged.
func (s *Server) confirmFleetBatch(w http.ResponseWriter, r *http.Request) {
	if s.Metrics != nil {
		s.Metrics.Inc("relando_engine_plan_confirms_total")
	}
	r.Body = http.MaxBytesReader(w, r.Body, operatorActionBodyMaxBytes)
	var body batchConfirmRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.HostIDs) == 0 {
		http.Error(w, "hostIds array required", http.StatusBadRequest)
		return
	}
	if len(body.HostIDs) > operatorActionBatchCap {
		http.Error(w, fmt.Sprintf("batch cap is %d hosts", operatorActionBatchCap), http.StatusBadRequest)
		return
	}
	hostIDs := dedupeHostIDs(body.HostIDs)
	if len(hostIDs) == 0 {
		http.Error(w, "hostIds array required", http.StatusBadRequest)
		return
	}
	key := strings.TrimSpace(body.IdempotencyKey)
	if len(key) > operatorActionKeyMaxBytes {
		http.Error(w, "idempotencyKey is too long", http.StatusBadRequest)
		return
	}
	expected := normalizeExpectedDigests(body.ExpectedDigests)
	if len(expected) > operatorActionBatchCap {
		http.Error(w, fmt.Sprintf("expectedDigests cap is %d hosts", operatorActionBatchCap), http.StatusBadRequest)
		return
	}
	actor := s.actorFromRequest(r, "")
	requestHash := intent.PlanConfirmRequestHash(actor, hostIDs, expected, body.DryRun)

	// Idempotent replay: same key + same request hash returns the stored
	// response; a different hash is a 409. Dry runs never write a receipt.
	if !body.DryRun && key != "" && s.OperatorActions {
		existing, err := s.DB.GetOperatorActionByKey(r.Context(), key)
		switch {
		case err == nil:
			if existing.RequestHash != requestHash {
				http.Error(w, "idempotencyKey reused with a different request", http.StatusConflict)
				return
			}
			if existing.Status != intent.StatusCompleted {
				http.Error(w, "idempotency request is still in progress; retry", http.StatusConflict)
				return
			}
			writeJSON(w, http.StatusOK, storedBatchResponse(existing))
			return
		case !errors.Is(err, store.ErrNotFound):
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	openByHost := map[string][]store.OperatorAction{}
	if s.OperatorActions {
		open, err := s.DB.BulkOpenOperatorActions(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		openByHost = open
	}

	candidates := make([]batchConfirmTarget, 0, len(hostIDs))
	skipped := make([]batchConfirmSkip, 0)
	for _, hostID := range hostIDs {
		plan, resolution, releaseID, confirmedDigest, err := s.hostPlanForConfirm(r.Context(), hostID, false)
		if err != nil {
			if errors.Is(err, store.ErrHostNotFound) {
				skipped = append(skipped, batchConfirmSkip{HostID: hostID, Reason: string(intent.SkipHostNotFound)})
				continue
			}
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		skip := classifyBatchHost(hostID, plan, releaseID, confirmedDigest, expected[hostID], openByHost[hostID])
		if skip != nil {
			skipped = append(skipped, *skip)
			continue
		}
		candidates = append(candidates, batchConfirmTarget{
			hostID: hostID, plan: plan, resolution: resolution, releaseID: releaseID,
		})
	}

	batchID := uuid.New()
	confirmable := make([]batchConfirmCandidate, 0, len(candidates))
	for _, target := range candidates {
		confirmable = append(confirmable, batchConfirmCandidate{
			HostID: target.hostID, PlanDigest: target.plan.PlanDigest,
			PlanLen: len(target.plan.Steps), ReleaseID: target.releaseID,
		})
	}

	if body.DryRun {
		// No writes: hostPlanForConfirm(persist=false) resolves the locks in
		// memory, BulkOpenOperatorActions is a read, and no receipt/intent is
		// inserted.
		writeJSON(w, http.StatusOK, batchConfirmResponse{
			BatchID: batchID.String(), ConfirmedHosts: []string{}, JobsQueued: 0,
			Skipped: skipped, Confirmable: confirmable, DryRun: true,
		})
		return
	}

	now := time.Now().UTC()
	if s.OperatorActions {
		actions := make([]store.OperatorAction, 0, len(candidates))
		for i := range candidates {
			payloadDoc, _, err := intent.BuildDoc(map[string]any{
				"planDigest":       candidates[i].plan.PlanDigest,
				"releaseId":        candidates[i].releaseID,
				"planLen":          len(candidates[i].plan.Steps),
				"supplyLockDigest": candidates[i].resolution.EffectiveLockDigest,
				"batch":            true,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			expires := intent.ExpiresAt(now, intent.DefaultTTL)
			candidates[i].actionID = uuid.New()
			actions = append(actions, store.OperatorAction{
				ActionID: candidates[i].actionID, Kind: intent.KindPlanConfirm,
				SubjectKind: intent.SubjectHost, SubjectID: candidates[i].hostID,
				BatchID: &batchID, RequestedBy: actor, RequestedAt: now,
				ExpectedDigest: candidates[i].plan.PlanDigest, Status: intent.StatusOpen,
				ExpiresAt: &expires, PayloadDoc: payloadDoc,
			})
		}
		inserted, err := s.DB.InsertOperatorActions(r.Context(), actions, &store.AuditRecord{
			Actor: actor, Action: "operator.action.request", Subject: batchID.String(),
			Payload: map[string]any{
				"batchId": batchID.String(), "kind": string(intent.KindPlanConfirm),
				"hostCount": len(actions), "hostIds": cappedStrings(hostIDs, 50),
				"truncated": len(hostIDs) > 50, "dryRun": false,
			},
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		kept := candidates[:0]
		for _, target := range candidates {
			if _, ok := inserted[target.actionID]; !ok {
				skipped = append(skipped, batchConfirmSkip{
					HostID: target.hostID, Reason: string(intent.SkipConflict),
					CurrentDigest: target.plan.PlanDigest, Detail: "an open operator action already exists for this host",
				})
				continue
			}
			kept = append(kept, target)
		}
		candidates = kept
	}

	confirmed := []string{}
	var totalQueued int64
	for _, target := range candidates {
		if _, err := s.DB.SyncPlanInstallJobs(r.Context(), target.hostID, target.releaseID, target.plan.Steps, target.plan.PlanDigest, target.plan.PlanNeedsConfirm, false); err != nil {
			s.failOperatorAction(r.Context(), target.actionID, target.hostID, actor, "job-sync-failed", err.Error())
			skipped = append(skipped, batchConfirmSkip{
				HostID: target.hostID, Reason: string(intent.SkipConflict),
				CurrentDigest: target.plan.PlanDigest, Detail: "could not materialize the confirmable plan",
			})
			continue
		}
		var queued int64
		var err error
		if target.actionID != uuid.Nil {
			queued, err = s.DB.ConfirmHostPlanWithIntent(r.Context(), target.hostID, target.plan.PlanDigest, target.resolution.EffectiveLockDigest, actor, target.actionID)
		} else {
			queued, err = s.DB.ConfirmHostPlan(r.Context(), target.hostID, target.plan.PlanDigest, target.resolution.EffectiveLockDigest, actor)
		}
		if err != nil {
			s.failOperatorAction(r.Context(), target.actionID, target.hostID, actor, "confirm-failed", err.Error())
			skipped = append(skipped, batchConfirmSkip{
				HostID: target.hostID, Reason: string(intent.SkipConflict),
				CurrentDigest: target.plan.PlanDigest, Detail: "the confirm transaction was rejected",
			})
			continue
		}
		confirmed = append(confirmed, target.hostID)
		totalQueued += queued
		_ = s.DB.Audit(r.Context(), actor, "plan.confirm", target.hostID, map[string]any{
			"hostId": target.hostID, "planDigest": target.plan.PlanDigest,
			"supplyLockDigest": target.resolution.EffectiveLockDigest,
			"jobsQueued":       queued, "batch": true, "batchId": batchID.String(),
		})
	}

	response := batchConfirmResponse{
		BatchID: batchID.String(), ConfirmedHosts: confirmed, JobsQueued: totalQueued,
		Skipped: skipped,
	}
	if key != "" && s.OperatorActions {
		receipt := response
		receipt.ConfirmedHosts = cappedStrings(response.ConfirmedHosts, operatorActionReceiptList)
		receipt.Skipped = cappedSkips(response.Skipped, operatorActionReceiptList)
		receipt.Truncated = len(response.ConfirmedHosts) > len(receipt.ConfirmedHosts) ||
			len(response.Skipped) > len(receipt.Skipped)
		resultDoc, truncated, err := intent.BuildDoc(receipt)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if truncated {
			receipt = batchConfirmResponse{
				BatchID: batchID.String(), ConfirmedHosts: []string{}, JobsQueued: totalQueued,
				Truncated: true,
			}
			resultDoc, _, _ = intent.BuildDoc(receipt)
		}
		outcome := intent.OutcomeQueued
		if len(confirmed) == 0 {
			outcome = intent.OutcomeSkipped
		}
		completedAt := time.Now().UTC()
		inserted, err := s.DB.InsertOperatorActionReceipt(r.Context(), store.OperatorAction{
			ActionID: uuid.New(), Kind: intent.KindPlanConfirm,
			SubjectKind: intent.SubjectBatch, SubjectID: batchID.String(),
			BatchID: &batchID, RequestedBy: actor, RequestedAt: now,
			Status: intent.StatusCompleted, CompletedAt: &completedAt,
			Outcome: outcome, IdempotencyKey: key, RequestHash: requestHash,
			ResultDoc: resultDoc,
		}, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !inserted {
			existing, err := s.DB.GetOperatorActionByKey(r.Context(), key)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if existing.RequestHash != requestHash {
				http.Error(w, "idempotencyKey reused with a different request", http.StatusConflict)
				return
			}
			writeJSON(w, http.StatusOK, storedBatchResponse(existing))
			return
		}
	}
	writeJSON(w, http.StatusOK, response)
}

// classifyBatchHost returns nil when the host is confirmable. The checks are
// shared by dryRun and the real request so the preview counts match the
// confirm outcome. A9: a digest mismatch is a skip, never a confirm and never
// a 409.
func classifyBatchHost(hostID string, plan matcher.PlanResult, releaseID, confirmedDigest, expectedDigest string, open []store.OperatorAction) *batchConfirmSkip {
	skip := func(reason intent.SkipReason) *batchConfirmSkip {
		return &batchConfirmSkip{
			HostID: hostID, Reason: string(reason), CurrentDigest: plan.PlanDigest,
			ExpectedDigest: expectedDigest,
		}
	}
	if len(plan.Steps) == 0 || plan.PlanDigest == "" {
		return skip(intent.SkipNoPlan)
	}
	if expectedDigest != "" && plan.PlanDigest == "" {
		return skip(intent.SkipDigestMissing)
	}
	if expectedDigest != "" && expectedDigest != plan.PlanDigest {
		return skip(intent.SkipPlanChanged)
	}
	if !plan.PlanNeedsConfirm {
		return skip(intent.SkipNotGated)
	}
	if confirmedDigest == plan.PlanDigest {
		return skip(intent.SkipAlreadyConfirmed)
	}
	for _, action := range open {
		if action.Kind == intent.KindPlanConfirm && (action.Status == intent.StatusOpen || action.Status == intent.StatusAcknowledged) {
			return skip(intent.SkipConflict)
		}
	}
	return nil
}

func dedupeHostIDs(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func normalizeExpectedDigests(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if key == "" || value == "" {
			continue
		}
		out[key] = value
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cappedStrings(values []string, max int) []string {
	if len(values) <= max {
		return append([]string{}, values...)
	}
	return append([]string{}, values[:max]...)
}

func cappedSkips(values []batchConfirmSkip, max int) []batchConfirmSkip {
	if len(values) <= max {
		return append([]batchConfirmSkip{}, values...)
	}
	return append([]batchConfirmSkip{}, values[:max]...)
}

// storedBatchResponse decodes a stored idempotency receipt. A capped receipt
// (truncated marker) returns a summary; the per-host intent rows remain the
// source of truth.
func storedBatchResponse(receipt store.OperatorAction) batchConfirmResponse {
	out := batchConfirmResponse{
		BatchID: receipt.SubjectID, ConfirmedHosts: []string{}, IdempotentReplay: true,
	}
	if len(receipt.ResultDoc) > 0 {
		if err := json.Unmarshal(receipt.ResultDoc, &out); err != nil {
			out = batchConfirmResponse{BatchID: receipt.SubjectID, ConfirmedHosts: []string{}, Truncated: true}
		}
	}
	if out.BatchID == "" {
		out.BatchID = receipt.SubjectID
	}
	if out.ConfirmedHosts == nil {
		out.ConfirmedHosts = []string{}
	}
	out.IdempotentReplay = true
	return out
}

// recordOperatorAction inserts one open intent. It returns uuid.Nil when the
// kill switch is off, the intent table is unavailable, or an open intent for
// the same kind+host already exists (D2: the control action is not gated by the
// record). Batch confirm handles the same conflict as an explicit skip instead.
func (s *Server) recordOperatorAction(ctx context.Context, action store.OperatorAction, auditPayload map[string]any) (uuid.UUID, bool) {
	if s == nil || s.DB == nil || !s.OperatorActions {
		return uuid.Nil, false
	}
	action.ActionID = uuid.New()
	action.Status = intent.StatusOpen
	action.RequestedAt = time.Now().UTC()
	if action.Kind != intent.KindHostOverride {
		expires := intent.ExpiresAt(action.RequestedAt, intent.DefaultTTL)
		action.ExpiresAt = &expires
	}
	inserted, err := s.DB.InsertOperatorActions(ctx, []store.OperatorAction{action}, &store.AuditRecord{
		Actor: action.RequestedBy, Action: "operator.action.request", Subject: action.SubjectID,
		Payload: auditPayload,
	})
	if err != nil {
		log.Printf("operator action %s/%s: insert: %v", action.Kind, action.SubjectID, err)
		return uuid.Nil, false
	}
	if _, ok := inserted[action.ActionID]; !ok {
		return uuid.Nil, false
	}
	return action.ActionID, true
}

func (s *Server) ackOperatorAction(ctx context.Context, actionID uuid.UUID, resultDoc any) {
	if s == nil || s.DB == nil || !s.OperatorActions || actionID == uuid.Nil {
		return
	}
	doc, _, err := intent.BuildDoc(resultDoc)
	if err != nil {
		log.Printf("operator action %s: ack doc: %v", actionID, err)
		return
	}
	if _, err := s.DB.TransitionOperatorAction(ctx, actionID, intent.StatusAcknowledged, "", "", doc, nil); err != nil {
		log.Printf("operator action %s: ack: %v", actionID, err)
	}
}

func (s *Server) completeOperatorAction(ctx context.Context, actionID uuid.UUID, hostID string, outcome intent.Outcome, reason string, resultDoc any) {
	if s == nil || s.DB == nil || !s.OperatorActions || actionID == uuid.Nil {
		return
	}
	doc, _, err := intent.BuildDoc(resultDoc)
	if err != nil {
		log.Printf("operator action %s: complete doc: %v", actionID, err)
		return
	}
	if _, err := s.DB.CompleteOperatorActionImmediate(ctx, actionID, outcome, reason, doc, &store.AuditRecord{
		Actor: "system:engine", Action: "operator.action.complete", Subject: hostID,
		Payload: map[string]any{
			"actionId": actionID.String(), "outcome": string(outcome), "reason": reason,
		},
	}); err != nil {
		log.Printf("operator action %s: complete: %v", actionID, err)
	}
}

func (s *Server) failOperatorAction(ctx context.Context, actionID uuid.UUID, hostID, actor, reason, detail string) {
	if s == nil || s.DB == nil || !s.OperatorActions || actionID == uuid.Nil {
		return
	}
	doc, _, err := intent.BuildDoc(map[string]any{"detail": detail})
	if err != nil {
		doc = nil
	}
	if _, err := s.DB.TransitionOperatorAction(ctx, actionID, intent.StatusFailed, intent.OutcomeFailed, reason, doc, &store.AuditRecord{
		Actor: actor, Action: "operator.action.fail", Subject: hostID,
		Payload: map[string]any{
			"actionId": actionID.String(), "reason": reason, "detail": detail,
		},
	}); err != nil {
		log.Printf("operator action %s: fail: %v", actionID, err)
	}
}

// completePlanConfirmsIfSatisfied completes acknowledged plan.confirm intents
// when the host has no remaining steps and no blocking reason. The EXISTS gate
// keeps a normal report cheap; plan evaluation runs only for a host with an
// outstanding intent. It is a best-effort write on the report path.
func (s *Server) completePlanConfirmsIfSatisfied(ctx context.Context, hostID string) {
	if s == nil || s.DB == nil || !s.OperatorActions {
		return
	}
	has, err := s.DB.HasAcknowledgedPlanConfirm(ctx, hostID)
	if err != nil || !has {
		return
	}
	plan, resolution, _, _, err := s.hostPlanForConfirm(ctx, hostID, false)
	if err != nil {
		return
	}
	if len(plan.Steps) != 0 || len(plan.Ineligible) != 0 {
		return
	}
	if resolution.Collection.State == supply.CollectionCollecting {
		return
	}
	n, err := s.DB.CompletePlanConfirmIntentsOnSatisfied(ctx, hostID)
	if err != nil {
		log.Printf("operator action: satisfied completion for %s: %v", hostID, err)
		return
	}
	if n > 0 && s.Metrics != nil {
		s.Metrics.Add("relando_engine_operator_action_completed_total", int64(n))
	}
}

// completePlanConfirmIntents is the terminal-job hook. It never fails the job
// transition: the intent is a control record, not a gate (D2).
func (s *Server) completePlanConfirmIntents(ctx context.Context, hostID string, jobID uuid.UUID, toState string) {
	if s == nil || s.DB == nil || !s.OperatorActions {
		return
	}
	if !terminalJobState(toState) {
		return
	}
	n, err := s.DB.CompletePlanConfirmIntentsForHost(ctx, hostID)
	if err != nil {
		log.Printf("operator action: plan confirm completion for %s: %v", hostID, err)
	}
	if n > 0 && s.Metrics != nil {
		s.Metrics.Add("relando_engine_operator_action_completed_total", int64(n))
	}
	m, err := s.DB.CompleteJobRetryIntentsForJob(ctx, hostID, jobID, toState)
	if err != nil {
		log.Printf("operator action: retry completion for %s/%s: %v", hostID, jobID, err)
	}
	if m > 0 && s.Metrics != nil {
		s.Metrics.Add("relando_engine_operator_action_completed_total", int64(m))
	}
}

// SweepOperatorActions closes expired intents once. It is exported for the
// background runner and tests; it is metric-only and never writes an audit
// event per sweep (spec §4.1).
func (s *Server) SweepOperatorActions(ctx context.Context) (int64, error) {
	if s == nil || s.DB == nil || !s.OperatorActions {
		return 0, nil
	}
	n, err := s.DB.ExpireOperatorActions(ctx, time.Now().UTC(), operatorActionSweepLimit)
	if err != nil {
		return 0, err
	}
	if n > 0 && s.Metrics != nil {
		s.Metrics.Add("relando_engine_operator_action_expired_total", n)
	}
	return n, nil
}

// StartBackground starts the 5-minute intent sweeper and the notification
// retention sweep. It is called by the Engine main, never by tests unless they
// inject a context (tests call SweepOperatorActions/ExpireNotifications
// directly).
func (s *Server) StartBackground(ctx context.Context) {
	if s == nil || s.DB == nil {
		return
	}
	go s.runNotificationRetention(ctx)
	if !s.OperatorActions {
		return
	}
	go func() {
		_, _ = s.SweepOperatorActions(ctx)
		ticker := time.NewTicker(operatorActionSweepEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := s.SweepOperatorActions(ctx); err != nil {
					log.Printf("operator action sweep: %v", err)
				}
			}
		}
	}()
}

// runNotificationRetention physically deletes notifications past the 90-day
// retention and rows whose optional expires_at has passed (A13). The sweep is
// metric-only: an inbox row ageing out is not an operator action.
func (s *Server) runNotificationRetention(ctx context.Context) {
	sweep := func() {
		n, err := s.DB.ExpireNotifications(ctx, time.Now().UTC())
		if err != nil {
			if !errors.Is(err, store.ErrNotificationUnavailable) {
				log.Printf("notification retention: %v", err)
			}
			return
		}
		if n > 0 && s.Metrics != nil {
			s.Metrics.Add("relando_engine_notifications_expired_total", n)
		}
	}
	sweep()
	ticker := time.NewTicker(operatorActionSweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}

func (s *Server) listOperatorActions(w http.ResponseWriter, r *http.Request) {
	var status intent.Status
	if raw := strings.TrimSpace(r.URL.Query().Get("status")); raw != "" {
		parsed, err := intent.ParseStatus(raw)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		status = parsed
	}
	limit, err := operatorActionLimit(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rows, err := s.DB.ListOperatorActions(r.Context(), store.OperatorActionFilter{
		Status: status, HostID: strings.TrimSpace(r.URL.Query().Get("hostId")),
		ReleaseID: strings.TrimSpace(r.URL.Query().Get("releaseId")), Limit: limit,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) listHostOperatorActions(w http.ResponseWriter, r *http.Request) {
	hostID := r.PathValue("hostId")
	if hostID == "" {
		http.Error(w, "hostId required", http.StatusBadRequest)
		return
	}
	limit, err := operatorActionLimit(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	rows, err := s.DB.ListHostOperatorActions(r.Context(), hostID, limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) getOperatorAction(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("actionId"))
	if err != nil {
		http.Error(w, "bad actionId", http.StatusBadRequest)
		return
	}
	row, err := s.DB.GetOperatorAction(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "operator action not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, row)
}

func operatorActionLimit(r *http.Request) (int, error) {
	limit := operatorActionListLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > operatorActionListMax {
			return 0, fmt.Errorf("bad limit")
		}
		limit = n
	}
	return limit, nil
}

// summarizeOpenActions picks the oldest open/acknowledged intent for display
// and reports actionStuck when any intent is stuck (a fresh action must not
// hide an older stuck one). The oldest is the deterministic representative.
func summarizeOpenActions(actions []store.OperatorAction, now time.Time, openAfter, ackAfter time.Duration) (kind, status string, ageSeconds int64, stuck bool) {
	if len(actions) == 0 {
		return "", "", 0, false
	}
	oldest := actions[0]
	for _, action := range actions {
		if intent.Stuck(action.Status, action.RequestedAt, action.AckAt, now, openAfter, ackAfter) {
			stuck = true
		}
		if action.RequestedAt.Before(oldest.RequestedAt) ||
			(action.RequestedAt.Equal(oldest.RequestedAt) && action.ActionID.String() < oldest.ActionID.String()) {
			oldest = action
		}
	}
	return string(oldest.Kind), string(oldest.Status), intent.OpenActionAgeSeconds(oldest.RequestedAt, now), stuck
}

func terminalJobState(state string) bool {
	switch state {
	case "succeeded", "failed", "cancelled":
		return true
	}
	return false
}
