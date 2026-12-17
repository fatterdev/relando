package httpserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
)

func TestCompensationContractRoundTripAndEvidence(t *testing.T) {
	srv := integrationServer(t)
	hostID := "comp-host-" + uuid.NewString()[:8]
	entryID := "comp-entry-" + uuid.NewString()
	uniqueVal := int(uuid.New().ID()%100000) + 700000
	body := map[string]any{
		"entryId":     entryID,
		"rev":         0,
		"family":      "sql",
		"whenDoc":     map[string]any{"all": []any{map[string]any{"dim": "sql.shared", "op": "eq", "value": uniqueVal}}},
		"requiresDoc": map[string]any{},
		"advancesDoc": map[string]any{"sql.shared": uniqueVal + 1},
		"offerMode":   "always",
		"startMode":   "unattended",
		"priority":    10,
		"executorRef": map[string]any{"id": "exec.statement_batch", "rev": 1},
		"compensable": true,
		"compensationRef": map[string]any{
			"id": "exec.statement_batch", "rev": 1,
		},
		"compensationOps": map[string]any{"note": "recover"},
		"publishedBy":     "http-integration",
	}
	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/catalog/entries", body)
	if rr.Code != http.StatusCreated {
		t.Fatalf("publish: code=%d body=%s", rr.Code, rr.Body.String())
	}
	openTestRelease(t, srv, []string{entryID})
	putTestState(t, srv, hostID, uniqueVal)

	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/due", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("due: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var due struct {
		Plan []struct {
			ID           string         `json:"id"`
			Compensable  bool           `json:"compensable"`
			Compensation map[string]any `json:"compensation"`
		} `json:"plan"`
		InstallJobs []struct {
			JobID string `json:"jobId"`
		} `json:"installJobs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &due); err != nil {
		t.Fatal(err)
	}
	if len(due.Plan) != 1 || !due.Plan[0].Compensable {
		t.Fatalf("plan compensation: %+v", due.Plan)
	}
	if due.Plan[0].Compensation["executorId"] != "exec.statement_batch" {
		t.Fatalf("compensation ref: %+v", due.Plan[0].Compensation)
	}
	if len(due.InstallJobs) == 0 {
		t.Fatalf("no install job")
	}
	jobID := due.InstallJobs[0].JobID

	// The Agent reports the recovery outcome on the failure transition.
	tr := map[string]any{
		"toState":                 "failed",
		"transitionId":            uuid.NewString(),
		"error":                   "apply failed",
		"compensationStatus":      "applied",
		"compensationEvidenceUri": "s3://relando-artifacts/comp.json",
	}
	rr = authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/jobs/"+jobID+"/transitions", tr)
	if rr.Code != http.StatusOK {
		t.Fatalf("transition: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/history", nil)
	var hist struct {
		InstallJobs []struct {
			JobID                   string `json:"jobId"`
			CompensationStatus      string `json:"compensationStatus"`
			CompensationEvidenceURI string `json:"compensationEvidenceUri"`
		} `json:"installJobs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &hist); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, job := range hist.InstallJobs {
		if job.JobID == jobID {
			found = true
			if job.CompensationStatus != "applied" || job.CompensationEvidenceURI == "" {
				t.Fatalf("compensation history: %+v", job)
			}
		}
	}
	if !found {
		t.Fatalf("job missing from history")
	}

	// An invalid status is rejected before the write.
	bad := map[string]any{
		"toState": "failed", "transitionId": uuid.NewString(), "compensationStatus": "compensating",
	}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/jobs/"+jobID+"/transitions", bad); rr.Code != http.StatusBadRequest {
		t.Fatalf("invalid compensation status: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestSelfUpdateControlSurface(t *testing.T) {
	srv := integrationServer(t)
	hostID := "su-host-" + uuid.NewString()[:8]
	putTestState(t, srv, hostID, 1)

	// Upload the artifact bytes the update would deliver.
	payload := []byte("fake-agent-binary-" + uuid.NewString())
	upReq := httptest.NewRequest(http.MethodPost, "/api/rm/v1/artifacts?kind=self_update", bytes.NewReader(payload))
	upReq.Header.Set("Authorization", "Bearer "+srv.Key)
	upRR := httptest.NewRecorder()
	srv.Handler().ServeHTTP(upRR, upReq)
	if upRR.Code != http.StatusCreated {
		t.Fatalf("upload: code=%d body=%s", upRR.Code, upRR.Body.String())
	}
	var meta struct {
		ContentHash string `json:"contentHash"`
	}
	if err := json.Unmarshal(upRR.Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}

	// Missing signature is fail-closed.
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/self-update",
		map[string]any{"contentHash": meta.ContentHash}); rr.Code != http.StatusBadRequest {
		t.Fatalf("missing signature: code=%d body=%s", rr.Code, rr.Body.String())
	}

	rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/hosts/"+hostID+"/self-update", map[string]any{
		"entryId": "agent.binary", "rev": 2, "contentHash": meta.ContentHash,
		"signature":   map[string]any{"algorithm": "ed25519", "keyId": "ed25519:test", "value": "AAAA"},
		"fromVersion": "1.0.0", "toVersion": "1.1.0",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("self-update create: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var created struct {
		OpsID string `json:"opsId"`
		Phase string `json:"phase"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil || created.OpsID == "" {
		t.Fatalf("create response: %v %s", err, rr.Body.String())
	}

	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/self-update", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("get self-update: code=%d body=%s", rr.Code, rr.Body.String())
	}
	var status map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["phase"] != "staged" || status["opsId"] != created.OpsID {
		t.Fatalf("status: %v", status)
	}

	// The Agent reports the rollback; the detailed phase wins over the state.
	tr := map[string]any{"toState": "failed", "evidenceUri": "s3://relando-artifacts/su.json", "phase": "rolled-back"}
	if rr := authedJSON(t, srv, http.MethodPost, "/api/rm/v1/ops/"+created.OpsID+"/transition", tr); rr.Code != http.StatusOK {
		t.Fatalf("ops transition: code=%d body=%s", rr.Code, rr.Body.String())
	}
	rr = authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+hostID+"/self-update", nil)
	if err := json.Unmarshal(rr.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["phase"] != "rolled-back" || status["state"] != "failed" {
		t.Fatalf("rolled-back status: %v", status)
	}

	// A host with no self-update is 404.
	other := "su-none-" + uuid.NewString()[:8]
	putTestState(t, srv, other, 1)
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/hosts/"+other+"/self-update", nil); rr.Code != http.StatusNotFound {
		t.Fatalf("no self-update: code=%d body=%s", rr.Code, rr.Body.String())
	}
}
