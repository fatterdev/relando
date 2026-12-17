package executor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/pkg/matcher"
)

func TestRunCompensationManualRecovery(t *testing.T) {
	var uploaded []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		uploaded = append(uploaded, body...)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"downloadUri": "s3://evidence/comp.json"})
	}))
	defer srv.Close()
	r := &Runner{HostID: "h1", Client: engineclient.New(srv.URL, "k")}
	status, uri := r.runCompensation(context.Background(), matcher.Entry{ID: "entry-1"}, context.DeadlineExceeded)
	if status != "manual-recovery" {
		t.Fatalf("status = %q", status)
	}
	if uri == "" {
		t.Fatalf("missing evidence uri")
	}
	if !strings.Contains(string(uploaded), "manual-recovery") {
		t.Fatalf("evidence = %s", uploaded)
	}
}

func TestRunCompensationFailureIsRecorded(t *testing.T) {
	var uploaded []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		uploaded = append(uploaded, body...)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"downloadUri": "s3://evidence/comp.json"})
	}))
	defer srv.Close()
	r := &Runner{HostID: "h1", Client: engineclient.New(srv.URL, "k")}
	step := matcher.Entry{
		ID: "entry-2",
		Compensation: &matcher.Compensation{
			ExecutorID: "exec.does.not.exist", ExecutorRev: 1,
		},
	}
	status, uri := r.runCompensation(context.Background(), step, context.DeadlineExceeded)
	if status != "failed" {
		t.Fatalf("status = %q", status)
	}
	if uri == "" {
		t.Fatalf("missing evidence uri")
	}
	if !strings.Contains(string(uploaded), "compensationError") {
		t.Fatalf("evidence = %s", uploaded)
	}
}
