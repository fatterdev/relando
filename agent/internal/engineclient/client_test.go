package engineclient_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/pkg/matcher"
)

func TestRotateHostKeyUsesBearerAndParsesToken(t *testing.T) {
	var sawAuth, sawPath string
	var sawGrace int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawPath = r.URL.Path
		var body struct {
			GraceSeconds int `json:"graceSeconds"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		sawGrace = body.GraceSeconds
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keyId": "new-key", "hostId": "h1", "token": "rmk_new",
			"graceSeconds": body.GraceSeconds, "retiredKeyIds": []string{"old-key"},
		})
	}))
	defer srv.Close()

	c := engineclient.New(srv.URL, "old-token")
	rot, err := c.RotateHostKey(context.Background(), "h1", 120)
	if err != nil {
		t.Fatal(err)
	}
	if sawAuth != "Bearer old-token" || sawPath != "/api/rm/v1/hosts/h1/keys/rotate" || sawGrace != 120 {
		t.Fatalf("request: auth=%q path=%q grace=%d", sawAuth, sawPath, sawGrace)
	}
	if rot.Token != "rmk_new" || rot.KeyID != "new-key" || len(rot.RetiredKeyIDs) != 1 {
		t.Fatalf("rotation: %+v", rot)
	}
	c.SetAPIKey(rot.Token)
	if c.APIKey() != "rmk_new" {
		t.Fatalf("client key: %q", c.APIKey())
	}
}

func TestToMatcherEntriesRejectsNewerSchemaVersion(t *testing.T) {
	rows := []engineclient.CatalogEntry{{
		EntryID:       "future",
		Rev:           1,
		Family:        "sql",
		SchemaVersion: matcher.PredicateSchemaVersion + 1,
		WhenDoc:       json.RawMessage(`{"all":[{"dim":"sql.shared","op":"eq","value":51}]}`),
	}}
	entries, err := engineclient.ToMatcherEntries(rows)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].SchemaVersion != matcher.PredicateSchemaVersion+1 {
		t.Fatalf("entries: %+v", entries)
	}
	res, err := matcher.BuildPlan(matcher.DimMap{"sql.shared": 51.0}, entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Steps) != 0 {
		t.Fatalf("future grammar must not plan: %+v", res.Steps)
	}
	if len(res.Ineligible) != 1 || !strings.Contains(res.Ineligible[0].Reason, "schemaVersion") {
		t.Fatalf("expected schemaVersion ineligible reason: %+v", res.Ineligible)
	}
}

func TestDownloadArtifactResolvesS3URIAndStripsCrossOriginAuthOn307(t *testing.T) {
	payload := []byte("dual-mode-artifact-bytes")
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])

	var s3SawAuth string
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s3SawAuth = r.Header.Get("Authorization")
		_, _ = w.Write(payload)
	}))
	t.Cleanup(s3Srv.Close)

	var engineSawAuth string
	var enginePath string
	engineSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		engineSawAuth = r.Header.Get("Authorization")
		enginePath = r.URL.Path
		http.Redirect(w, r, s3Srv.URL+"/presigned/blob?X-Amz-Signature=ok", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(engineSrv.Close)

	c := engineclient.New(engineSrv.URL, "secret-machine-token")
	dest := filepath.Join(t.TempDir(), "downloaded.bin")
	// Even when catalog row stores legacy s3:// URI, client resolves through authenticated Engine /artifacts/{hash}/blob.
	if err := c.DownloadArtifact(context.Background(), "s3://relando-artifacts/sha256/"+hash, hash, dest); err != nil {
		t.Fatalf("DownloadArtifact: %v", err)
	}
	if enginePath != "/api/rm/v1/artifacts/"+hash+"/blob" {
		t.Fatalf("expected canonical /api/rm/v1/artifacts/%s/blob path, got %s", hash, enginePath)
	}
	if engineSawAuth != "Bearer secret-machine-token" {
		t.Fatalf("expected Engine request to carry Bearer token, got %q", engineSawAuth)
	}
	if s3SawAuth != "" {
		t.Fatalf("Authorization header MUST be stripped on cross-origin 307 redirect, got %q", s3SawAuth)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("downloaded bytes mismatch: %q (%v)", got, err)
	}
}
