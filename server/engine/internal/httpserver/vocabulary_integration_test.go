package httpserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

func seedVocabularyRevision(t *testing.T, srv *Server, mutate func(*paramcatalog.Catalog)) string {
	t.Helper()
	catalog, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(catalog)
	}
	canonical, err := paramcatalog.Canonical(catalog)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := paramcatalog.Digest(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.DB.SeedCatalogRevision(context.Background(), store.CatalogRevision{
		Digest: digest, SchemaVersion: catalog.SchemaVersion, DocumentJSON: canonical,
		Source: "test", CreatedBy: "test",
	}); err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestVocabularyEndpointSignedAndRetained(t *testing.T) {
	srv := integrationServer(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(envVocabularySigningKey, base64.StdEncoding.EncodeToString(priv.Seed()))
	keyID := packsig.KeyID(pub)

	// Seed the embedded floor and a second retained revision.
	floorDigest := seedVocabularyRevision(t, srv, nil)
	secondDigest := seedVocabularyRevision(t, srv, func(c *paramcatalog.Catalog) {
		c.Parameters = append(c.Parameters, paramcatalog.Parameter{
			ID: "test.vocab.supplement", DisplayName: "Test supplement", Description: "test",
			SchemaVersion: 1, Type: "string",
			Scope: "host", Cardinality: "one", Kind: "observed",
			Sensitivity: "internal", Owner: "seat:catalog-owner",
			Freshness: "1h", Lifecycle: "active", WriteAuthority: "probe-only",
		})
	})

	for _, digest := range []string{floorDigest, secondDigest} {
		rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/vocabulary/"+digest, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("vocabulary %s: code=%d body=%s", digest, rr.Code, rr.Body.String())
		}
		var doc struct {
			Digest    string            `json:"digest"`
			Document  json.RawMessage   `json:"document"`
			Signature packsig.Signature `json:"signature"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Digest != digest || len(doc.Document) == 0 {
			t.Fatalf("document shape: %+v", doc)
		}
		if doc.Signature.KeyID != keyID {
			t.Fatalf("signature key = %q want %q", doc.Signature.KeyID, keyID)
		}
		if err := packsig.VerifyVocabulary(pub, digest, doc.Signature); err != nil {
			t.Fatalf("signature does not verify: %v", err)
		}
		// The served document must be the canonical revision bytes.
		parsed, err := paramcatalog.Parse(doc.Document)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := paramcatalog.Digest(parsed); got != digest {
			t.Fatalf("document digest = %s want %s", got, digest)
		}
	}

	// An unknown digest is 404, never an unsigned/partial document.
	if rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/vocabulary/"+randomDigest(), nil); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown digest: code=%d body=%s", rr.Code, rr.Body.String())
	}

	// The active endpoint is a diagnostics view of the same shape.
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/vocabulary", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("active vocabulary: code=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestVocabularyEndpointFailsClosedWithoutSigningKey(t *testing.T) {
	srv := integrationServer(t)
	t.Setenv(envVocabularySigningKey, "")
	digest := seedVocabularyRevision(t, srv, nil)
	rr := authedJSON(t, srv, http.MethodGet, "/api/rm/v1/vocabulary/"+digest, nil)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("unsigned vocabulary: code=%d want 503 (body=%s)", rr.Code, rr.Body.String())
	}
}

func randomDigest() string {
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}
