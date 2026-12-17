package vocabulary

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/store"
	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/fatterdev/relando/pkg/paramcatalog"
)

const supplementID = "test.vocab.supplement"

type fakeFetcher struct {
	doc   Document
	err   error
	calls int
}

func (f *fakeFetcher) FetchVocabulary(ctx context.Context, digest string) (Document, error) {
	f.calls++
	if f.err != nil {
		return Document{}, f.err
	}
	return f.doc, nil
}

func testStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func testKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey, packsig.TrustStore) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub, packsig.TrustStore{packsig.KeyID(pub): pub}
}

func signedSupplement(t *testing.T, priv ed25519.PrivateKey) Document {
	t.Helper()
	floor, err := paramcatalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	// Load() is shared read-only data: clone before adding the supplement.
	raw, err := paramcatalog.Canonical(floor)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := paramcatalog.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	catalog.Parameters = append(catalog.Parameters, paramcatalog.Parameter{
		ID: supplementID, DisplayName: "Test supplement", Description: "test",
		SchemaVersion: 1, Type: "string", Scope: "host", Cardinality: "one",
		Kind: "observed", Sensitivity: "internal", Owner: "seat:catalog-owner",
		Freshness: "1h", Lifecycle: "active", WriteAuthority: "probe-only",
	})
	canonical, err := paramcatalog.Canonical(catalog)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := paramcatalog.Digest(catalog)
	if err != nil {
		t.Fatal(err)
	}
	return Document{
		Digest: digest, SchemaVersion: catalog.SchemaVersion, Document: canonical,
		Signature: packsig.SignVocabulary(priv, "", digest), Source: "fetch",
	}
}

func waitForSupplement(t *testing.T, m *Manager, want bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, ok := m.Catalog().LookupVersion(supplementID, 1)
		if ok == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, ok := m.Catalog().LookupVersion(supplementID, 1)
	t.Fatalf("supplement presence = %v, want %v", ok, want)
}

func TestTriggerSkipsEmbeddedFloor(t *testing.T) {
	_, _, trust := testKey(t)
	fetcher := &fakeFetcher{}
	m := New(testStore(t), trust, fetcher)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Stop()
	m.Trigger(paramcatalog.EmbeddedVersion())
	time.Sleep(50 * time.Millisecond)
	if fetcher.calls != 0 {
		t.Fatalf("floor digest was fetched %d times", fetcher.calls)
	}
}

func TestRuntimeSupplementFetchesCachesAndSurvivesRestart(t *testing.T) {
	priv, _, trust := testKey(t)
	doc := signedSupplement(t, priv)
	st := testStore(t)
	fetcher := &fakeFetcher{doc: doc}
	m := New(st, trust, fetcher)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Stop()

	m.Trigger(doc.Digest)
	waitForSupplement(t, m, true)
	if digest, source := m.Current(); digest != doc.Digest || source != "fetch" {
		t.Fatalf("current = %s/%s", digest, source)
	}
	m.Stop()

	// Engine outage: a new manager loads the SQLite cache and keeps working.
	outage := &fakeFetcher{err: context.DeadlineExceeded}
	m2 := New(st, trust, outage)
	if _, ok := m2.Catalog().LookupVersion(supplementID, 1); !ok {
		t.Fatal("cached supplement was not restored after restart")
	}
	if digest, _ := m2.Current(); digest != doc.Digest {
		t.Fatalf("restored digest = %s", digest)
	}
}

func TestBadSignatureIsRejectedAndLastKnownGoodStays(t *testing.T) {
	priv, _, trust := testKey(t)
	good := signedSupplement(t, priv)
	badPriv, _, _ := testKey(t)
	bad := good
	bad.Signature = packsig.SignVocabulary(badPriv, "", bad.Digest)

	// A fresh manager with a bad signature rejects the document whole.
	st := testStore(t)
	m := New(st, trust, &fakeFetcher{doc: bad})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	defer m.Stop()
	m.Trigger(bad.Digest)
	time.Sleep(100 * time.Millisecond)
	if _, ok := m.Catalog().LookupVersion(supplementID, 1); ok {
		t.Fatal("bad signature was accepted")
	}
	if digest, source := m.Current(); digest != paramcatalog.EmbeddedVersion() || source != "floor" {
		t.Fatalf("current = %s/%s want floor", digest, source)
	}

	// A good document already cached stays after a rejected fetch.
	m.Stop()
	st2 := testStore(t)
	m2 := New(st2, trust, &fakeFetcher{doc: good})
	m2.Start(ctx)
	defer m2.Stop()
	m2.Trigger(good.Digest)
	waitForSupplement(t, m2, true)
	// Force a re-fetch of the same digest with a bad signature; the verified
	// cache still holds the good row and must stay current.
	m2.fetch = &fakeFetcher{doc: bad}
	m2.fetchOnce(ctx, good.Digest)
	if _, ok := m2.Catalog().LookupVersion(supplementID, 1); !ok {
		t.Fatal("last known good supplement was lost")
	}
	if digest, _ := m2.Current(); digest != good.Digest {
		t.Fatalf("current digest = %s want %s", digest, good.Digest)
	}
}

func TestAirGappedImport(t *testing.T) {
	priv, _, trust := testKey(t)
	doc := signedSupplement(t, priv)
	raw, _ := json.Marshal(doc)
	st := testStore(t)
	m := New(st, trust, nil)
	if _, ok := m.Catalog().LookupVersion(supplementID, 1); ok {
		t.Fatal("supplement present before import")
	}
	digest, err := m.Import(context.Background(), raw)
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	if digest != doc.Digest {
		t.Fatalf("import digest = %s want %s", digest, doc.Digest)
	}
	if _, ok := m.Catalog().LookupVersion(supplementID, 1); !ok {
		t.Fatal("imported supplement not in the catalog")
	}
	if _, source := m.Current(); source != "import" {
		t.Fatalf("source = %s want import", source)
	}
	// A second manager (offline restart) loads the imported row.
	m2 := New(st, trust, nil)
	if _, ok := m2.Catalog().LookupVersion(supplementID, 1); !ok {
		t.Fatal("imported supplement not restored")
	}
}

func TestVocabularySameTrustStore(t *testing.T) {
	priv, pub, trust := testKey(t)
	otherPriv, otherPub, _ := testKey(t)
	doc := signedSupplement(t, priv)
	if err := trust.VerifyVocabulary(doc.Digest, doc.Signature); err != nil {
		t.Fatalf("trusted signature: %v", err)
	}
	if err := packsig.VerifyVocabulary(otherPub, doc.Digest, doc.Signature); err == nil {
		t.Fatal("untrusted key verified")
	}
	// A key absent from the store is rejected by the same store, not a second
	// vocabulary-specific list.
	missing := packsig.TrustStore{packsig.KeyID(pub): pub}
	if err := missing.VerifyVocabulary(doc.Digest, packsig.SignVocabulary(otherPriv, "", doc.Digest)); err == nil {
		t.Fatal("untrusted key accepted by the trust store")
	}
}

func TestVocabularyCacheIntegrity(t *testing.T) {
	priv, _, trust := testKey(t)
	doc := signedSupplement(t, priv)
	st := testStore(t)
	m := New(st, trust, &fakeFetcher{doc: doc})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	m.Trigger(doc.Digest)
	waitForSupplement(t, m, true)
	m.Stop()

	// Tamper the cached document; the next manager discards the row and keeps
	// the floor, so the supplement parameter fences.
	tampered := string(doc.Document) + " "
	if err := st.UpsertVocabularyRevision(context.Background(), store.VocabularyRevision{
		Digest: doc.Digest, DocumentJSON: tampered,
		SignatureJSON: mustJSON(doc.Signature), SigningKeyID: doc.Signature.KeyID,
		Source: "fetch",
	}); err != nil {
		t.Fatal(err)
	}
	m2 := New(st, trust, nil)
	if _, ok := m2.Catalog().LookupVersion(supplementID, 1); ok {
		t.Fatal("tampered cache row was used")
	}
	if _, ok := m2.Catalog().Lookup("sql.shared"); !ok {
		t.Fatal("floor was lost with the tampered row")
	}
	rows, err := st.ListVocabularyRevisions(context.Background(), 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("tampered row not discarded: %+v", rows)
	}
}

func mustJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
