package store

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/packsig"
	"github.com/google/uuid"
)

// TestExtensionManifestMigrationApplies proves 009 creates the manifest index
// from a clean slate and is idempotent. The transaction is rolled back so the
// lab schema is untouched.
func TestExtensionManifestMigrationApplies(t *testing.T) {
	db := integrationDB(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "migrations", "009_extension_manifest.sql"))
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	ctx := context.Background()
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DROP TABLE IF EXISTS rm.extension_manifest`); err != nil {
		t.Fatalf("drop pre-existing manifest table: %v", err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := tx.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("apply migration attempt %d: %v", attempt, err)
		}
	}
	var regclass *string
	if err := tx.QueryRow(ctx, `SELECT to_regclass('rm.extension_manifest')::text`).Scan(&regclass); err != nil {
		t.Fatalf("to_regclass: %v", err)
	}
	if regclass == nil || *regclass == "" {
		t.Fatal("rm.extension_manifest was not created")
	}
	var pkCols int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.table_constraints
		WHERE table_schema='rm' AND table_name='extension_manifest'
		  AND constraint_type='PRIMARY KEY'`).Scan(&pkCols); err != nil {
		t.Fatalf("primary key lookup: %v", err)
	}
	if pkCols != 1 {
		t.Fatalf("extension_manifest primary keys = %d, want 1", pkCols)
	}
}

func TestPackSignatureMigrationApplies(t *testing.T) {
	db := integrationDB(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "migrations", "010_pack_signature.sql"))
	if err != nil {
		t.Fatalf("read migration: %v", err)
	}
	ctx := context.Background()
	tx, err := db.Pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := tx.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("apply migration attempt %d: %v", attempt, err)
		}
	}
	var columns int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema='rm' AND table_name='extension_manifest'
		  AND column_name IN ('signature_json','signing_key_id','signed_hash')`).Scan(&columns); err != nil {
		t.Fatalf("column lookup: %v", err)
	}
	if columns != 3 {
		t.Fatalf("extension_manifest signature columns = %d, want 3", columns)
	}
}

func testHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func testPackManifest(packID string, rev int, packCaps []string, engineID string, engineCaps []string) packmanifest.Manifest {
	return packmanifest.Manifest{
		APIVersion:   packmanifest.APIVersion,
		ID:           packID,
		Rev:          rev,
		Capabilities: packCaps,
		Executors: []packmanifest.ExecutorEntry{
			{ID: engineID, Module: "engines/engine.wasm", Capabilities: engineCaps},
		},
	}
}

func publishTestArchivePack(t *testing.T, db *DB, packID string, rev int, manifest packmanifest.Manifest) string {
	t.Helper()
	index, err := BuildExtensionManifest(packID, rev, manifest)
	if err != nil {
		t.Fatalf("BuildExtensionManifest(%s@%d): %v", packID, rev, err)
	}
	hash := testHash(fmt.Sprintf("%s@%d", packID, rev))
	row := ExecutorAssetRow{ID: packID, Rev: rev, ContentHash: hash, Format: "archive"}
	if err := db.PublishExecutorWithManifest(context.Background(), row, index); err != nil {
		t.Fatalf("PublishExecutorWithManifest(%s@%d): %v", packID, rev, err)
	}
	return hash
}

func TestExtensionManifestPublishAndPinnedProvides(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	packID := "ext.it.pack." + uuid.NewString()[:8]

	engine1 := packID + ":engine"
	engine2 := packID + ":engine2"
	hash1 := publishTestArchivePack(t, db, packID, 1,
		testPackManifest(packID, 1, []string{"fs_read"}, engine1, []string{"fs_read"}))
	hash2 := publishTestArchivePack(t, db, packID, 2,
		testPackManifest(packID, 2, []string{"fs_read", "store_exec"}, engine2, []string{"store_exec"}))

	legacyID := "ext.it.legacy." + uuid.NewString()[:8]
	if err := db.PublishExecutor(ctx, ExecutorAssetRow{
		ID: legacyID, Rev: 1, ContentHash: testHash(legacyID), Format: "manifest",
	}); err != nil {
		t.Fatalf("publish legacy pack: %v", err)
	}

	if _, err := db.UpsertExtensionPin(ctx, ExtensionPin{PackID: packID, PinnedRev: 1, Enabled: true}); err != nil {
		t.Fatalf("pin archive pack: %v", err)
	}
	if _, err := db.UpsertExtensionPin(ctx, ExtensionPin{PackID: legacyID, PinnedRev: 1, Enabled: true}); err != nil {
		t.Fatalf("pin legacy pack: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.UpsertExtensionPin(ctx, ExtensionPin{PackID: packID, PinnedRev: 1, Enabled: false})
		_, _ = db.UpsertExtensionPin(ctx, ExtensionPin{PackID: legacyID, PinnedRev: 1, Enabled: false})
	})

	enabled, err := db.ListEnabledPacks(ctx)
	if err != nil {
		t.Fatalf("ListEnabledPacks: %v", err)
	}
	var archive, legacy *EnabledPack
	for i := range enabled {
		switch enabled[i].ID {
		case packID:
			archive = &enabled[i]
		case legacyID:
			legacy = &enabled[i]
		}
	}
	if archive == nil {
		t.Fatalf("archive pack %s missing from enabled packs", packID)
	}
	if archive.Rev != 1 || archive.ContentHash != hash1 {
		t.Fatalf("enabled archive = %+v, want pinned rev 1 hash %s", archive, hash1)
	}
	if archive.Provides == nil || len(archive.Provides.Executors) != 1 || archive.Provides.Executors[0].ID != engine1 {
		t.Fatalf("pinned provides = %+v, want engine %s at rev 1 (not %s)", archive.Provides, engine1, engine2)
	}
	if legacy == nil {
		t.Fatalf("legacy pack %s missing from enabled packs", legacyID)
	}
	if legacy.Provides == nil || len(legacy.Provides.Executors) != 1 || legacy.Provides.Executors[0].ID != legacyID {
		t.Fatalf("legacy synthesized provides = %+v, want pack as executor", legacy.Provides)
	}
	if legacy.Provides.Handlers == nil || legacy.Provides.Ops == nil {
		t.Fatalf("legacy provides lists must be non-nil: %+v", legacy.Provides)
	}

	gallery, err := db.ListExtensionGallery(ctx)
	if err != nil {
		t.Fatalf("ListExtensionGallery: %v", err)
	}
	var row *ExtensionGalleryRow
	for i := range gallery {
		if gallery[i].PackID == packID {
			row = &gallery[i]
			break
		}
	}
	if row == nil {
		t.Fatalf("archive pack %s missing from gallery", packID)
	}
	if row.LatestRev != 2 || row.ContentHash != hash2 {
		t.Fatalf("gallery latest = %+v, want rev 2 hash %s", row, hash2)
	}
	if row.PinnedRev == nil || *row.PinnedRev != 1 || row.PinnedContentHash == nil || *row.PinnedContentHash != hash1 {
		t.Fatalf("gallery pinned = %+v, want rev 1 hash %s", row, hash1)
	}
	if row.LatestProvides == nil || len(row.LatestProvides.Executors) != 1 || row.LatestProvides.Executors[0].ID != engine2 {
		t.Fatalf("latestProvides = %+v, want %s", row.LatestProvides, engine2)
	}
	if row.PinnedProvides == nil || len(row.PinnedProvides.Executors) != 1 || row.PinnedProvides.Executors[0].ID != engine1 {
		t.Fatalf("pinnedProvides = %+v, want %s", row.PinnedProvides, engine1)
	}
	gotCaps := strings.Join(row.Capabilities, ",")
	if gotCaps != "fs_read,store_exec" {
		t.Fatalf("gallery capabilities = %q, want fs_read,store_exec", gotCaps)
	}
}

func TestPublishExecutorPreservesSignatureOnUnsignedRepublish(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	packID := "ext.it.sig." + uuid.NewString()[:8]
	manifest := testPackManifest(packID, 1, []string{"fs_read"}, packID+":engine", []string{"fs_read"})
	hash := testHash(packID + "@1")
	row := ExecutorAssetRow{ID: packID, Rev: 1, ContentHash: hash, Format: "archive"}

	priv := ed25519.NewKeyFromSeed(bytesRepeat(0x42, ed25519.SeedSize))
	sig := packsig.Sign(priv, packID, 1, hash)
	signed := mustManifestIndex(t, packID, 1, manifest)
	sigJSON, err := json.Marshal(sig)
	if err != nil {
		t.Fatalf("marshal signature: %v", err)
	}
	signed.SignatureJSON = sigJSON
	signed.SigningKeyID = sig.KeyID
	signed.SignedHash = hash
	if err := db.PublishExecutorWithManifest(ctx, row, signed); err != nil {
		t.Fatalf("publish signed pack: %v", err)
	}
	got, err := db.GetExtensionManifest(ctx, packID, 1)
	if err != nil {
		t.Fatalf("GetExtensionManifest: %v", err)
	}
	if len(got.SignatureJSON) == 0 || got.SigningKeyID != sig.KeyID || got.SignedHash != hash {
		t.Fatalf("stored signature = %+v, want key %s hash %s", got, sig.KeyID, hash)
	}

	// Re-publishing the same immutable content hash without a signature is
	// allowed when ENGINE_PACK_TRUST is unset; it must not strip the stored
	// signature that AGENT_PACK_TRUST hosts rely on.
	unsigned := mustManifestIndex(t, packID, 1, manifest)
	if err := db.PublishExecutorWithManifest(ctx, row, unsigned); err != nil {
		t.Fatalf("unsigned republish: %v", err)
	}
	got, err = db.GetExtensionManifest(ctx, packID, 1)
	if err != nil {
		t.Fatalf("GetExtensionManifest after unsigned republish: %v", err)
	}
	if len(got.SignatureJSON) == 0 || got.SigningKeyID != sig.KeyID {
		t.Fatalf("unsigned republish stripped the signature: %+v", got)
	}

	// A new valid signature replaces the stored one.
	priv2 := ed25519.NewKeyFromSeed(bytesRepeat(0x43, ed25519.SeedSize))
	sig2 := packsig.Sign(priv2, packID, 1, hash)
	sig2JSON, err := json.Marshal(sig2)
	if err != nil {
		t.Fatalf("marshal replacement signature: %v", err)
	}
	replacement := mustManifestIndex(t, packID, 1, manifest)
	replacement.SignatureJSON = sig2JSON
	replacement.SigningKeyID = sig2.KeyID
	replacement.SignedHash = hash
	if err := db.PublishExecutorWithManifest(ctx, row, replacement); err != nil {
		t.Fatalf("signed replacement: %v", err)
	}
	got, err = db.GetExtensionManifest(ctx, packID, 1)
	if err != nil {
		t.Fatalf("GetExtensionManifest after replacement: %v", err)
	}
	if got.SigningKeyID != sig2.KeyID {
		t.Fatalf("signature replacement key = %q, want %q", got.SigningKeyID, sig2.KeyID)
	}

	// /due projects the pinned rev's signature and key id.
	if _, err := db.UpsertExtensionPin(ctx, ExtensionPin{PackID: packID, PinnedRev: 1, Enabled: true}); err != nil {
		t.Fatalf("pin pack: %v", err)
	}
	t.Cleanup(func() {
		_, _ = db.UpsertExtensionPin(ctx, ExtensionPin{PackID: packID, PinnedRev: 1, Enabled: false})
	})
	enabled, err := db.ListEnabledPacks(ctx)
	if err != nil {
		t.Fatalf("ListEnabledPacks: %v", err)
	}
	var found *EnabledPack
	for i := range enabled {
		if enabled[i].ID == packID {
			found = &enabled[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("signed pack %s missing from enabled packs", packID)
	}
	if found.Signature == nil || found.Signature.KeyID != sig2.KeyID || found.SigningKeyID != sig2.KeyID {
		t.Fatalf("enabled pack signature = %+v signingKeyId=%q, want %q", found.Signature, found.SigningKeyID, sig2.KeyID)
	}
}

func mustManifestIndex(t *testing.T, packID string, rev int, manifest packmanifest.Manifest) ExtensionManifestRow {
	t.Helper()
	index, err := BuildExtensionManifest(packID, rev, manifest)
	if err != nil {
		t.Fatalf("BuildExtensionManifest(%s@%d): %v", packID, rev, err)
	}
	return index
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestValidateExecutorRef(t *testing.T) {
	db := integrationDB(t)
	ctx := context.Background()
	packID := "ext.it.refs." + uuid.NewString()[:8]
	engineID := packID + ":engine"
	publishTestArchivePack(t, db, packID, 1,
		testPackManifest(packID, 1, []string{"fs_read"}, engineID, []string{"fs_read"}))

	legacyID := "ext.it.refs.legacy." + uuid.NewString()[:8]
	if err := db.PublishExecutor(ctx, ExecutorAssetRow{
		ID: legacyID, Rev: 1, ContentHash: testHash(legacyID), Format: "wasm",
	}); err != nil {
		t.Fatalf("publish legacy pack: %v", err)
	}

	cases := []struct {
		name    string
		ref     ExecutorRef
		wantErr string
	}{
		{name: "exec unchecked", ref: ExecutorRef{ID: "exec.statement_batch", Rev: 1}},
		{name: "declared engine", ref: ExecutorRef{ID: engineID, Rev: 1}},
		{name: "legacy bare", ref: ExecutorRef{ID: legacyID, Rev: 1}},
		{name: "archive bare", ref: ExecutorRef{ID: packID, Rev: 1}, wantErr: "bundle requires engine id"},
		{name: "missing engine", ref: ExecutorRef{ID: packID + ":missing", Rev: 1}, wantErr: "does not declare that engine"},
		{name: "missing pack", ref: ExecutorRef{ID: packID + ":engine", Rev: 9}, wantErr: "not indexed in the extension manifest"},
		{name: "unknown bare", ref: ExecutorRef{ID: "ext.it.absent." + uuid.NewString()[:8], Rev: 1}, wantErr: "not in the executor asset registry"},
		{name: "malformed engine id", ref: ExecutorRef{ID: packID + ":a:b", Rev: 1}, wantErr: "not a valid extension executor id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := db.ValidateExecutorRef(ctx, tc.ref)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateExecutorRef(%+v) = %v, want nil", tc.ref, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidateExecutorRef(%+v) = %v, want error containing %q", tc.ref, err, tc.wantErr)
			}
		})
	}
}
