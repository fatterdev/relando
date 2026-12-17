package store

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestCatalogRowJSONCamelCase(t *testing.T) {
	uri := "s3://relando-artifacts/objects/abc"
	hash := "abc"
	by := "tester"
	row := CatalogRow{
		EntryID:       "sql_52",
		Rev:           1,
		Family:        "sql",
		WhenDoc:       json.RawMessage(`{"all":[{"dim":"sql.shared","op":"eq","value":51}]}`),
		RequiresDoc:   json.RawMessage(`{}`),
		AdvancesDoc:   json.RawMessage(`{"sql.shared":52}`),
		OfferMode:     "always",
		StartMode:     "unattended",
		Priority:      10,
		ArtifactURI:   &uri,
		ContentHash:   &hash,
		ExecutorRef:   ExecutorRef{ID: "exec.statement_batch", Rev: 1},
		SchemaVersion: 2,
		PublishedBy:   &by,
		IsDisabled:    true,
	}
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"entryId", "rev", "family", "whenDoc", "requiresDoc", "advancesDoc",
		"offerMode", "startMode", "priority", "artifactUri", "contentHash",
		"executorRef", "schemaVersion", "publishedBy",
	} {
		if _, ok := m[key]; !ok {
			t.Fatalf("missing camelCase key %q in %s", key, b)
		}
	}
	ref, ok := m["executorRef"].(map[string]any)
	if !ok || ref["id"] != "exec.statement_batch" {
		t.Fatalf("executorRef malformed: %v", m["executorRef"])
	}
	if _, ok := m["EntryID"]; ok {
		t.Fatalf("unexpected PascalCase EntryID in %s", b)
	}
	if _, ok := m["isDisabled"]; ok {
		t.Fatalf("isDisabled must be omitted from JSON, got %s", b)
	}
}

// TestSRBaselineStoreShape verifies the SR0 store-shape assumption against a
// freshly migrated scratch database: the catalog revision stores canonical text
// plus an integer schema version, admission stores the whole contract as jsonb,
// and neither table has a CHECK constraint that would reject a v2 contract.
// Without TEST_DATABASE_URL the test skips (scratchDB does that).
func TestSRBaselineStoreShape(t *testing.T) {
	db, ctx := scratchDB(t, "sr_baseline_store_shape")

	columns := []struct {
		table    string
		column   string
		dataType string
		udtName  string
	}{
		{"parameter_admission", "contract_json", "jsonb", "jsonb"},
		{"parameter_admission", "schema_version", "integer", "int4"},
		{"parameter_catalog_revision", "document_json", "text", "text"},
		{"parameter_catalog_revision", "schema_version", "integer", "int4"},
	}
	for _, column := range columns {
		var dataType, udtName string
		err := db.Pool.QueryRow(ctx, `
			SELECT data_type, udt_name
			FROM information_schema.columns
			WHERE table_schema = 'rm' AND table_name = $1 AND column_name = $2`,
			column.table, column.column).Scan(&dataType, &udtName)
		if err != nil {
			t.Fatalf("read %s.%s: %v", column.table, column.column, err)
		}
		if dataType != column.dataType || udtName != column.udtName {
			t.Fatalf("%s.%s = (%s, %s), want (%s, %s)",
				column.table, column.column, dataType, udtName, column.dataType, column.udtName)
		}
	}

	for _, table := range []string{"parameter_admission", "parameter_catalog_revision"} {
		rows, err := db.Pool.Query(ctx, `
			SELECT conname, pg_get_constraintdef(oid)
			FROM pg_constraint
			WHERE conrelid = to_regclass('rm.' || $1) AND contype = 'c'`, table)
		if err != nil {
			t.Fatalf("read CHECK constraints on rm.%s: %v", table, err)
		}
		for rows.Next() {
			var name, definition string
			if err := rows.Scan(&name, &definition); err != nil {
				rows.Close()
				t.Fatalf("scan CHECK constraint on rm.%s: %v", table, err)
			}
			if strings.Contains(definition, "contract_json") ||
				strings.Contains(definition, "document_json") ||
				strings.Contains(definition, "schema_version") {
				rows.Close()
				t.Fatalf("rm.%s CHECK %q constrains the v2 payload: %s", table, name, definition)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatalf("iterate CHECK constraints on rm.%s: %v", table, err)
		}
		rows.Close()
	}

	// A v2-shaped contract (including fields SR1 has not added yet) must fit the
	// existing jsonb column. This proves the SR0 conclusion without waiting for
	// SR1 to compile the fields.
	id := "sr.baseline.store.shape"
	raw := json.RawMessage(`{"id":"sr.baseline.store.shape","schemaVersion":2,"digestVersion":2,"constraints":{"min":0},"unit":"By","conceptRefs":[{"system":"sr","id":"baseline"}],"examples":[1,2]}`)
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.parameter_admission
			(parameter_id, schema_version, state, contract_json, contract_digest, owner)
		VALUES ($1, 2, 'proposed', $2::jsonb, 'sr-baseline', 'seat:catalog-owner')`,
		id, raw); err != nil {
		t.Fatalf("insert v2-shaped contract into jsonb: %v", err)
	}
	var gotRaw []byte
	if err := db.Pool.QueryRow(ctx, `
		SELECT contract_json FROM rm.parameter_admission
		WHERE parameter_id = $1 AND schema_version = 2`, id).Scan(&gotRaw); err != nil {
		t.Fatalf("read v2-shaped contract: %v", err)
	}
	var want, got any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("unmarshal want: %v", err)
	}
	if err := json.Unmarshal(gotRaw, &got); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("jsonb round-trip = %v, want %v", got, want)
	}

	// The revision table stores canonical text and an integer schema version;
	// a v2-shaped document must fit without a schema migration.
	doc := `{"schemaVersion":2,"parameters":[],"legacyDims":[],"aliases":[]}`
	if _, err := db.Pool.Exec(ctx, `
		INSERT INTO rm.parameter_catalog_revision
			(digest, schema_version, document_json, source)
		VALUES ('sr-baseline-doc', 2, $1, 'migration')`, doc); err != nil {
		t.Fatalf("insert v2-shaped catalog revision: %v", err)
	}
	var gotDoc string
	var gotSchema int
	if err := db.Pool.QueryRow(ctx, `
		SELECT document_json, schema_version
		FROM rm.parameter_catalog_revision
		WHERE digest = 'sr-baseline-doc'`).Scan(&gotDoc, &gotSchema); err != nil {
		t.Fatalf("read v2-shaped catalog revision: %v", err)
	}
	if gotDoc != doc || gotSchema != 2 {
		t.Fatalf("catalog revision round-trip = (%q, %d), want (%q, 2)", gotDoc, gotSchema, doc)
	}
}
