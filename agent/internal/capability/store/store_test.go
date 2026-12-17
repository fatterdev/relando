package store

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
)

func sqliteTestPolicy(mode string) capability.StorePolicy {
	return capability.StorePolicy{
		Driver:    "sqlite",
		DSNSecret: "dbDsn",
		Mode:      mode,
		MaxRows:   100,
		MaxBytes:  1 << 20,
		// Generous: these tests exercise semantics, not timing. Timeout
		// enforcement is covered by TestStoreTimeout with a blocking adapter.
		Timeout:    "60s",
		AllowTx:    true,
		AllowMulti: true,
	}
}

func sqliteTestDSN(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "capability-store.db")
}

func storeExec(t *testing.T, policy capability.StorePolicy, dsn string, req capability.StoreRequest) (capability.StoreResult, error) {
	t.Helper()
	return NewHandler().Exec(context.Background(), "appdb", policy, dsn, req)
}

func setupItems(t *testing.T, dsn string) {
	t.Helper()
	policy := sqliteTestPolicy(ModeReadWrite)
	if _, err := storeExec(t, policy, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, score REAL)"},
	}}); err != nil {
		t.Fatalf("create table: %v", err)
	}
}

func TestStoreMaxConnsPolicy(t *testing.T) {
	req := capability.StoreRequest{Statements: []capability.StoreStatement{{SQL: "select 1"}}}
	policy := sqliteTestPolicy(ModeReadOnly)
	policy.MaxConns = 4
	opts, err := validateStoreRequest("appdb", policy, "file::memory:", req)
	if err != nil {
		t.Fatalf("maxConns 4 should be valid: %v", err)
	}
	if opts.MaxConns != 4 {
		t.Fatalf("MaxConns = %d, want 4", opts.MaxConns)
	}

	policy.MaxConns = 0
	opts, err = validateStoreRequest("appdb", policy, "file::memory:", req)
	if err != nil {
		t.Fatalf("default maxConns should be valid: %v", err)
	}
	if opts.MaxConns != capability.DefaultStoreMaxConns {
		t.Fatalf("default MaxConns = %d, want %d", opts.MaxConns, capability.DefaultStoreMaxConns)
	}

	policy.MaxConns = capability.MaxStoreConns + 1
	if _, err := validateStoreRequest("appdb", policy, "file::memory:", req); !errors.Is(err, capability.ErrInvalid) {
		t.Fatalf("expected invalid for maxConns above cap, got %v", err)
	}
}

func TestStoreAdapterRegistry(t *testing.T) {
	want := []string{"mysql", "postgres", "sqlite", "sqlserver"}
	if got := StoreAdapterNames(); !slices.Equal(got, want) {
		t.Fatalf("StoreAdapterNames() = %v, want %v", got, want)
	}
	for _, name := range want {
		adapter, ok := LookupStoreAdapter(name)
		if !ok {
			t.Fatalf("driver %q not registered", name)
		}
		if adapter.Name() != name {
			t.Fatalf("adapter %q Name() = %q", name, adapter.Name())
		}
	}
	if _, ok := LookupStoreAdapter("oracle"); ok {
		t.Fatal("unknown driver unexpectedly registered")
	}
	if _, ok := LookupStoreAdapter("  POSTGRES  "); !ok {
		t.Fatal("driver lookup should be case/space insensitive")
	}
}

func TestStoreUnknownDriverRejectedAtExecution(t *testing.T) {
	policy := sqliteTestPolicy(ModeReadOnly)
	policy.Driver = "oracle"
	_, err := storeExec(t, policy, "ignored-dsn", capability.StoreRequest{
		Statements: []capability.StoreStatement{{SQL: "SELECT 1"}},
	})
	if !errors.Is(err, capability.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

func TestSQLiteParameterizedMatrix(t *testing.T) {
	dsn := sqliteTestDSN(t)
	rw := sqliteTestPolicy(ModeReadWrite)
	setupItems(t, dsn)

	injection := "bob'); DROP TABLE items; --"
	res, err := storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "INSERT INTO items (id, name, score) VALUES (?, ?, ?)", Params: []any{1, "alice", 1.5}},
		{SQL: "INSERT INTO items (id, name, score) VALUES (?, ?, ?)", Params: []any{2, injection, 2.5}},
	}})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if res.RowsAffected != 2 {
		t.Fatalf("RowsAffected = %d, want 2", res.RowsAffected)
	}

	res, err = storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT name FROM items WHERE id = ?", Params: []any{1}},
	}})
	if err != nil {
		t.Fatalf("select by param: %v", err)
	}
	if !slices.Equal(res.Columns, []string{"name"}) {
		t.Fatalf("Columns = %v", res.Columns)
	}
	if len(res.Rows) != 1 || len(res.Rows[0]) != 1 || res.Rows[0][0] != "alice" {
		t.Fatalf("Rows = %v", res.Rows)
	}

	res, err = storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT id, name FROM items ORDER BY id"},
	}})
	if err != nil {
		t.Fatalf("select all: %v", err)
	}
	if len(res.Rows) != 2 {
		t.Fatalf("Rows = %v, want 2 rows", res.Rows)
	}
	if res.Rows[1][1] != injection {
		t.Fatalf("parameter was not bound literally: %v", res.Rows[1][1])
	}
}

func TestSQLiteTransactionCommitAndRollback(t *testing.T) {
	dsn := sqliteTestDSN(t)
	rw := sqliteTestPolicy(ModeReadWrite)
	setupItems(t, dsn)

	res, err := storeExec(t, rw, dsn, capability.StoreRequest{Tx: true, Statements: []capability.StoreStatement{
		{SQL: "INSERT INTO items (id, name) VALUES (?, ?)", Params: []any{1, "one"}},
		{SQL: "INSERT INTO items (id, name) VALUES (?, ?)", Params: []any{2, "two"}},
	}})
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	if res.RowsAffected != 2 {
		t.Fatalf("RowsAffected = %d, want 2", res.RowsAffected)
	}

	_, err = storeExec(t, rw, dsn, capability.StoreRequest{Tx: true, Statements: []capability.StoreStatement{
		{SQL: "INSERT INTO items (id, name) VALUES (?, ?)", Params: []any{3, "three"}},
		{SQL: "INSERT INTO missing_table (id) VALUES (?)", Params: []any{4}},
	}})
	if err == nil {
		t.Fatal("expected rollback error")
	}

	res, err = storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT COUNT(*) FROM items"},
	}})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0][0] != int64(2) {
		t.Fatalf("count after rollback = %v, want 2", res.Rows)
	}

	noTx := rw
	noTx.AllowTx = false
	_, err = storeExec(t, noTx, dsn, capability.StoreRequest{Tx: true, Statements: []capability.StoreStatement{
		{SQL: "INSERT INTO items (id, name) VALUES (?, ?)", Params: []any{5, "five"}},
	}})
	if !errors.Is(err, capability.ErrDenied) {
		t.Fatalf("tx without allowTx: err = %v, want ErrDenied", err)
	}
}

func TestSQLiteReadOnlyMode(t *testing.T) {
	dsn := sqliteTestDSN(t)
	setupItems(t, dsn)
	ro := sqliteTestPolicy(ModeReadOnly)

	res, err := storeExec(t, ro, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT COUNT(*) FROM items"},
	}})
	if err != nil {
		t.Fatalf("read-only select: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0][0] != int64(0) {
		t.Fatalf("Rows = %v", res.Rows)
	}

	denied := []string{
		"INSERT INTO items (id, name) VALUES (1, 'x')",
		"UPDATE items SET name = 'x'",
		"DELETE FROM items",
		"CREATE TABLE nope (id INTEGER)",
		"SELECT 1 INTO nope",
		"EXPLAIN ANALYZE SELECT 1",
		"PRAGMA journal_mode = WAL",
		// SQL Server/SQLite treat the backslash literally, so the DELETE is a
		// second statement and must be denied.
		`SELECT 'a\' ; DELETE FROM items`,
		// Block comments do not nest in MySQL/SQLite; the DELETE is outside.
		"SELECT 1 /* /* */ ; DELETE FROM items; -- */",
	}
	for _, sqlText := range denied {
		_, err := storeExec(t, ro, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{{SQL: sqlText}}})
		if !errors.Is(err, capability.ErrDenied) {
			t.Fatalf("%q: err = %v, want ErrDenied", sqlText, err)
		}
	}

	allowed := []string{
		"WITH x AS (SELECT 1 AS n) SELECT n FROM x",
		"SELECT 'INSERT INTO t; DROP TABLE t' AS literal",
	}
	for _, sqlText := range allowed {
		if _, err := storeExec(t, ro, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{{SQL: sqlText}}}); err != nil {
			t.Fatalf("%q: unexpected denial: %v", sqlText, err)
		}
	}
}

// TestSQLiteReadOnlySession proves the adapter sets a read-only session, not
// only the statement classifier: a write executed directly through the adapter
// is rejected by SQLite itself.
func TestSQLiteReadOnlySession(t *testing.T) {
	dsn := sqliteTestDSN(t)
	setupItems(t, dsn)

	adapter, ok := LookupStoreAdapter("sqlite")
	if !ok {
		t.Fatal("sqlite adapter missing")
	}
	conn, err := adapter.Open(context.Background(), dsn, StoreOptions{Mode: ModeReadOnly, MaxRows: 10, MaxBytes: 1024})
	if err != nil {
		t.Fatalf("open read-only: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Exec(context.Background(), Statement{SQL: "INSERT INTO items (id, name) VALUES (1, 'x')"}); err == nil {
		t.Fatal("read-only session allowed a write")
	}
}

func TestSQLiteLimits(t *testing.T) {
	dsn := sqliteTestDSN(t)
	rw := sqliteTestPolicy(ModeReadWrite)
	setupItems(t, dsn)

	if _, err := storeExec(t, rw, dsn, capability.StoreRequest{Tx: true, Statements: []capability.StoreStatement{
		{SQL: "INSERT INTO items (id, name) VALUES (1, 'a')"},
		{SQL: "INSERT INTO items (id, name) VALUES (2, 'b')"},
		{SQL: "INSERT INTO items (id, name) VALUES (3, 'c')"},
	}}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	rowLimited := rw
	rowLimited.MaxRows = 2
	_, err := storeExec(t, rowLimited, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT id FROM items ORDER BY id"},
	}})
	if !errors.Is(err, capability.ErrLimit) {
		t.Fatalf("maxRows: err = %v, want ErrLimit", err)
	}

	byteLimited := rw
	byteLimited.MaxBytes = 8
	_, err = storeExec(t, byteLimited, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT 'abcdefghij' AS value"},
	}})
	if !errors.Is(err, capability.ErrLimit) {
		t.Fatalf("maxBytes: err = %v, want ErrLimit", err)
	}
}

func TestSQLiteMultiStatementPolicy(t *testing.T) {
	dsn := sqliteTestDSN(t)
	rw := sqliteTestPolicy(ModeReadWrite)
	rw.AllowMulti = false

	_, err := storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT 1; SELECT 2"},
	}})
	if !errors.Is(err, capability.ErrDenied) {
		t.Fatalf("multi without allowMulti: err = %v, want ErrDenied", err)
	}

	rw.AllowMulti = true
	res, err := storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT 1 AS a; SELECT 2 AS b"},
	}})
	if err != nil {
		t.Fatalf("multi with allowMulti: %v", err)
	}
	if !slices.Equal(res.Columns, []string{"b"}) || len(res.Rows) != 1 || res.Rows[0][0] != int64(2) {
		t.Fatalf("last result set = columns %v rows %v", res.Columns, res.Rows)
	}

	_, err = storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT ?; SELECT 2", Params: []any{1}},
	}})
	if !errors.Is(err, capability.ErrInvalid) {
		t.Fatalf("multi with params: err = %v, want ErrInvalid", err)
	}

	res, err = storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT 'a;b' AS value"},
	}})
	if err != nil {
		t.Fatalf("literal semicolon: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0][0] != "a;b" {
		t.Fatalf("literal semicolon result = %v", res.Rows)
	}
}

func TestSQLiteCTEWriteUsesExec(t *testing.T) {
	dsn := sqliteTestDSN(t)
	rw := sqliteTestPolicy(ModeReadWrite)
	setupItems(t, dsn)
	if _, err := storeExec(t, rw, dsn, capability.StoreRequest{Tx: true, Statements: []capability.StoreStatement{
		{SQL: "INSERT INTO items (id, name) VALUES (1, 'a')"},
		{SQL: "INSERT INTO items (id, name) VALUES (2, 'b')"},
	}}); err != nil {
		t.Fatalf("seed: %v", err)
	}

	res, err := storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "WITH target AS (SELECT 1 AS id) DELETE FROM items WHERE id IN (SELECT id FROM target)"},
	}})
	if err != nil {
		t.Fatalf("data-modifying CTE: %v", err)
	}
	if res.RowsAffected != 1 {
		t.Fatalf("RowsAffected = %d, want 1 (CTE write must use Exec)", res.RowsAffected)
	}
}

func TestSQLiteBinaryValueBase64(t *testing.T) {
	dsn := sqliteTestDSN(t)
	rw := sqliteTestPolicy(ModeReadWrite)
	setupItems(t, dsn)
	if _, err := storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "INSERT INTO items (id, name) VALUES (?, ?)", Params: []any{1, []byte{0xff, 0x00}}},
	}}); err != nil {
		t.Fatalf("insert blob: %v", err)
	}
	res, err := storeExec(t, rw, dsn, capability.StoreRequest{Statements: []capability.StoreStatement{
		{SQL: "SELECT name FROM items WHERE id = 1"},
	}})
	if err != nil {
		t.Fatalf("select blob: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0][0] != "/wA=" {
		t.Fatalf("binary value = %v, want base64 /wA=", res.Rows)
	}
}

type testBlockingAdapter struct{}

func (testBlockingAdapter) Name() string { return "test-blocking" }

func (testBlockingAdapter) Open(context.Context, string, StoreOptions) (StoreConn, error) {
	return testBlockingConn{}, nil
}

type testBlockingConn struct{}

func (testBlockingConn) Exec(ctx context.Context, _ Statement) (Result, error) {
	<-ctx.Done()
	return Result{}, ctx.Err()
}

func (testBlockingConn) Close() error { return nil }

func TestStoreTimeout(t *testing.T) {
	const name = "test-blocking"
	RegisterStoreAdapter(testBlockingAdapter{})
	t.Cleanup(func() {
		registryMu.Lock()
		delete(registry, name)
		registryMu.Unlock()
	})

	policy := capability.StorePolicy{Driver: name, Mode: ModeReadWrite, Timeout: "20ms"}
	start := time.Now()
	_, err := storeExec(t, policy, "dsn", capability.StoreRequest{
		Statements: []capability.StoreStatement{{SQL: "SELECT 1"}},
	})
	if !errors.Is(err, capability.ErrLimit) {
		t.Fatalf("err = %v, want ErrLimit", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout not enforced: elapsed %s", elapsed)
	}
}

func TestStoreEmptyDSNAndStatements(t *testing.T) {
	policy := sqliteTestPolicy(ModeReadOnly)
	if _, err := storeExec(t, policy, "", capability.StoreRequest{
		Statements: []capability.StoreStatement{{SQL: "SELECT 1"}},
	}); !errors.Is(err, capability.ErrInvalid) {
		t.Fatalf("empty DSN: err = %v, want ErrInvalid", err)
	}
	if _, err := storeExec(t, policy, sqliteTestDSN(t), capability.StoreRequest{}); !errors.Is(err, capability.ErrInvalid) {
		t.Fatalf("empty statements: err = %v, want ErrInvalid", err)
	}
}
