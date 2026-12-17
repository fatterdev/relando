package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// sqlAdapter is the shared database/sql StoreAdapter implementation. Each
// driver file registers one instance with its database/sql driver name and,
// where the engine supports it, a read-only session statement.
type sqlAdapter struct {
	name        string
	driver      string
	readOnlySQL string
}

func (a *sqlAdapter) Name() string { return a.name }

func (a *sqlAdapter) Open(ctx context.Context, dsn string, opts StoreOptions) (StoreConn, error) {
	db, err := sql.Open(a.driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", a.name, err)
	}
	// The per-profile maxConns limit (default 1) keeps session-level settings
	// (read-only mode) reliable and bounds concurrent statements.
	maxConns := opts.MaxConns
	if maxConns <= 0 {
		maxConns = capability.DefaultStoreMaxConns
	}
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxLifetime(0)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: ping: %w", a.name, err)
	}
	if opts.Mode == ModeReadOnly && a.readOnlySQL != "" {
		if _, err := db.ExecContext(ctx, a.readOnlySQL); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("%s: read-only session: %w", a.name, err)
		}
	}
	return &sqlConn{db: db, opts: opts}, nil
}

type sqlConn struct {
	db   *sql.DB
	opts StoreOptions
}

func (c *sqlConn) Close() error { return c.db.Close() }

func (c *sqlConn) BeginTx(ctx context.Context) (Tx, error) {
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &sqlTx{tx: tx, opts: c.opts}, nil
}

func (c *sqlConn) Exec(ctx context.Context, stmt Statement) (Result, error) {
	return execSQL(ctx, c.db, stmt, c.opts)
}

type sqlTx struct {
	tx   *sql.Tx
	opts StoreOptions
}

func (t *sqlTx) Exec(ctx context.Context, stmt Statement) (Result, error) {
	return execSQL(ctx, t.tx, stmt, t.opts)
}

func (t *sqlTx) Commit() error   { return t.tx.Commit() }
func (t *sqlTx) Rollback() error { return t.tx.Rollback() }

type sqlQueryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func execSQL(ctx context.Context, q sqlQueryer, stmt Statement, opts StoreOptions) (Result, error) {
	if isRowReturningSQL(stmt.SQL) {
		rows, err := q.QueryContext(ctx, stmt.SQL, stmt.Params...)
		if err != nil {
			return Result{}, err
		}
		defer func() { _ = rows.Close() }()
		return scanSQLRows(rows, opts)
	}
	res, err := q.ExecContext(ctx, stmt.SQL, stmt.Params...)
	if err != nil {
		return Result{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		affected = 0
	}
	return Result{RowsAffected: affected}, nil
}

func scanSQLRows(rows *sql.Rows, opts StoreOptions) (Result, error) {
	columns, err := rows.Columns()
	if err != nil {
		return Result{}, err
	}
	result := Result{Columns: columns}
	estimated := 0
	for _, column := range columns {
		estimated += len(column) + 4
	}
	for rows.Next() {
		if opts.MaxRows > 0 && len(result.Rows) >= opts.MaxRows {
			return Result{}, fmt.Errorf("%w: result exceeds maxRows %d", capability.ErrLimit, opts.MaxRows)
		}
		raw := make([]any, len(columns))
		dest := make([]any, len(columns))
		for i := range raw {
			dest[i] = &raw[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return Result{}, err
		}
		row := make([]any, len(columns))
		for i, value := range raw {
			row[i] = jsonValue(value)
		}
		estimated += len(columns) + 4
		for _, value := range row {
			estimated += jsonValueSize(value) + 1
		}
		if opts.MaxBytes > 0 && estimated > opts.MaxBytes {
			return Result{}, fmt.Errorf("%w: result exceeds maxBytes %d", capability.ErrLimit, opts.MaxBytes)
		}
		result.Rows = append(result.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return Result{}, err
	}
	return result, nil
}

// jsonValue converts driver values into JSON-friendly values. Text columns are
// returned as strings; binary values that are not valid UTF-8 are base64.
func jsonValue(value any) any {
	switch v := value.(type) {
	case nil:
		return nil
	case []byte:
		if utf8.Valid(v) {
			return string(v)
		}
		return base64.StdEncoding.EncodeToString(v)
	case time.Time:
		return v.UTC().Format(time.RFC3339Nano)
	default:
		return value
	}
}

func jsonValueSize(value any) int {
	raw, err := json.Marshal(value)
	if err != nil {
		return len(fmt.Sprint(value))
	}
	return len(raw)
}
