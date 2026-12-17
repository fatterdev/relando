// Package testdb creates throwaway Postgres databases for integration tests.
//
// It is test support only: no production code imports it. Each test gets its
// own uniquely named database on the server behind TEST_DATABASE_URL, so two
// tests can apply the migrations concurrently (and repeatedly) without
// replaying DDL into one shared schema. The admin database named by the DSN is
// only used for CREATE/DROP DATABASE; its rm schema is never touched.
package testdb

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// NewScratch creates a uniquely named database on the server behind adminDSN
// and returns a pool connected to it plus a cleanup that closes the pool and
// drops the database. The caller must register the cleanup (for example with
// t.Cleanup) before creating other resources.
func NewScratch(ctx context.Context, adminDSN, label string) (*pgxpool.Pool, func(), error) {
	adminCfg, err := pgx.ParseConfig(adminDSN)
	if err != nil {
		return nil, nil, fmt.Errorf("parse admin dsn: %w", err)
	}
	admin, err := pgx.ConnectConfig(ctx, adminCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("connect admin database: %w", err)
	}
	name := scratchName(label)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		_ = admin.Close(ctx)
		return nil, nil, fmt.Errorf("create scratch database %s: %w", name, err)
	}

	poolCfg, err := pgxpool.ParseConfig(adminDSN)
	if err != nil {
		_ = admin.Close(ctx)
		return nil, nil, fmt.Errorf("parse pool dsn: %w", err)
	}
	poolCfg.ConnConfig.Database = name
	// The pool keeps the default (extended) protocol so store queries behave
	// exactly as they do in the Engine. Migration files are multi-statement and
	// run on a dedicated simple-protocol connection (ApplyMigrationFile).
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		_ = admin.Close(ctx)
		return nil, nil, fmt.Errorf("connect scratch database %s: %w", name, err)
	}

	cleanup := func() {
		pool.Close()
		dropCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		dropAdmin, err := pgx.ConnectConfig(dropCtx, adminCfg)
		if err == nil {
			_, _ = dropAdmin.Exec(dropCtx, "DROP DATABASE IF EXISTS "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)")
			_ = dropAdmin.Close(dropCtx)
		}
		_ = admin.Close(ctx)
	}
	return pool, cleanup, nil
}

// ApplyMigrations applies every *.sql file in dir in lexical order, skipping
// names that start with skipPrefix (for example "014_").
func ApplyMigrations(ctx context.Context, pool *pgxpool.Pool, dir, skipPrefix string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".sql") {
			continue
		}
		if skipPrefix != "" && strings.HasPrefix(name, skipPrefix) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		return fmt.Errorf("no migrations in %s", dir)
	}
	// All files share one simple-protocol connection: a migration file is
	// multi-statement, while the scratch pool keeps the default (extended)
	// mode so store queries behave exactly as they do in the Engine.
	conn, err := simpleProtocolConn(ctx, pool)
	if err != nil {
		return fmt.Errorf("connect for migrations: %w", err)
	}
	defer func() { _ = conn.Close(ctx) }()
	for _, name := range names {
		if err := applyMigrationFile(ctx, conn, dir, name); err != nil {
			return err
		}
	}
	return nil
}

// ApplyMigrationFile applies one migration file on a dedicated connection in
// the simple protocol.
func ApplyMigrationFile(ctx context.Context, pool *pgxpool.Pool, dir, name string) error {
	conn, err := simpleProtocolConn(ctx, pool)
	if err != nil {
		return fmt.Errorf("connect for migration %s: %w", name, err)
	}
	defer func() { _ = conn.Close(ctx) }()
	return applyMigrationFile(ctx, conn, dir, name)
}

// applyMigrationFile reads and executes one multi-statement migration file.
func applyMigrationFile(ctx context.Context, conn *pgx.Conn, dir, name string) error {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return fmt.Errorf("read migration %s: %w", name, err)
	}
	if _, err := conn.Exec(ctx, string(raw)); err != nil {
		return fmt.Errorf("apply migration %s: %w", name, err)
	}
	return nil
}

// simpleProtocolConn opens a dedicated simple-protocol connection derived from
// the scratch pool's config. The pool itself never runs in simple mode.
func simpleProtocolConn(ctx context.Context, pool *pgxpool.Pool) (*pgx.Conn, error) {
	cfg := pool.Config().ConnConfig.Copy()
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	return pgx.ConnectConfig(ctx, cfg)
}

func scratchName(label string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(label) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	base := strings.Trim(b.String(), "_")
	if base == "" {
		base = "test"
	}
	suffix := fmt.Sprintf("_%d", time.Now().UnixNano())
	if max := 63 - len("relando_scratch_") - len(suffix); len(base) > max {
		base = base[:max]
	}
	return "relando_scratch_" + base + suffix
}
