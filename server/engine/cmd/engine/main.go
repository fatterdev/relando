package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/fatterdev/relando/server/engine/internal/blob"
	"github.com/fatterdev/relando/server/engine/internal/httpserver"
	"github.com/fatterdev/relando/server/engine/internal/store"
)

func main() {
	ctx := context.Background()
	db, err := store.Connect(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "db:", err)
		os.Exit(1)
	}
	defer db.Close()

	// Seed the embedded parameter catalog as a control-plane revision. An
	// older database without the 015 migration (rollback, DR) must still serve
	// the embedded floor, so a seed failure is logged and startup continues.
	if seeded, activated, err := db.SeedEmbeddedCatalogRevision(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "catalog revision seed:", err)
	} else {
		fmt.Printf("catalog revision: seeded=%t activated=%t\n", seeded, activated)
	}

	// SR4: migrate the previous embedded v1 floor to the embedded v2 floor.
	// The migration is one transaction: it writes the v1 twins as deprecated and
	// the v2 contracts as admitted, activates the v2 revision and audits. An
	// operator revision is never touched; the v2 floor stays a candidate. A
	// failure is logged and startup continues (the backfill below still serves
	// the active revision).
	if result, err := db.MigrateEmbeddedCatalogFloor(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "catalog floor migration:", err)
	} else {
		fmt.Printf("catalog floor migration: migrated=%t alreadyCurrent=%t candidate=%t active=%s\n",
			result.Migrated, result.AlreadyCurrent, result.Candidate, result.ResultDigest)
	}

	// Backfill the parameter admission table from the active catalog revision
	// (C5/M3 decision 10): the document is rebuilt from admission rows, so the
	// first admission must not start from an empty table. An older database
	// without the 016 migration (rollback, DR) must still serve the floor, so a
	// backfill failure is logged and startup continues.
	if inserted, err := db.BackfillParameterAdmissions(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "parameter admission backfill:", err)
	} else {
		fmt.Printf("parameter admission backfill: inserted=%d\n", inserted)
	}

	// Seed the legacy provider edges (C5/M4 work 6): an enabled pin whose probe
	// contract is in the seeded catalog becomes an admitted provider row, so a
	// pack pinned before M4 is not silently fenced by the observation gate. An
	// older database without the 016 migration must still serve the floor, so a
	// seed failure is logged and startup continues.
	if inserted, err := db.SeedLegacyProviderAdmissions(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "legacy provider admission seed:", err)
	} else {
		fmt.Printf("legacy provider admission seed: inserted=%d\n", inserted)
	}

	b, err := blob.Connect(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "blob:", err)
		os.Exit(1)
	}

	srv := httpserver.New(db, b)
	// O1: the operator-intent expiry sweeper (5-minute cadence, metric-only).
	// Tests construct the server directly and call SweepOperatorActions when
	// they need a deterministic sweep.
	srv.StartBackground(ctx)
	addr := ":8080"
	if v := os.Getenv("ENGINE_ADDR"); v != "" {
		addr = v
	}
	httpSrv := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	fmt.Println("relando engine listening on", addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
