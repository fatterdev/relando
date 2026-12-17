package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// StoreAdapter opens connections for one registered driver name. The default
// Agent build registers postgres, mysql, sqlserver, and sqlite (ADR-0010 §5).
type StoreAdapter interface {
	// Name is the stable driver name used by StorePolicy.Driver.
	Name() string
	// Open opens one short-lived connection pool for a single env.store_exec
	// invocation. The caller closes the returned connection.
	Open(ctx context.Context, dsn string, opts StoreOptions) (StoreConn, error)
}

// StoreConn is one open store connection. Exec runs a single parameterized
// statement. Implementations must not interpolate SQL.
type StoreConn interface {
	Exec(ctx context.Context, stmt Statement) (Result, error)
	Close() error
}

// TxConn is the optional transaction capability of a StoreConn. env.store_exec
// requires it when the request sets tx=true.
type TxConn interface {
	BeginTx(ctx context.Context) (Tx, error)
}

// Tx is one open transaction. Commit or Rollback must be called exactly once.
type Tx interface {
	Exec(ctx context.Context, stmt Statement) (Result, error)
	Commit() error
	Rollback() error
}

var (
	registryMu sync.RWMutex
	registry   = make(map[string]StoreAdapter)
)

// RegisterStoreAdapter registers a driver implementation. Duplicate names and
// nil adapters are programming errors and panic at init time; execution-time
// lookups fail closed for unknown names.
func RegisterStoreAdapter(adapter StoreAdapter) {
	if adapter == nil {
		panic("store: nil StoreAdapter")
	}
	name := normalizeDriverName(adapter.Name())
	if name == "" {
		panic("store: StoreAdapter with empty name")
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[name]; exists {
		panic(fmt.Sprintf("store: duplicate StoreAdapter %q", name))
	}
	registry[name] = adapter
}

// LookupStoreAdapter resolves a driver name. Unknown names fail closed.
func LookupStoreAdapter(name string) (StoreAdapter, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	adapter, ok := registry[normalizeDriverName(name)]
	return adapter, ok
}

// StoreAdapterNames returns the registered driver names in stable order.
func StoreAdapterNames() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func normalizeDriverName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}
