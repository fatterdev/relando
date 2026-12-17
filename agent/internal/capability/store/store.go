// Package store implements the ADR-0010 §6.6 store adapters behind the
// env.store_exec capability. The default Agent build registers postgres,
// mysql, sqlserver, and sqlite; all four are pure-Go drivers, so CGO stays off.
//
// The guest never sees a DSN: the capability broker resolves the host secret
// and passes it to Handler.Exec. The database account is the real security
// boundary; the policy checks here (mode, transactions, multi-statement,
// limits) are defense in depth.
package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// Store modes (ADR-0010 §5).
const (
	ModeReadOnly  = "read-only"
	ModeReadWrite = "read-write"
	ModeAdmin     = "admin"
)

// StoreOptions carries the validated policy limits into an adapter.
type StoreOptions struct {
	Mode       string
	MaxRows    int
	MaxBytes   int
	MaxConns   int
	Timeout    time.Duration
	AllowTx    bool
	AllowMulti bool
}

// Statement is one parameterized SQL statement. Params are bound by the
// driver; the adapter never interpolates values into SQL.
type Statement struct {
	SQL    string
	Params []any
}

// Result is one statement result. RowsAffected is set for non-row statements;
// Columns and Rows are set for row-returning statements.
type Result struct {
	RowsAffected int64
	Columns      []string
	Rows         [][]any
}

// Handler implements capability.StoreHandler.
type Handler struct{}

// NewHandler builds the env.store_exec handler.
func NewHandler() *Handler { return &Handler{} }

// Register installs the default store handler for brokers that do not set
// BrokerOptions.StoreHandler. Task 8 calls it during Agent startup.
func Register() { capability.RegisterStoreHandler(NewHandler()) }

// Exec validates the request, opens the policy driver, and executes the plan.
// With tx=true all statements run in one transaction and any error rolls the
// whole request back. When several statements return result sets, the last one
// is reported; RowsAffected is summed.
func (h *Handler) Exec(ctx context.Context, profile string, policy capability.StorePolicy, dsn string, req capability.StoreRequest) (capability.StoreResult, error) {
	opts, err := validateStoreRequest(profile, policy, dsn, req)
	if err != nil {
		return capability.StoreResult{}, err
	}
	plan, err := planStatements(profile, policy, opts.Mode, req)
	if err != nil {
		return capability.StoreResult{}, err
	}
	adapter, ok := LookupStoreAdapter(policy.Driver)
	if !ok {
		return capability.StoreResult{}, fmt.Errorf(
			"%w: store profile %q: driver %q is not registered (supported: %s)",
			capability.ErrInvalid, profile, policy.Driver, strings.Join(StoreAdapterNames(), ", "))
	}

	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	conn, err := adapter.Open(ctx, dsn, opts)
	if err != nil {
		return capability.StoreResult{}, classifyStoreError(fmt.Errorf("store profile %q: open %s: %w", profile, policy.Driver, err))
	}
	defer func() { _ = conn.Close() }()

	var result Result
	if req.Tx {
		txConn, ok := conn.(TxConn)
		if !ok {
			return capability.StoreResult{}, fmt.Errorf(
				"%w: store profile %q: driver %q does not support transactions",
				capability.ErrUnavailable, profile, policy.Driver)
		}
		tx, err := txConn.BeginTx(ctx)
		if err != nil {
			return capability.StoreResult{}, classifyStoreError(fmt.Errorf("store profile %q: begin transaction: %w", profile, err))
		}
		result, err = executePlan(ctx, tx, plan, opts)
		if err != nil {
			_ = tx.Rollback()
			return capability.StoreResult{}, err
		}
		if err := tx.Commit(); err != nil {
			_ = tx.Rollback()
			return capability.StoreResult{}, classifyStoreError(fmt.Errorf("store profile %q: commit: %w", profile, err))
		}
	} else {
		result, err = executePlan(ctx, conn, plan, opts)
		if err != nil {
			return capability.StoreResult{}, err
		}
	}
	return capability.StoreResult{
		RowsAffected: result.RowsAffected,
		Columns:      result.Columns,
		Rows:         result.Rows,
	}, nil
}

func validateStoreRequest(profile string, policy capability.StorePolicy, dsn string, req capability.StoreRequest) (StoreOptions, error) {
	mode := strings.ToLower(strings.TrimSpace(policy.Mode))
	if mode == "" {
		mode = ModeReadOnly
	}
	switch mode {
	case ModeReadOnly, ModeReadWrite, ModeAdmin:
	default:
		return StoreOptions{}, fmt.Errorf("%w: store profile %q: unsupported mode %q (want read-only|read-write|admin)",
			capability.ErrInvalid, profile, policy.Mode)
	}
	if strings.TrimSpace(policy.Driver) == "" {
		return StoreOptions{}, fmt.Errorf("%w: store profile %q: driver required", capability.ErrInvalid, profile)
	}
	if strings.TrimSpace(dsn) == "" {
		return StoreOptions{}, fmt.Errorf("%w: store profile %q: empty DSN (fail-closed)", capability.ErrInvalid, profile)
	}
	if len(req.Statements) == 0 {
		return StoreOptions{}, fmt.Errorf("%w: store profile %q: no statements", capability.ErrInvalid, profile)
	}
	if req.Tx && !policy.AllowTx {
		return StoreOptions{}, fmt.Errorf("%w: store profile %q: tx not allowed by policy", capability.ErrDenied, profile)
	}
	maxRows := policy.MaxRows
	if maxRows <= 0 {
		maxRows = capability.DefaultStoreMaxRows
	}
	maxBytes := policy.MaxBytes
	if maxBytes <= 0 {
		maxBytes = capability.DefaultStoreMaxBytes
	}
	maxConns := policy.MaxConns
	if maxConns <= 0 {
		maxConns = capability.DefaultStoreMaxConns
	}
	if maxConns > capability.MaxStoreConns {
		return StoreOptions{}, fmt.Errorf("%w: store profile %q: maxConns %d exceeds cap %d",
			capability.ErrInvalid, profile, maxConns, capability.MaxStoreConns)
	}
	return StoreOptions{
		Mode:       mode,
		MaxRows:    maxRows,
		MaxBytes:   maxBytes,
		MaxConns:   maxConns,
		Timeout:    policy.TimeoutDuration(),
		AllowTx:    policy.AllowTx,
		AllowMulti: policy.AllowMulti,
	}, nil
}

// planStatements validates every entry before a connection is opened, so an
// invalid or denied request has no side effects.
func planStatements(profile string, policy capability.StorePolicy, mode string, req capability.StoreRequest) ([]Statement, error) {
	plan := make([]Statement, 0, len(req.Statements))
	for i, raw := range req.Statements {
		text := strings.TrimSpace(raw.SQL)
		if text == "" {
			return nil, fmt.Errorf("%w: store profile %q: statement %d is empty", capability.ErrInvalid, profile, i)
		}
		segments := splitSQLStatements(text)
		if len(segments) == 0 {
			return nil, fmt.Errorf("%w: store profile %q: statement %d is empty", capability.ErrInvalid, profile, i)
		}
		if len(segments) > 1 {
			if !policy.AllowMulti {
				return nil, fmt.Errorf("%w: store profile %q: statement %d contains %d statements; allowMulti is false",
					capability.ErrDenied, profile, i, len(segments))
			}
			if len(raw.Params) > 0 {
				return nil, fmt.Errorf("%w: store profile %q: statement %d: parameters require a single statement",
					capability.ErrInvalid, profile, i)
			}
		}
		for _, segment := range segments {
			if mode == ModeReadOnly {
				if err := checkReadOnlySQL(segment); err != nil {
					return nil, fmt.Errorf("store profile %q: statement %d: %w", profile, i, err)
				}
			}
			params := raw.Params
			if len(segments) > 1 {
				params = nil
			}
			plan = append(plan, Statement{SQL: segment, Params: params})
		}
	}
	return plan, nil
}

type statementExecer interface {
	Exec(ctx context.Context, stmt Statement) (Result, error)
}

func executePlan(ctx context.Context, exec statementExecer, plan []Statement, opts StoreOptions) (Result, error) {
	var aggregate Result
	for _, stmt := range plan {
		result, err := exec.Exec(ctx, stmt)
		if err != nil {
			return Result{}, classifyStoreError(err)
		}
		if err := checkResultLimits(result, opts); err != nil {
			return Result{}, err
		}
		aggregate.RowsAffected += result.RowsAffected
		if result.Columns != nil || result.Rows != nil {
			aggregate.Columns = result.Columns
			aggregate.Rows = result.Rows
		}
	}
	return aggregate, nil
}

func checkResultLimits(result Result, opts StoreOptions) error {
	if opts.MaxRows > 0 && len(result.Rows) > opts.MaxRows {
		return fmt.Errorf("%w: result rows %d exceed maxRows %d", capability.ErrLimit, len(result.Rows), opts.MaxRows)
	}
	if opts.MaxBytes > 0 && estimateResultBytes(result) > opts.MaxBytes {
		return fmt.Errorf("%w: result bytes exceed maxBytes %d", capability.ErrLimit, opts.MaxBytes)
	}
	return nil
}

func estimateResultBytes(result Result) int {
	size := 0
	for _, column := range result.Columns {
		size += len(column) + 4
	}
	for _, row := range result.Rows {
		for _, value := range row {
			size += jsonValueSize(value) + 1
		}
	}
	return size
}

// classifyStoreError maps adapter errors to broker sentinels so the guest gets
// a stable ABI status. Policy errors pass through unchanged.
func classifyStoreError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, capability.ErrInvalid),
		errors.Is(err, capability.ErrDenied),
		errors.Is(err, capability.ErrNotFound),
		errors.Is(err, capability.ErrLimit),
		errors.Is(err, capability.ErrUnavailable),
		errors.Is(err, capability.ErrIO):
		return err
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return fmt.Errorf("%w: store request timeout: %v", capability.ErrLimit, err)
	default:
		return fmt.Errorf("%w: %v", capability.ErrIO, err)
	}
}
