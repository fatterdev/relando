// Package intent owns the operator-action vocabulary and state machine (O1).
//
// An operator action is a control record, not an execution gate (D2): it never
// changes planDigest/supplyLockDigest and a stale intent never blocks a retry.
// The package is pure: every decision takes an injected clock and returns
// values; the store is the only writer. This keeps the state list in one place
// (SQL deliberately has no CHECK constraint duplicating it).
package intent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Version is the operator-action document/hash version. It is independent of
// the execution vocabulary and of the P14 plan digest.
const Version = "operator-action-v1"

// Kind is an operator action kind (spec §2.4). Policy patches remain
// audit-only in v1 and are not an intent kind.
type Kind string

const (
	KindPlanConfirm  Kind = "plan.confirm"
	KindJobCancel    Kind = "job.cancel"
	KindJobRetry     Kind = "job.retry"
	KindOpsDispatch  Kind = "ops.dispatch"
	KindHostOverride Kind = "host.override"
)

// Kinds is the closed v1 list. It is used for validation and OpenAPI parity.
var Kinds = []Kind{KindPlanConfirm, KindJobCancel, KindJobRetry, KindOpsDispatch, KindHostOverride}

// Valid reports whether k is a known kind. Unknown is never optimistic.
func (k Kind) Valid() bool {
	for _, known := range Kinds {
		if k == known {
			return true
		}
	}
	return false
}

// String implements fmt.Stringer.
func (k Kind) String() string { return string(k) }

// ParseKind parses a kind fail-closed.
func ParseKind(raw string) (Kind, error) {
	k := Kind(strings.TrimSpace(raw))
	if !k.Valid() {
		return "", fmt.Errorf("unknown operator action kind %q (fail-closed)", raw)
	}
	return k, nil
}

// SubjectKind is the addressed object kind. v1 records a host for every
// actionable intent; release and batch are reserved for release-scoped actions
// and the idempotency receipt (spec §4.3).
type SubjectKind string

const (
	SubjectHost    SubjectKind = "host"
	SubjectRelease SubjectKind = "release"
	SubjectBatch   SubjectKind = "batch"
)

// Valid reports whether s is a known subject kind.
func (s SubjectKind) Valid() bool {
	switch s {
	case SubjectHost, SubjectRelease, SubjectBatch:
		return true
	}
	return false
}

// Status is the intent lifecycle state (spec §4.1).
type Status string

const (
	StatusOpen         Status = "open"
	StatusAcknowledged Status = "acknowledged"
	StatusCompleted    Status = "completed"
	StatusFailed       Status = "failed"
	StatusExpired      Status = "expired"
	StatusCancelled    Status = "cancelled"
)

// Statuses is the closed v1 list.
var Statuses = []Status{StatusOpen, StatusAcknowledged, StatusCompleted, StatusFailed, StatusExpired, StatusCancelled}

// Valid reports whether s is a known status.
func (s Status) Valid() bool {
	for _, known := range Statuses {
		if s == known {
			return true
		}
	}
	return false
}

// Terminal reports whether s is a terminal status. A terminal intent never
// transitions again; a retry creates a new row.
func (s Status) Terminal() bool {
	switch s {
	case StatusCompleted, StatusFailed, StatusExpired, StatusCancelled:
		return true
	}
	return false
}

// ParseStatus parses a status fail-closed.
func ParseStatus(raw string) (Status, error) {
	s := Status(strings.TrimSpace(raw))
	if !s.Valid() {
		return "", fmt.Errorf("unknown operator action status %q (fail-closed)", raw)
	}
	return s, nil
}

// Outcome is the operator-facing result of an intent. It is a projection, not
// an execution state: the InstallJob/OpsJob state remains the only execution
// vocabulary (I1). `cancelled`/`expired` are additive outcome values for the
// terminal transitions of the same name.
type Outcome string

const (
	OutcomeQueued     Outcome = "queued"
	OutcomeInstalling Outcome = "installing"
	OutcomeSucceeded  Outcome = "succeeded"
	OutcomeFailed     Outcome = "failed"
	OutcomeStored     Outcome = "stored"
	OutcomeSkipped    Outcome = "skipped"
	OutcomeCancelled  Outcome = "cancelled"
	OutcomeExpired    Outcome = "expired"
)

// TransitionAllowed validates the state machine:
//
//	open -> acknowledged -> completed | failed | expired | cancelled
//	open -> failed | expired | cancelled
//
// completed/failed/expired/cancelled are terminal. A same-status update is not
// a transition; the store handles it as an idempotent no-op.
func TransitionAllowed(from, to Status) error {
	if !from.Valid() || !to.Valid() {
		return fmt.Errorf("invalid operator action transition %q -> %q (fail-closed)", from, to)
	}
	if from == to {
		return fmt.Errorf("operator action is already %q (not a transition)", from)
	}
	switch from {
	case StatusOpen:
		switch to {
		case StatusAcknowledged, StatusFailed, StatusExpired, StatusCancelled:
			return nil
		}
	case StatusAcknowledged:
		switch to {
		case StatusCompleted, StatusFailed, StatusExpired, StatusCancelled:
			return nil
		}
	}
	return fmt.Errorf("illegal operator action transition %q -> %q (fail-closed)", from, to)
}

// AckOutcome is the outcome recorded when the Engine materializes an intent
// (spec §4.2): plan.confirm/job.retry/ops.dispatch ack on `queued`,
// job.cancel on `cancelled`, host.override on `stored`.
func AckOutcome(kind Kind) Outcome {
	switch kind {
	case KindPlanConfirm, KindJobRetry, KindOpsDispatch:
		return OutcomeQueued
	case KindJobCancel:
		return OutcomeCancelled
	case KindHostOverride:
		return OutcomeStored
	default:
		return OutcomeSkipped
	}
}

// ImmediateCompletion reports whether materialization is also the observed
// completion: a cancel is applied to `cancelled` and a host override is stored
// immediately (A10). plan.confirm is explicitly NOT completed on `queued`
// (coordinator decision 1).
func ImmediateCompletion(kind Kind) bool {
	return kind == KindHostOverride || kind == KindJobCancel
}

// CompletionOutcome maps the terminal execution states of the objects created
// by an intent to the intent outcome. ok=false means at least one object is
// still non-terminal, so the intent stays acknowledged.
//
// Rules (spec §4.2):
//   - any succeeded -> succeeded (the effect was observed);
//   - none succeeded and any failed -> failed;
//   - every object cancelled -> cancelled;
//   - empty -> failed (the plan/job disappeared: fail-closed).
//
// A mixed failed/cancelled set is failed: nothing succeeded and at least one
// attempt failed.
func CompletionOutcome(states []string) (Outcome, bool) {
	if len(states) == 0 {
		return OutcomeFailed, true
	}
	var succeeded, failed, cancelled int
	for _, raw := range states {
		switch strings.TrimSpace(raw) {
		case "succeeded":
			succeeded++
		case "failed":
			failed++
		case "cancelled":
			cancelled++
		default:
			return "", false // non-terminal or unknown: not complete yet
		}
	}
	switch {
	case succeeded > 0:
		return OutcomeSucceeded, true
	case failed > 0:
		return OutcomeFailed, true
	case cancelled == len(states):
		return OutcomeCancelled, true
	default:
		return OutcomeFailed, true
	}
}

// SkipReason is the closed batch-confirm skip vocabulary (spec §4.3). A skip
// is always explicit: the batch endpoint never silently drops a host.
type SkipReason string

const (
	SkipHostNotFound     SkipReason = "host-not-found"
	SkipNoPlan           SkipReason = "no-plan"
	SkipNotGated         SkipReason = "not-gated"
	SkipAlreadyConfirmed SkipReason = "already-confirmed"
	SkipPlanChanged      SkipReason = "plan-changed"
	SkipDigestMissing    SkipReason = "digest-missing"
	SkipConflict         SkipReason = "conflict"
)

// SkipReasons is the closed v1 list.
var SkipReasons = []SkipReason{
	SkipHostNotFound, SkipNoPlan, SkipNotGated, SkipAlreadyConfirmed,
	SkipPlanChanged, SkipDigestMissing, SkipConflict,
}

// Valid reports whether r is a known skip reason.
func (r SkipReason) Valid() bool {
	for _, known := range SkipReasons {
		if r == known {
			return true
		}
	}
	return false
}

// DefaultTTL is the default intent expiry (spec §4.1). host.override may omit
// expiry (A10); every other kind defaults to now+24h.
const DefaultTTL = 24 * time.Hour

// ExpiresAt returns the default expiry for an intent requested at now.
func ExpiresAt(now time.Time, ttl time.Duration) time.Time {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return now.UTC().Add(ttl)
}

// CanExpire reports whether the sweeper may close the status.
func CanExpire(status Status) bool {
	return status == StatusOpen || status == StatusAcknowledged
}

// IsExpired reports whether an intent is past its expiry at now. A nil
// expiresAt never expires (host.override A10).
func IsExpired(status Status, expiresAt *time.Time, now time.Time) bool {
	if !CanExpire(status) || expiresAt == nil || expiresAt.IsZero() {
		return false
	}
	return !expiresAt.UTC().After(now.UTC())
}

// OpenActionAgeSeconds is the age of an intent since the operator requested
// it. It is clamped at zero so a clock skew never renders a negative age.
func OpenActionAgeSeconds(requestedAt, now time.Time) int64 {
	age := now.UTC().Sub(requestedAt.UTC())
	if age < 0 {
		return 0
	}
	return int64(age / time.Second)
}

// Stuck implements spec §4.4:
//   - open older than openAfter with no ack;
//   - acknowledged older than ackAfter with no completion.
//
// A zero/negative threshold disables that rule. An acknowledged row without an
// ack timestamp falls back to requestedAt (fail-closed: it cannot look fresh).
func Stuck(status Status, requestedAt time.Time, ackAt *time.Time, now time.Time, openAfter, ackAfter time.Duration) bool {
	switch status {
	case StatusOpen:
		if openAfter <= 0 {
			return false
		}
		return now.UTC().Sub(requestedAt.UTC()) > openAfter
	case StatusAcknowledged:
		if ackAfter <= 0 {
			return false
		}
		base := requestedAt
		if ackAt != nil && !ackAt.IsZero() {
			base = *ackAt
		}
		return now.UTC().Sub(base.UTC()) > ackAfter
	default:
		return false
	}
}

// MaxDocBytes is the per-document cap for result_doc/payload_doc (A7).
const MaxDocBytes = 8 << 10

// ErrDocTooLarge is returned by BuildDoc when a document cannot be represented
// within MaxDocBytes even after redaction.
var ErrDocTooLarge = errors.New("operator action document exceeds the 8 KiB cap")

// sensitiveKeys are compared after normalising case and removing _ - . so a
// client cannot dodge redaction with a spelling variant.
var sensitiveKeys = map[string]struct{}{
	"password": {}, "passwd": {}, "secret": {}, "secrets": {},
	"token": {}, "accesstoken": {}, "refreshtoken": {},
	"apikey": {}, "authorization": {}, "credential": {}, "credentials": {},
	"privatekey": {}, "connectionstring": {}, "dsn": {}, "clientsecret": {},
}

func normalizeKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(key) {
		switch r {
		case '_', '-', '.', ' ':
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// RedactValue recursively replaces sensitive keys and redacts machine keys and
// bearer tokens in strings. It never mutates the input.
func RedactValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, value := range typed {
			if _, sensitive := sensitiveKeys[normalizeKey(key)]; sensitive {
				out[key] = "[redacted]"
				continue
			}
			out[key] = RedactValue(value)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, value := range typed {
			out[i] = RedactValue(value)
		}
		return out
	case string:
		return redactString(typed)
	default:
		return v
	}
}

// redactString removes machine keys (rmk_...) and bearer tokens from a string.
// It is intentionally conservative: operator documents never need either.
func redactString(s string) string {
	if s == "" {
		return s
	}
	out := redactToken(s, "rmk_")
	out = redactBearer(out)
	return out
}

func redactToken(s, prefix string) string {
	lower := strings.ToLower(s)
	var b strings.Builder
	for {
		idx := strings.Index(lower, prefix)
		if idx < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:idx])
		b.WriteString(prefix)
		b.WriteString("***")
		end := idx + len(prefix)
		for end < len(s) && isTokenChar(s[end]) {
			end++
		}
		s = s[end:]
		lower = lower[end:]
	}
	return b.String()
}

func isTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '_' || c == '-' || c == '.':
		return true
	}
	return false
}

func redactBearer(s string) string {
	lower := strings.ToLower(s)
	idx := strings.Index(lower, "bearer ")
	if idx < 0 {
		return s
	}
	start := idx + len("bearer ")
	end := start
	for end < len(s) && s[end] != ' ' && s[end] != '\n' && s[end] != '\r' && s[end] != '"' {
		end++
	}
	return s[:start] + "[redacted]" + redactBearer(s[end:])
}

// BuildDoc redacts v, marshals it, and enforces MaxDocBytes. ok=false means
// the document is empty (nil). A document that is still too large is replaced
// by a bounded truncation marker, so storage can never exceed the cap.
func BuildDoc(v any) (raw json.RawMessage, truncated bool, err error) {
	if v == nil {
		return nil, false, nil
	}
	encoded, err := json.Marshal(RedactValue(v))
	if err != nil {
		return nil, false, err
	}
	if len(encoded) == 0 || string(encoded) == "null" {
		return nil, false, nil
	}
	if len(encoded) <= MaxDocBytes {
		return json.RawMessage(encoded), false, nil
	}
	fallback, _ := json.Marshal(map[string]any{
		"truncated":     true,
		"originalBytes": len(encoded),
		"version":       Version,
	})
	if len(fallback) > MaxDocBytes {
		return nil, false, ErrDocTooLarge
	}
	return json.RawMessage(fallback), true, nil
}

// CapAndRedact applies the same redaction/cap to a raw document read from a
// caller. Invalid JSON is replaced by a bounded marker rather than stored
// verbatim.
func CapAndRedact(raw json.RawMessage) (json.RawMessage, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		fallback, _ := json.Marshal(map[string]any{"truncated": true, "invalid": true, "version": Version})
		return fallback, true
	}
	doc, truncated, err := BuildDoc(value)
	if err != nil {
		return nil, false
	}
	return doc, truncated
}

// requestHashPrefix versions the canonical idempotency request encoding. The
// actor is part of the hash: the same key used by a different operator is a
// different request (and returns 409), so a stored response never leaks a
// control outcome across identities.
const requestHashPrefix = "relando-operator-request-v1\n"

// PlanConfirmRequestHash is the canonical hash of a batch plan-confirm
// request. Host ids are de-duplicated and sorted and expected digests are
// sorted by key, so request order does not change the hash; the actor and
// dryRun flag do.
func PlanConfirmRequestHash(actor string, hostIDs []string, expectedDigests map[string]string, dryRun bool) string {
	var b strings.Builder
	b.WriteString(requestHashPrefix)
	writeHashPart(&b, "actor", actor)
	writeHashPart(&b, "dryRun", strconv.FormatBool(dryRun))
	ids := dedupeSorted(hostIDs)
	for _, id := range ids {
		writeHashPart(&b, "host", id)
	}
	keys := make([]string, 0, len(expectedDigests))
	for key := range expectedDigests {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		writeHashPart(&b, "expected:"+key, expectedDigests[key])
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeHashPart(b *strings.Builder, key, value string) {
	b.WriteString(strconv.Itoa(len(key)))
	b.WriteByte(':')
	b.WriteString(key)
	b.WriteByte('=')
	b.WriteString(strconv.Itoa(len(value)))
	b.WriteByte(':')
	b.WriteString(value)
	b.WriteByte('\n')
}

func dedupeSorted(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}
