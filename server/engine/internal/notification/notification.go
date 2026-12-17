// Package notification owns the durable operator notification vocabulary and
// the pure builder used by the Engine's transition paths.
//
// Notifications are generated only on a transition into attention (D8): the
// caller compares the previous and current attention projection and Build
// refuses a steady snapshot. This package has no database dependency; dedupe,
// acknowledgement and retention live in internal/store.
package notification

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Kind is the stable notification kind (spec §2.8).
type Kind string

const (
	KindHostFailed         Kind = "host.failed"
	KindHostStale          Kind = "host.stale"
	KindHostJobStuck       Kind = "host.job-stuck"
	KindHostProgressStuck  Kind = "host.progress-stuck"
	KindHostActionStuck    Kind = "host.action-stuck"
	KindHostRegressed      Kind = "host.regressed"
	KindHostRetryExhausted Kind = "host.retry-exhausted"
	KindAgentSilent        Kind = "agent.silent"
	KindAgentRolledBack    Kind = "agent.rolled-back"
)

// Kinds returns every v1 kind in the spec order. The caller owns the slice.
func Kinds() []Kind {
	return []Kind{
		KindHostFailed,
		KindHostStale,
		KindHostJobStuck,
		KindHostProgressStuck,
		KindHostActionStuck,
		KindHostRegressed,
		KindHostRetryExhausted,
		KindAgentSilent,
		KindAgentRolledBack,
	}
}

// Severity is the operator-facing urgency. Info is reserved for a future kind
// and is never assigned by SeverityOf in v1.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Valid reports whether s is one of the closed v1 severities.
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityWarning, SeverityCritical:
		return true
	default:
		return false
	}
}

// SubjectKind is the entity a notification points at. The API resolves the link
// from subject_kind + subject_id; the body never embeds observation values.
type SubjectKind string

const (
	SubjectHost    SubjectKind = "host"
	SubjectRelease SubjectKind = "release"
	SubjectAgent   SubjectKind = "agent"
)

// Valid reports whether s is one of the closed v1 subject kinds.
func (s SubjectKind) Valid() bool {
	switch s {
	case SubjectHost, SubjectRelease, SubjectAgent:
		return true
	default:
		return false
	}
}

// SubjectKinds returns every v1 subject kind in the spec order.
func SubjectKinds() []SubjectKind {
	return []SubjectKind{SubjectHost, SubjectRelease, SubjectAgent}
}

// ErrInvalid marks a notification that fails validation. The later HTTP layer
// maps it to 422: the request was understood and rejected, not malformed.
var ErrInvalid = errors.New("invalid notification")

const (
	// MaxBodyBytes bounds body storage (A7). Title is a UI label and stays much
	// smaller.
	MaxBodyBytes    = 8 * 1024
	MaxTitleBytes   = 200
	MaxSubjectBytes = 256
)

// Notification is one durable operator notification. ID and CreatedAt are
// assigned by the store on insert; Build leaves them zero. AckedAt/AckedBy are
// nil/empty until an operator acks the row.
type Notification struct {
	ID          uuid.UUID   `json:"id"`
	Kind        Kind        `json:"kind"`
	Severity    Severity    `json:"severity"`
	SubjectKind SubjectKind `json:"subjectKind"`
	SubjectID   string      `json:"subjectId"`
	Title       string      `json:"title"`
	Body        string      `json:"body"`
	DedupeKey   string      `json:"-"`
	CreatedAt   time.Time   `json:"createdAt"`
	AckedAt     *time.Time  `json:"ackedAt"`
	AckedBy     string      `json:"ackedBy,omitempty"`
	ExpiresAt   *time.Time  `json:"expiresAt"`
}

// Facts is the minimal attention projection the caller compares across two
// evaluations. It carries flags only: a notification never embeds observation
// values or arbitrary host detail.
type Facts struct {
	// PreviousAttention is whether the subject was already in attention for
	// this kind on the previous evaluation (the last /due or report).
	PreviousAttention bool
	// CurrentAttention is whether the subject is in attention now.
	CurrentAttention bool
}

// IsTransition is the transition-only predicate (D8): a notification is due
// only when attention starts. Repeated attention and a clearing condition are
// both suppressed.
func IsTransition(facts Facts) bool {
	return facts.CurrentAttention && !facts.PreviousAttention
}

// SeverityOf maps a kind to its v1 severity. An unknown kind fails closed.
func SeverityOf(kind Kind) (Severity, bool) {
	switch kind {
	case KindHostFailed, KindAgentSilent, KindAgentRolledBack:
		return SeverityCritical, true
	case KindHostStale, KindHostJobStuck, KindHostProgressStuck,
		KindHostActionStuck, KindHostRegressed, KindHostRetryExhausted:
		return SeverityWarning, true
	default:
		return "", false
	}
}

// DedupeKey is `kind:subject`. The subject is trimmed so a caller cannot create
// a second row with the same logical subject and different padding.
func DedupeKey(kind Kind, subjectID string) string {
	return string(kind) + ":" + strings.TrimSpace(subjectID)
}

// kindContent is the generic, product-neutral copy for each kind. Bodies name
// the protocol state and the operator's next check, never a vendor, an
// observation value or a secret.
var kindContent = map[Kind]struct{ title, body string }{
	KindHostFailed: {
		title: "Host failure",
		body:  "A host entered a failed state. Review the host diagnosis and decide whether to retry or recover the failed step.",
	},
	KindHostStale: {
		title: "Host reporting stale",
		body:  "A host has not reported its observed state within the expected window. Check the Agent and network connectivity.",
	},
	KindHostJobStuck: {
		title: "Host job stuck",
		body:  "An install job has made no progress within the expected window. Review the job and the host diagnosis.",
	},
	KindHostProgressStuck: {
		title: "Host step progress stuck",
		body:  "A running install step has not reported progress within the expected window. Review the job and the Agent.",
	},
	KindHostActionStuck: {
		title: "Operator action stuck",
		body:  "An operator action has not completed within the expected window. Review the action and the host.",
	},
	KindHostRegressed: {
		title: "Host state regressed",
		body:  "A host moved away from its desired state after being satisfied. Review the plan and the host diagnosis.",
	},
	KindHostRetryExhausted: {
		title: "Host retry budget exhausted",
		body:  "A host has exhausted its retry attempts. Review the failure before requesting another retry.",
	},
	KindAgentSilent: {
		title: "Agent silent",
		body:  "An Agent has not sent a heartbeat within the expected window. Check the host and the Agent service.",
	},
	KindAgentRolledBack: {
		title: "Agent self-update rolled back",
		body:  "An Agent self-update rolled back to the previous version. Review the self-update evidence on the host.",
	},
}

// Build validates the vocabulary and returns the notification for a transition
// into attention. ok is false (with no error) for a steady snapshot, so a
// caller cannot generate per-heartbeat notifications by accident.
func Build(kind Kind, subjectKind SubjectKind, subjectID string, facts Facts) (Notification, bool, error) {
	subjectID = strings.TrimSpace(subjectID)
	severity, known := SeverityOf(kind)
	if !known {
		return Notification{}, false, fmt.Errorf("%w: unknown kind %q", ErrInvalid, kind)
	}
	if !subjectKind.Valid() {
		return Notification{}, false, fmt.Errorf("%w: unknown subject kind %q", ErrInvalid, subjectKind)
	}
	if err := validateSubjectID(subjectID); err != nil {
		return Notification{}, false, err
	}
	if !IsTransition(facts) {
		return Notification{}, false, nil
	}
	content, ok := kindContent[kind]
	if !ok {
		return Notification{}, false, fmt.Errorf("%w: no content for kind %q", ErrInvalid, kind)
	}
	n := Notification{
		Kind:        kind,
		Severity:    severity,
		SubjectKind: subjectKind,
		SubjectID:   subjectID,
		Title:       capBytes(redact(sanitize(content.title)), MaxTitleBytes),
		Body:        capBytes(redact(sanitize(content.body)), MaxBodyBytes),
		DedupeKey:   DedupeKey(kind, subjectID),
	}
	if err := Validate(n); err != nil {
		return Notification{}, false, err
	}
	return n, true, nil
}

// Validate is the fail-closed check shared by Build and the store. It verifies
// the closed vocabulary, the derived severity and dedupe key, and the bounded
// single-line text. Persistence fields (ID, CreatedAt, ack) are not required.
func Validate(n Notification) error {
	severity, ok := SeverityOf(n.Kind)
	if !ok {
		return fmt.Errorf("%w: unknown kind %q", ErrInvalid, n.Kind)
	}
	if n.Severity != severity {
		return fmt.Errorf("%w: severity %q does not match kind %q (want %q)", ErrInvalid, n.Severity, n.Kind, severity)
	}
	if !n.SubjectKind.Valid() {
		return fmt.Errorf("%w: unknown subject kind %q", ErrInvalid, n.SubjectKind)
	}
	if n.SubjectID != strings.TrimSpace(n.SubjectID) {
		return fmt.Errorf("%w: subject id must be trimmed", ErrInvalid)
	}
	if err := validateSubjectID(n.SubjectID); err != nil {
		return err
	}
	if err := validateText("title", n.Title, MaxTitleBytes); err != nil {
		return err
	}
	if err := validateText("body", n.Body, MaxBodyBytes); err != nil {
		return err
	}
	if n.DedupeKey != DedupeKey(n.Kind, n.SubjectID) {
		return fmt.Errorf("%w: dedupe key %q does not match kind:subject", ErrInvalid, n.DedupeKey)
	}
	if n.ExpiresAt != nil && n.ExpiresAt.IsZero() {
		return fmt.Errorf("%w: expiresAt must be a real time or nil", ErrInvalid)
	}
	return nil
}

func validateSubjectID(subjectID string) error {
	if subjectID == "" {
		return fmt.Errorf("%w: subject id required", ErrInvalid)
	}
	if len(subjectID) > MaxSubjectBytes {
		return fmt.Errorf("%w: subject id exceeds %d bytes", ErrInvalid, MaxSubjectBytes)
	}
	if !utf8.ValidString(subjectID) {
		return fmt.Errorf("%w: subject id is not valid UTF-8", ErrInvalid)
	}
	if strings.IndexFunc(subjectID, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: subject id contains a control character", ErrInvalid)
	}
	return nil
}

func validateText(name, text string, maxBytes int) error {
	if strings.TrimSpace(text) == "" {
		return fmt.Errorf("%w: %s required", ErrInvalid, name)
	}
	if len(text) > maxBytes {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalid, name, maxBytes)
	}
	if !utf8.ValidString(text) {
		return fmt.Errorf("%w: %s is not valid UTF-8", ErrInvalid, name)
	}
	if strings.IndexFunc(text, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: %s contains a control character", ErrInvalid, name)
	}
	return nil
}

// sanitize makes text safe for a single-line UI label: invalid UTF-8 is
// replaced, control characters are dropped or folded to spaces, and whitespace
// runs collapse.
func sanitize(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t':
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

var (
	privateKeyRE = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	userinfoRE   = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@`)
	authRE       = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	secretRE     = regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|authorization|credential)\b\s*[:=]\s*("[^"]*"|'[^']*'|[^\s,;]+)`)
	awsKeyRE     = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	ghTokenRE    = regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`)
	jwtRE        = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
)

// redact is defense-in-depth for future copy and for any caller that reuses the
// builder: the current templates are static and contain no secret. It removes
// the common credential shapes rather than trying to classify arbitrary text.
func redact(s string) string {
	s = privateKeyRE.ReplaceAllString(s, "[redacted]")
	s = userinfoRE.ReplaceAllString(s, "${1}[redacted]@")
	s = authRE.ReplaceAllString(s, "${1} [redacted]")
	s = secretRE.ReplaceAllString(s, "${1}=[redacted]")
	s = awsKeyRE.ReplaceAllString(s, "[redacted]")
	s = ghTokenRE.ReplaceAllString(s, "[redacted]")
	s = jwtRE.ReplaceAllString(s, "[redacted]")
	return s
}

// capBytes truncates at a UTF-8 boundary and appends an ellipsis. A max at or
// below the ellipsis length yields the ellipsis alone.
func capBytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	const suffix = "..."
	if maxBytes <= len(suffix) {
		return suffix[:maxBytes]
	}
	cut := maxBytes - len(suffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}
