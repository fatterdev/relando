package notification

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

func TestKindsExact(t *testing.T) {
	want := []Kind{
		"host.failed", "host.stale", "host.job-stuck", "host.progress-stuck",
		"host.action-stuck", "host.regressed", "host.retry-exhausted",
		"agent.silent", "agent.rolled-back",
	}
	got := Kinds()
	if len(got) != len(want) {
		t.Fatalf("Kinds() = %v, want %v", got, want)
	}
	seen := map[Kind]bool{}
	for i, kind := range got {
		if kind != want[i] {
			t.Fatalf("Kinds()[%d] = %q, want %q", i, kind, want[i])
		}
		if seen[kind] {
			t.Fatalf("duplicate kind %q", kind)
		}
		seen[kind] = true
		if _, ok := SeverityOf(kind); !ok {
			t.Fatalf("kind %q has no severity", kind)
		}
	}
}

func TestSubjectKindsExact(t *testing.T) {
	want := []SubjectKind{"host", "release", "agent"}
	got := SubjectKinds()
	if len(got) != len(want) {
		t.Fatalf("SubjectKinds() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] || !got[i].Valid() {
			t.Fatalf("SubjectKinds()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if SubjectKind("fleet").Valid() {
		t.Fatal("unknown subject kind must be invalid")
	}
}

func TestSeverityMapping(t *testing.T) {
	critical := map[Kind]bool{
		KindHostFailed:      true,
		KindAgentSilent:     true,
		KindAgentRolledBack: true,
	}
	for _, kind := range Kinds() {
		severity, ok := SeverityOf(kind)
		if !ok {
			t.Fatalf("SeverityOf(%q) not found", kind)
		}
		want := SeverityWarning
		if critical[kind] {
			want = SeverityCritical
		}
		if severity != want {
			t.Fatalf("SeverityOf(%q) = %q, want %q", kind, severity, want)
		}
		if severity == SeverityInfo {
			t.Fatalf("v1 must not assign info (kind %q)", kind)
		}
	}
	if _, ok := SeverityOf("host.unknown"); ok {
		t.Fatal("unknown kind must fail closed")
	}
	if !SeverityInfo.Valid() || Severity("urgent").Valid() {
		t.Fatal("severity validation must accept exactly info|warning|critical")
	}
}

func TestDedupeKey(t *testing.T) {
	if got := DedupeKey(KindHostFailed, "host-1"); got != "host.failed:host-1" {
		t.Fatalf("DedupeKey = %q", got)
	}
	if got := DedupeKey(KindHostFailed, "  host-1  "); got != "host.failed:host-1" {
		t.Fatalf("DedupeKey with padding = %q", got)
	}
	if DedupeKey(KindHostFailed, "host-1") == DedupeKey(KindHostStale, "host-1") {
		t.Fatal("different kinds must not share a dedupe key")
	}
}

func TestIsTransition(t *testing.T) {
	cases := []struct {
		name string
		f    Facts
		want bool
	}{
		{"steady clear", Facts{false, false}, false},
		{"clearing", Facts{true, false}, false},
		{"repeated attention", Facts{true, true}, false},
		{"transition into attention", Facts{false, true}, true},
	}
	for _, tc := range cases {
		if got := IsTransition(tc.f); got != tc.want {
			t.Fatalf("%s: IsTransition(%+v) = %v, want %v", tc.name, tc.f, got, tc.want)
		}
	}
}

// A repeated attention snapshot must not produce a notification, and a steady
// call must not return a partially built value the caller could insert.
func TestBuildTransitionOnly(t *testing.T) {
	n, ok, err := Build(KindHostFailed, SubjectHost, "host-1", Facts{PreviousAttention: true, CurrentAttention: true})
	if err != nil {
		t.Fatal(err)
	}
	if ok || n != (Notification{}) {
		t.Fatalf("repeated attention: ok=%v n=%+v, want suppressed zero value", ok, n)
	}
	n, ok, err = Build(KindHostFailed, SubjectHost, "host-1", Facts{PreviousAttention: true, CurrentAttention: false})
	if err != nil || ok || n != (Notification{}) {
		t.Fatalf("clearing: ok=%v n=%+v err=%v, want suppressed", ok, n, err)
	}
	n, ok, err = Build(KindHostFailed, SubjectHost, "host-1", Facts{CurrentAttention: true})
	if err != nil || !ok {
		t.Fatalf("transition: ok=%v err=%v", ok, err)
	}
	if n.Kind != KindHostFailed || n.SubjectID != "host-1" {
		t.Fatalf("transition notification = %+v", n)
	}
}

func TestBuildAllKinds(t *testing.T) {
	for _, kind := range Kinds() {
		n, ok, err := Build(kind, SubjectHost, "  host-1  ", Facts{CurrentAttention: true})
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", kind, ok, err)
		}
		wantSeverity, _ := SeverityOf(kind)
		if n.Kind != kind || n.Severity != wantSeverity || n.SubjectKind != SubjectHost {
			t.Fatalf("%s: vocabulary = %+v", kind, n)
		}
		if n.SubjectID != "host-1" {
			t.Fatalf("%s: subject id = %q, want trimmed host-1", kind, n.SubjectID)
		}
		if n.DedupeKey != DedupeKey(kind, "host-1") {
			t.Fatalf("%s: dedupe key = %q", kind, n.DedupeKey)
		}
		if n.ID != uuid.Nil || !n.CreatedAt.IsZero() || n.AckedAt != nil || n.AckedBy != "" || n.ExpiresAt != nil {
			t.Fatalf("%s: Build must leave persistence fields zero: %+v", kind, n)
		}
		if strings.TrimSpace(n.Title) == "" || strings.TrimSpace(n.Body) == "" {
			t.Fatalf("%s: empty title/body", kind)
		}
		if len(n.Title) > MaxTitleBytes || len(n.Body) > MaxBodyBytes {
			t.Fatalf("%s: title/body exceeds cap (%d/%d bytes)", kind, len(n.Title), len(n.Body))
		}
		if strings.Contains(n.Title, "host-1") || strings.Contains(n.Body, "host-1") {
			t.Fatalf("%s: subject id leaked into generic copy", kind)
		}
		if err := Validate(n); err != nil {
			t.Fatalf("%s: Validate: %v", kind, err)
		}
	}
}

func TestBuildSubjectKinds(t *testing.T) {
	for _, subjectKind := range SubjectKinds() {
		n, ok, err := Build(KindHostFailed, subjectKind, "subject-1", Facts{CurrentAttention: true})
		if err != nil || !ok {
			t.Fatalf("%s: ok=%v err=%v", subjectKind, ok, err)
		}
		if n.SubjectKind != subjectKind || n.SubjectID != "subject-1" {
			t.Fatalf("%s: notification = %+v", subjectKind, n)
		}
	}
}

func TestBuildRejectsInvalidInput(t *testing.T) {
	cases := []struct {
		name        string
		kind        Kind
		subjectKind SubjectKind
		subjectID   string
	}{
		{"unknown kind", "host.unknown", SubjectHost, "host-1"},
		{"empty kind", "", SubjectHost, "host-1"},
		{"unknown subject kind", KindHostFailed, "fleet", "host-1"},
		{"empty subject", KindHostFailed, SubjectHost, ""},
		{"blank subject", KindHostFailed, SubjectHost, "   "},
		{"control subject", KindHostFailed, SubjectHost, "host\n1"},
		{"nul subject", KindHostFailed, SubjectHost, "host\x001"},
		{"long subject", KindHostFailed, SubjectHost, strings.Repeat("a", MaxSubjectBytes+1)},
		{"invalid utf8 subject", KindHostFailed, SubjectHost, string([]byte{0xff})},
	}
	for _, tc := range cases {
		_, ok, err := Build(tc.kind, tc.subjectKind, tc.subjectID, Facts{CurrentAttention: true})
		if ok {
			t.Fatalf("%s: Build accepted invalid input", tc.name)
		}
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: err = %v, want ErrInvalid", tc.name, err)
		}
	}
	// Inputs are validated even when there is no transition, so a broken
	// vocabulary cannot hide behind a steady snapshot.
	if _, ok, err := Build("host.unknown", SubjectHost, "host-1", Facts{}); ok || !errors.Is(err, ErrInvalid) {
		t.Fatalf("steady invalid kind: ok=%v err=%v, want ErrInvalid", ok, err)
	}
}

func TestValidateRejectsTampering(t *testing.T) {
	base, ok, err := Build(KindHostFailed, SubjectHost, "host-1", Facts{CurrentAttention: true})
	if err != nil || !ok {
		t.Fatalf("build base: ok=%v err=%v", ok, err)
	}
	cases := []struct {
		name   string
		mutate func(*Notification)
	}{
		{"unknown kind", func(n *Notification) { n.Kind = "host.unknown" }},
		{"wrong severity", func(n *Notification) { n.Severity = SeverityInfo }},
		{"unknown subject kind", func(n *Notification) { n.SubjectKind = "fleet" }},
		{"empty subject", func(n *Notification) { n.SubjectID = "" }},
		{"padded subject", func(n *Notification) { n.SubjectID = " host-1 " }},
		{"wrong dedupe", func(n *Notification) { n.DedupeKey = "host.stale:host-1" }},
		{"empty title", func(n *Notification) { n.Title = " " }},
		{"empty body", func(n *Notification) { n.Body = "" }},
		{"control title", func(n *Notification) { n.Title = "bad\nlabel" }},
		{"oversized body", func(n *Notification) { n.Body = strings.Repeat("x", MaxBodyBytes+1) }},
		{"zero expiry", func(n *Notification) { n.ExpiresAt = &time.Time{} }},
	}
	for _, tc := range cases {
		n := base
		tc.mutate(&n)
		if err := Validate(n); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: Validate err = %v, want ErrInvalid", tc.name, err)
		}
	}
	if err := Validate(base); err != nil {
		t.Fatalf("base must validate: %v", err)
	}
}

func TestKindContentCoverage(t *testing.T) {
	for _, kind := range Kinds() {
		content, ok := kindContent[kind]
		if !ok {
			t.Fatalf("%s: missing copy", kind)
		}
		for name, text := range map[string]string{"title": content.title, "body": content.body} {
			if strings.TrimSpace(text) == "" {
				t.Fatalf("%s: empty %s", kind, name)
			}
			if strings.IndexFunc(text, func(r rune) bool { return r == '\n' || r == '\r' || r == '\t' }) >= 0 {
				t.Fatalf("%s: %s is not single-line", kind, name)
			}
		}
		// Product-neutral copy: no vendor/tool binding in core notification text.
		lower := strings.ToLower(content.title + " " + content.body)
		for _, forbidden := range []string{"sql", "postgres", "mysql", "oracle", "windows", "linux"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("%s: copy names %q; notifications must stay product-neutral", kind, forbidden)
			}
		}
	}
}

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"  hello   world  ":  "hello world",
		"a\x00b\nc\td":       "ab c d",
		"bell\x07 here":      "bell here",
		string([]byte{0xff}): "\uFFFD",
		"already clean text": "already clean text",
	}
	for in, want := range cases {
		if got := sanitize(in); got != want {
			t.Fatalf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRedact(t *testing.T) {
	cases := []struct {
		name string
		in   string
		leak string
	}{
		{"password assignment", "login failed password=hunter2", "hunter2"},
		{"quoted secret", `token: "abc def"`, "abc def"},
		{"bearer", "Authorization: Bearer abcdefghijklmnop", "abcdefghijklmnop"},
		{"basic", "authorization basic dXNlcjpwYXNz", "dXNlcjpwYXNz"},
		{"uri userinfo", "postgres://user:s3cret@db.example/relando", "s3cret"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----", "MIIEow"},
		{"aws key", "key AKIAABCDEFGHIJKLMNOP found", "AKIAABCDEFGHIJKLMNOP"}, //gitleaks:allow - deliberate redaction fixture, not a secret
		{"github token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123", "eyJhbGciOiJIUzI1NiJ9"}, //gitleaks:allow - deliberate redaction fixture, not a secret
	}
	for _, tc := range cases {
		got := redact(tc.in)
		if strings.Contains(got, tc.leak) {
			t.Fatalf("%s: secret leaked: %q", tc.name, got)
		}
		if !strings.Contains(got, "[redacted]") {
			t.Fatalf("%s: no redaction marker in %q", tc.name, got)
		}
	}
	clean := "Host failure: review the diagnosis and retry."
	if got := redact(clean); got != clean {
		t.Fatalf("clean text changed: %q", got)
	}
}

func TestCapBytes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"short", "hello", 10, "hello"},
		{"exact", "hello", 5, "hello"},
		{"ascii", "hello world", 8, "hello..."},
		{"multibyte boundary", "ééééé", 7, "éé..."},
		{"zero", "hello", 0, ""},
		{"below ellipsis", "hello", 2, ".."},
	}
	for _, tc := range cases {
		got := capBytes(tc.in, tc.max)
		if got != tc.want {
			t.Fatalf("%s: capBytes(%q, %d) = %q, want %q", tc.name, tc.in, tc.max, got, tc.want)
		}
		if len(got) > tc.max {
			t.Fatalf("%s: capBytes exceeded %d bytes", tc.name, tc.max)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("%s: capBytes broke UTF-8: %q", tc.name, got)
		}
	}
}
