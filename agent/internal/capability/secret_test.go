package capability

import (
	"errors"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
)

func secretBroker(t *testing.T, secrets map[string]string) *Broker {
	t.Helper()
	profile := &Profile{
		Grant:   []string{"resolve_secret"},
		Secrets: []string{"dbCred", "appDsn"},
	}
	return NewBroker(BrokerOptions{
		Profile: profile,
		Entry: Entry{
			ID:      "handler",
			Secrets: []string{"dbCred"},
			Params: map[string]any{
				"credentials": map[string]any{"secretRef": "dbCred"},
			},
		},
		Secrets: secrets,
		Logf:    func(string, ...any) {},
	})
}

func TestSecretThreeWayAllowlist(t *testing.T) {
	b := secretBroker(t, map[string]string{"dbCred": "TOP_SECRET_VALUE_999", "appDsn": "OTHER"})
	value, err := b.Secret("dbCred")
	if err != nil {
		t.Fatalf("Secret: %v", err)
	}
	if value != "TOP_SECRET_VALUE_999" {
		t.Fatalf("value = %q", value)
	}
	// In host profile but not declared by the handler.
	if _, err := b.Secret("appDsn"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied for handler-undeclared secret, got %v", err)
	}
	// Not present as a secretRef in merged params.
	profile := &Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	b2 := NewBroker(BrokerOptions{
		Profile: profile,
		Entry:   Entry{Secrets: []string{"dbCred"}, Params: map[string]any{"x": "y"}},
		Secrets: map[string]string{"dbCred": "TOP_SECRET_VALUE_999"},
		Logf:    func(string, ...any) {},
	})
	if _, err := b2.Secret("dbCred"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied without params secretRef, got %v", err)
	}
	// Not granted by the host profile.
	profile3 := &Profile{Secrets: []string{"dbCred"}}
	b3 := NewBroker(BrokerOptions{
		Profile: profile3,
		Entry: Entry{
			Secrets: []string{"dbCred"},
			Params:  map[string]any{"credentials": map[string]any{"secretRef": "dbCred"}},
		},
		Secrets: map[string]string{"dbCred": "TOP_SECRET_VALUE_999"},
		Logf:    func(string, ...any) {},
	})
	if _, err := b3.Secret("dbCred"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected denied without host grant, got %v", err)
	}
}

func TestSecretMissingValue(t *testing.T) {
	b := secretBroker(t, map[string]string{})
	if _, err := b.Secret("dbCred"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestSecretRedaction(t *testing.T) {
	b := secretBroker(t, map[string]string{"dbCred": "TOP_SECRET_VALUE_999"})
	got := b.redact("prefix TOP_SECRET_VALUE_999 suffix")
	if strings.Contains(got, "TOP_SECRET_VALUE_999") {
		t.Fatalf("secret not redacted: %q", got)
	}
	if !strings.Contains(got, Redacted) {
		t.Fatalf("redaction marker missing: %q", got)
	}
	if got := b.redact("unrelated"); got != "unrelated" {
		t.Fatalf("unexpected redaction: %q", got)
	}
}

// TestSecretRedactionLongestFirst proves overlapping in-scope values are
// redacted completely: the longer value must be replaced before its shorter
// prefix, so no secret fragment survives.
func TestSecretRedactionLongestFirst(t *testing.T) {
	profile := &Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"short", "long"}}
	entry := Entry{
		ID:      "handler",
		Secrets: []string{"short", "long"},
		Params: map[string]any{
			"a": map[string]any{"secretRef": "short"},
			"b": map[string]any{"secretRef": "long"},
		},
	}
	b := NewBroker(BrokerOptions{
		Profile: profile,
		Entry:   entry,
		Secrets: map[string]string{"short": "SECRET", "long": "SECRET_EXTENDED"},
		Logf:    func(string, ...any) {},
	})
	got := b.redact("value SECRET_EXTENDED and SECRET")
	want := "value " + Redacted + " and " + Redacted
	if got != want {
		t.Fatalf("redaction = %q, want %q", got, want)
	}
}

func TestSecretOutOfScopeValueNotRedacted(t *testing.T) {
	// A value not in the three-way scope must not be redacted (it is not a
	// handler-visible secret for this invocation).
	b := secretBroker(t, map[string]string{"dbCred": "IN_SCOPE", "appDsn": "OUT_OF_SCOPE"})
	got := b.redact("value OUT_OF_SCOPE")
	if got != "value OUT_OF_SCOPE" {
		t.Fatalf("out-of-scope value redacted: %q", got)
	}
}

func TestParamsReferenceSecretNested(t *testing.T) {
	params := map[string]any{
		"list": []any{
			map[string]any{"nested": map[string]any{"secretRef": "dbCred"}},
		},
	}
	if !paramsReferenceSecret(params, "dbCred") {
		t.Fatal("expected nested secretRef to match")
	}
	if paramsReferenceSecret(params, "other") {
		t.Fatal("unexpected match")
	}
}

func TestSecretGrantConstant(t *testing.T) {
	if packmanifest.CapResolveSecret != "resolve_secret" {
		t.Fatalf("capability constant changed: %s", packmanifest.CapResolveSecret)
	}
}
