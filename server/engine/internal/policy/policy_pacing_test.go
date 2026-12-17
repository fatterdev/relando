package policy_test

import (
	"encoding/json"
	"testing"

	"github.com/fatterdev/relando/server/engine/internal/policy"
)

func validateDoc(t *testing.T, doc map[string]any) (policy.ReleasePolicy, error) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return policy.ValidateReleasePolicy(raw)
}

func TestValidateReleasePolicyPacingDefaults(t *testing.T) {
	for _, raw := range []string{"", "null", "  null  ", "{}", " { } "} {
		p, err := policy.ValidateReleasePolicy(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("raw %q: %v", raw, err)
		}
		if p.CanaryPercent != 100 || p.FleetCap != 0 {
			t.Fatalf("raw %q: canary/fleetCap changed: %+v", raw, p)
		}
		if p.MaxStartsPerDay != 0 || p.MaxStartsPerHour != 0 || p.CooldownSeconds != 0 {
			t.Fatalf("raw %q: pacing defaults = %+v", raw, p)
		}
		if p.RetryBackoffSeconds != policy.DefaultRetryBackoffSeconds || p.MaxAttempts != policy.DefaultMaxAttempts {
			t.Fatalf("raw %q: retry defaults = %+v", raw, p)
		}
	}
}

func TestValidateReleasePolicyBackwardCompatible(t *testing.T) {
	// A pre-O4 document has only canaryPercent/fleetCap. The new fields must
	// parse to their defaults, not to zero-valued traps.
	p, err := validateDoc(t, map[string]any{"canaryPercent": 25, "fleetCap": 10})
	if err != nil {
		t.Fatal(err)
	}
	if p.CanaryPercent != 25 || p.FleetCap != 10 {
		t.Fatalf("existing fields changed: %+v", p)
	}
	if p.MaxStartsPerDay != 0 || p.MaxStartsPerHour != 0 || p.CooldownSeconds != 0 {
		t.Fatalf("new pacing fields = %+v", p)
	}
	if p.RetryBackoffSeconds != 900 || p.MaxAttempts != 5 {
		t.Fatalf("new retry defaults = %+v", p)
	}
	// ParseReleasePolicy is the stored-document entry point and must agree.
	raw, _ := json.Marshal(map[string]any{"canaryPercent": 25, "fleetCap": 10})
	parsed, err := policy.ParseReleasePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed != p {
		t.Fatalf("ParseReleasePolicy = %+v, ValidateReleasePolicy = %+v", parsed, p)
	}
}

func TestValidateReleasePolicyPacingBoundaries(t *testing.T) {
	cases := []struct {
		name string
		doc  map[string]any
		want policy.ReleasePolicy
	}{
		{
			name: "unlimited and immediate",
			doc: map[string]any{
				"maxStartsPerDay": 0, "maxStartsPerHour": 0,
				"cooldownSeconds": 0, "retryBackoffSeconds": 0, "maxAttempts": 1,
			},
			want: policy.ReleasePolicy{
				CanaryPercent: 100, MaxStartsPerDay: 0, MaxStartsPerHour: 0,
				CooldownSeconds: 0, RetryBackoffSeconds: 0, MaxAttempts: 1,
			},
		},
		{
			name: "minimum positive starts",
			doc:  map[string]any{"maxStartsPerDay": 1, "maxStartsPerHour": 1},
			want: policy.ReleasePolicy{
				CanaryPercent: 100, MaxStartsPerDay: 1, MaxStartsPerHour: 1,
				RetryBackoffSeconds: 900, MaxAttempts: 5,
			},
		},
		{
			name: "maximum starts",
			doc:  map[string]any{"maxStartsPerDay": 100000, "maxStartsPerHour": 100000},
			want: policy.ReleasePolicy{
				CanaryPercent: 100, MaxStartsPerDay: 100000, MaxStartsPerHour: 100000,
				RetryBackoffSeconds: 900, MaxAttempts: 5,
			},
		},
		{
			name: "maximum cooldown and backoff",
			doc:  map[string]any{"cooldownSeconds": 86400, "retryBackoffSeconds": 86400, "maxAttempts": 20},
			want: policy.ReleasePolicy{
				CanaryPercent: 100, CooldownSeconds: 86400,
				RetryBackoffSeconds: 86400, MaxAttempts: 20,
			},
		},
		{
			name: "explicit retry defaults",
			doc:  map[string]any{"retryBackoffSeconds": 900, "maxAttempts": 5},
			want: policy.ReleasePolicy{
				CanaryPercent: 100, RetryBackoffSeconds: 900, MaxAttempts: 5,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := validateDoc(t, tc.doc)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %+v want %+v", got, tc.want)
			}
		})
	}
}

func TestValidateReleasePolicyPacingInvalid(t *testing.T) {
	cases := []struct {
		name string
		doc  map[string]any
	}{
		{"negative maxStartsPerDay", map[string]any{"maxStartsPerDay": -1}},
		{"overflow maxStartsPerDay", map[string]any{"maxStartsPerDay": 100001}},
		{"negative maxStartsPerHour", map[string]any{"maxStartsPerHour": -1}},
		{"overflow maxStartsPerHour", map[string]any{"maxStartsPerHour": 100001}},
		{"negative cooldownSeconds", map[string]any{"cooldownSeconds": -1}},
		{"overflow cooldownSeconds", map[string]any{"cooldownSeconds": 86401}},
		{"negative retryBackoffSeconds", map[string]any{"retryBackoffSeconds": -1}},
		{"overflow retryBackoffSeconds", map[string]any{"retryBackoffSeconds": 86401}},
		{"zero maxAttempts", map[string]any{"maxAttempts": 0}},
		{"negative maxAttempts", map[string]any{"maxAttempts": -1}},
		{"overflow maxAttempts", map[string]any{"maxAttempts": 21}},
		{"null maxStartsPerDay", map[string]any{"maxStartsPerDay": nil}},
		{"null maxStartsPerHour", map[string]any{"maxStartsPerHour": nil}},
		{"null cooldownSeconds", map[string]any{"cooldownSeconds": nil}},
		{"null retryBackoffSeconds", map[string]any{"retryBackoffSeconds": nil}},
		{"null maxAttempts", map[string]any{"maxAttempts": nil}},
		{"float maxStartsPerDay", map[string]any{"maxStartsPerDay": 1.5}},
		{"string maxAttempts", map[string]any{"maxAttempts": "5"}},
		{"bool cooldownSeconds", map[string]any{"cooldownSeconds": true}},
		{"overflow json integer", map[string]any{"maxStartsPerDay": json.Number("999999999999999999999999")}},
		{"exponent overflow", map[string]any{"retryBackoffSeconds": json.Number("1e100")}},
		// Existing canary/fleetCap validation must not regress.
		{"zero canary", map[string]any{"canaryPercent": 0}},
		{"canary over 100", map[string]any{"canaryPercent": 101}},
		{"negative fleetCap", map[string]any{"fleetCap": -1}},
		{"null fleetCap", map[string]any{"fleetCap": nil}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validateDoc(t, tc.doc); err == nil {
				t.Fatalf("expected %v to fail validation", tc.doc)
			}
		})
	}
}

func TestValidateReleasePolicyUnknownFieldsIgnored(t *testing.T) {
	// Forward compatibility: a newer document may carry fields this Engine does
	// not know yet. Unknown keys must not turn an otherwise valid policy into a
	// 422.
	p, err := validateDoc(t, map[string]any{
		"canaryPercent": 50,
		"futureField":   map[string]any{"nested": true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.CanaryPercent != 50 || p.RetryBackoffSeconds != 900 || p.MaxAttempts != 5 {
		t.Fatalf("unexpected policy: %+v", p)
	}
}

func TestValidateReleasePolicyDocumentShape(t *testing.T) {
	for _, raw := range []string{"[]", `"policy"`, "42", "true"} {
		if _, err := policy.ValidateReleasePolicy(json.RawMessage(raw)); err == nil {
			t.Fatalf("document %s should be rejected", raw)
		}
	}
}
