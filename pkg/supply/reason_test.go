package supply_test

import (
	"testing"

	"github.com/fatterdev/relando/pkg/supply"
)

// TestAdmissionReasonCodes pins the additive C5 admission reason set. The
// strings are protocol vocabulary: /due, Diagnosis, the Portal and the
// observation ingress match on them.
func TestAdmissionReasonCodes(t *testing.T) {
	codes := map[string]string{
		supply.ReasonParameterNotAdmitted:       "parameter-not-admitted",
		supply.ReasonParameterDeprecated:        "parameter-deprecated",
		supply.ReasonParameterRetired:           "parameter-retired",
		supply.ReasonProviderNotAdmitted:        "provider-not-admitted",
		supply.ReasonProviderRevoked:            "provider-revoked",
		supply.ReasonVocabularyUnavailable:      "vocabulary-unavailable",
		supply.ReasonVocabularyContractMismatch: "vocabulary-contract-mismatch",
	}
	for got, want := range codes {
		if got != want {
			t.Errorf("reason code = %q, want %q", got, want)
		}
	}
	if len(codes) != 7 {
		t.Fatalf("admission reason set has %d entries, want 7", len(codes))
	}

	// The pre-M4 reason set is unchanged by the additive admission codes.
	existing := map[string]string{
		supply.ReasonNoProvider:             "no-provider",
		supply.ReasonProviderUntrusted:      "provider-untrusted",
		supply.ReasonProviderUnpinned:       "provider-unpinned",
		supply.ReasonParameterMissing:       "parameter-missing",
		supply.ReasonSchemaMismatch:         "schema-mismatch",
		supply.ReasonAgentVocabularyUnknown: "agent-vocabulary-unknown",
	}
	for got, want := range existing {
		if got != want {
			t.Errorf("existing reason code = %q, want %q (must not change)", got, want)
		}
	}
}

// TestAdmissionStateCodes pins the projection vocabulary the Engine writes into
// the admission view and the provider candidates.
func TestAdmissionStateCodes(t *testing.T) {
	parameterStates := map[string]string{
		supply.ParameterStateProposed:   "proposed",
		supply.ParameterStateInReview:   "in_review",
		supply.ParameterStateAdmitted:   "admitted",
		supply.ParameterStateDeprecated: "deprecated",
		supply.ParameterStateRetired:    "retired",
		supply.ParameterStateRejected:   "rejected",
		supply.ParameterStateWithdrawn:  "withdrawn",
	}
	for got, want := range parameterStates {
		if got != want {
			t.Errorf("parameter state = %q, want %q", got, want)
		}
	}
	providerStates := map[string]string{
		supply.ProviderStateProposed: "proposed",
		supply.ProviderStateAdmitted: "admitted",
		supply.ProviderStateRevoked:  "revoked",
	}
	for got, want := range providerStates {
		if got != want {
			t.Errorf("provider state = %q, want %q", got, want)
		}
	}
	if got := supply.AdmissionKey("db.engine.version", 2); got != "db.engine.version@2" {
		t.Fatalf("AdmissionKey = %q, want db.engine.version@2", got)
	}
}
