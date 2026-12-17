package store

import (
	"errors"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// TestContractErrorField proves the best-effort field extraction that feeds the
// additive 422 body (SR5.3): the earliest named field wins, a more specific
// token wins a tie, and an unattributable message returns "".
func TestContractErrorField(t *testing.T) {
	cases := []struct {
		detail string
		want   string
	}{
		{`parameter "x": unit "sec" is not a known UCUM code`, "unit"},
		{`parameter "x": constraints.pattern: error parsing regexp: missing closing ]`, "constraints.pattern"},
		{`parameter "x": digestVersion 2 required for constraints`, "digestVersion"},
		{`parameter "x": domain is deprecated in digestVersion 2; use constraints.pattern`, "domain"},
		{`parameter "x": constraints.min 11 is greater than max 10`, "constraints.min"},
		{`parameter "x": constraints key "minLength/maxLength" is not allowed for type "integer"`, "constraints"},
		{`parameter "x": endpointKinds required for endpoint scope`, "endpointKinds"},
		{`parameter "x": displayName required`, "displayName"},
		{`parameter "x": value is invalid`, ""},
		{`parameter "x": examples[0]: value 3 is not a string`, "examples"},
		// The id prefix is stripped: an id spelling "type" cannot shadow the
		// real field.
		{`parameter catalog: parameters[0]: parameter "test.type.counter": unit "sec" is not a known UCUM code`, "unit"},
	}
	for _, tc := range cases {
		if got := contractErrorField(tc.detail); got != tc.want {
			t.Errorf("contractErrorField(%q) = %q, want %q", tc.detail, got, tc.want)
		}
	}
}

// TestContractInvalidErrorTyped proves the shared-validator failure carries the
// contract key and the extracted field and still matches ErrContractInvalid.
func TestContractInvalidErrorTyped(t *testing.T) {
	err := contractInvalid(paramcatalog.Parameter{ID: "test.sr3.typed", SchemaVersion: 2},
		errors.New(`parameter "test.sr3.typed": unit "sec" is not a known UCUM code`))
	if !errors.Is(err, ErrContractInvalid) {
		t.Fatalf("error = %v, want ErrContractInvalid", err)
	}
	var typed ContractInvalidError
	if !errors.As(err, &typed) {
		t.Fatalf("error = %v, want ContractInvalidError", err)
	}
	if typed.ParameterID != "test.sr3.typed" || typed.SchemaVersion != 2 || typed.Field != "unit" {
		t.Fatalf("typed error = %+v, want test.sr3.typed@2 field unit", typed)
	}
	if typed.Detail == "" || !errors.Is(err, ErrContractInvalid) {
		t.Fatalf("typed error detail = %q", typed.Detail)
	}
}

// TestContractErrorFieldConstraintKey proves a constraint that is not allowed
// for the contract type is attributed to the constraints editor, not to the
// type field: the constraint is the offending input even though the message
// names the type.
func TestContractErrorFieldConstraintKey(t *testing.T) {
	p := v2AdmissionTestParameter("test.sr3.constraint", 1)
	max := 5
	p.Constraints = &paramcatalog.Constraints{MaxLength: &max}
	err := paramcatalog.ValidateParameter(p)
	if err == nil {
		t.Fatal("expected the validator to reject maxLength on an integer")
	}
	typed, ok := contractInvalid(p, err).(ContractInvalidError)
	if !ok {
		t.Fatalf("contractInvalid = %T, want ContractInvalidError", contractInvalid(p, err))
	}
	if typed.Field != "constraints" {
		t.Fatalf("field = %q, want constraints (detail %q)", typed.Field, typed.Detail)
	}
}
