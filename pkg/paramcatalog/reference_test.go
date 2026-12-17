package paramcatalog

// SR5.5: docs/parameter-reference.md is generated from the embedded floor and
// checked in. This test renders the same table and compares it byte-for-byte;
// regenerate with PARAM_REFERENCE_UPDATE=1 when the floor changes.

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	parameterReferenceFile      = "../../docs/parameter-reference.md"
	parameterReferenceUpdateEnv = "PARAM_REFERENCE_UPDATE"
)

func TestParameterReference(t *testing.T) {
	floor, err := Load()
	if err != nil {
		t.Fatalf("load the embedded floor: %v", err)
	}
	rendered := RenderParameterReference(floor)
	if rendered == "" {
		t.Fatal("RenderParameterReference returned an empty document")
	}
	path := filepath.FromSlash(parameterReferenceFile)
	if os.Getenv(parameterReferenceUpdateEnv) == "1" {
		if err := os.WriteFile(path, []byte(rendered), 0o644); err != nil {
			t.Fatalf("write %s: %v", parameterReferenceFile, err)
		}
	}
	checkedIn, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s (run with %s=1 once to create it): %v", parameterReferenceFile, parameterReferenceUpdateEnv, err)
	}
	if string(checkedIn) != rendered {
		t.Fatalf("%s is out of date with pkg/paramcatalog/catalog.json; regenerate with %s=1 go test ./pkg/paramcatalog -run TestParameterReference",
			parameterReferenceFile, parameterReferenceUpdateEnv)
	}
}
