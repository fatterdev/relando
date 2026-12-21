package engine

import (
	"net/http"
	"testing"
)

func TestProposedEdges(t *testing.T) {
	err := &APIError{
		Status: http.StatusUnprocessableEntity,
		Body:   `{"code":"no-admitted-edge","proposed":[{"parameterId":"db.engine.version","schemaVersion":2}]}`,
	}
	edges := ProposedEdges(err)
	if len(edges) != 1 {
		t.Fatalf("edges = %+v", edges)
	}
	if edges[0].ParameterID != "db.engine.version" || edges[0].SchemaVersion != 2 {
		t.Fatalf("edge = %+v", edges[0])
	}
	if ProposedEdges(&APIError{Body: `{"code":"other"}`}) != nil {
		t.Fatal("non-admission error returned edges")
	}
}

func TestIsStatus(t *testing.T) {
	if !IsStatus(&APIError{Status: http.StatusConflict}, http.StatusConflict) {
		t.Fatal("IsStatus conflict = false")
	}
	if IsStatus(&APIError{Status: http.StatusBadRequest}, http.StatusConflict) {
		t.Fatal("IsStatus mismatch = true")
	}
	if IsStatus(nil, http.StatusConflict) {
		t.Fatal("IsStatus nil = true")
	}
}
