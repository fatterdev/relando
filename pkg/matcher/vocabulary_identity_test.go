package matcher

// C5 M0.3: the generated matcher vocabulary is exactly the canonical parameter
// catalog plus its explicit legacy set. The internal package test reads the
// generated maps directly so the assertion covers them before M1 introduces the
// exported Vocabulary seam.

import (
	"reflect"
	"sort"
	"testing"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

func TestC5BaselineVocabularyIdentity(t *testing.T) {
	c, err := paramcatalog.Load()
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	if VocabularyVersion != paramcatalog.EmbeddedVersion() {
		t.Fatalf("VocabularyVersion %s != EmbeddedVersion %s (run go generate ./pkg/matcher)",
			VocabularyVersion, paramcatalog.EmbeddedVersion())
	}

	gotDims := make([]string, 0, len(knownDims))
	for dim := range knownDims {
		gotDims = append(gotDims, dim)
	}
	sort.Strings(gotDims)
	if want := c.Dims(); !reflect.DeepEqual(gotDims, want) {
		t.Fatalf("knownDims drift:\n got %v\nwant %v", gotDims, want)
	}

	if want := c.Aliases(); !reflect.DeepEqual(dimAliases, want) {
		t.Fatalf("dimAliases drift:\n got %v\nwant %v", dimAliases, want)
	}
}
