package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"
)

func TestImpactNormalize(t *testing.T) {
	in := Impact{
		Entries:  []string{"b", "a", "a"},
		Releases: []string{"r2", "r1", "r2"},
		Hosts:    []string{"h1", "h1"},
	}
	in.Normalize()
	want := Impact{
		Entries:  []string{"a", "b"},
		Releases: []string{"r1", "r2"},
		Hosts:    []string{"h1"},
	}
	if !reflect.DeepEqual(in, want) {
		t.Errorf("Normalize() = %+v, want %+v", in, want)
	}
	// A zero value normalizes to empty non-nil lists, so the JSON form is []
	// and never null.
	empty := Impact{}
	empty.Normalize()
	if empty.Entries == nil || empty.Releases == nil || empty.Hosts == nil {
		t.Errorf("normalized empty impact has nil lists: %+v", empty)
	}
	// Digest never mutates the receiver, even though Normalize does.
	raw := Impact{Entries: []string{"b", "a", "a"}, Releases: []string{"r2", "r1"}, Hosts: []string{"h1"}}
	orig := Impact{
		Entries:  append([]string{}, raw.Entries...),
		Releases: append([]string{}, raw.Releases...),
		Hosts:    append([]string{}, raw.Hosts...),
	}
	_ = raw.Digest()
	if !reflect.DeepEqual(raw, orig) {
		t.Errorf("Digest mutated the receiver: %+v", raw)
	}
}

func TestImpactDigestIgnoresOrderAndDuplicates(t *testing.T) {
	a := Impact{
		Entries:  []string{"b", "a", "a"},
		Releases: []string{"r2", "r1"},
		Hosts:    []string{"h1"},
	}
	b := Impact{
		Entries:  []string{"a", "b"},
		Releases: []string{"r1", "r2", "r1"},
		Hosts:    []string{"h1", "h1"},
	}
	if a.Digest() != b.Digest() {
		t.Errorf("digest depends on order or duplicates: %q != %q", a.Digest(), b.Digest())
	}
}

func TestImpactDigestChangesWithContent(t *testing.T) {
	base := Impact{Entries: []string{"e1"}}
	baseDigest := base.Digest()
	variants := map[string]Impact{
		"extra entry":             {Entries: []string{"e1", "e2"}},
		"other entry":             {Entries: []string{"e2"}},
		"same id in release list": {Releases: []string{"e1"}},
		"same id in host list":    {Hosts: []string{"e1"}},
		"empty":                   {},
	}
	for name, variant := range variants {
		if variant.Digest() == baseDigest {
			t.Errorf("%s: digest equals the base digest %q", name, baseDigest)
		}
	}
}

func TestImpactEmpty(t *testing.T) {
	empties := []Impact{
		{},
		{Entries: []string{}, Releases: []string{}, Hosts: []string{}},
		{Entries: nil, Releases: nil, Hosts: nil},
	}
	digest := empties[0].Digest()
	if len(digest) != 64 {
		t.Errorf("empty digest length = %d, want 64 hex characters", len(digest))
	}
	for _, impact := range empties {
		if !impact.Empty() {
			t.Errorf("Empty() = false for %+v", impact)
		}
		if impact.Digest() != digest {
			t.Errorf("empty digest is not stable: %q != %q", impact.Digest(), digest)
		}
	}
	nonEmpty := []Impact{
		{Entries: []string{"e"}},
		{Releases: []string{"r"}},
		{Hosts: []string{"h"}},
	}
	for _, impact := range nonEmpty {
		if impact.Empty() {
			t.Errorf("Empty() = true for %+v", impact)
		}
	}
}

// TestImpactDigestWireForm locks the domain, the compact canonical JSON, the
// field order, and the empty-list form ([] not null).
func TestImpactDigestWireForm(t *testing.T) {
	want := sha256.Sum256([]byte("relando-admission-impact-v1\n" + `{"entries":["a"],"releases":[],"hosts":[]}`))
	wantHex := hex.EncodeToString(want[:])
	got := (Impact{Entries: []string{"a"}}).Digest()
	if got != wantHex {
		t.Errorf("digest = %q, want %q", got, wantHex)
	}
	if len(got) != 64 {
		t.Errorf("digest length = %d, want 64 hex characters", len(got))
	}
}
