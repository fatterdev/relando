package matcher

import (
	"fmt"
	"sort"
	"strings"
)

// Vocabulary is an explicit predicate vocabulary: the set of known dimensions
// and the single-hop alias table. It is threaded as a value and never stored in
// a package global, so concurrent requests can evaluate against different
// catalog revisions without racing.
//
// The embedded floor is DefaultVocabulary(); a control-plane revision builds its
// own with NewVocabulary. A nil *Vocabulary is not a valid evaluation input;
// the Vocab entry points reject it (fail-closed).
type Vocabulary struct {
	version   string
	dims      map[string]struct{}
	aliases   map[string]string
	aliasKeys map[string][]string // canonical dim -> sorted alias sources
}

// NewVocabulary validates and copies an explicit vocabulary. It rejects an
// empty version, empty/duplicate dims, aliases whose source or target is not a
// known dim, self-aliases and alias chains. The caller owns the returned value;
// it is safe for concurrent reads and never mutated.
func NewVocabulary(version string, dims []string, aliases map[string]string) (*Vocabulary, error) {
	if strings.TrimSpace(version) == "" {
		return nil, fmt.Errorf("vocabulary: version required (fail-closed)")
	}
	if len(dims) == 0 {
		return nil, fmt.Errorf("vocabulary: no dims (fail-closed)")
	}
	v := &Vocabulary{
		version: version,
		dims:    make(map[string]struct{}, len(dims)),
		aliases: make(map[string]string, len(aliases)),
	}
	for _, dim := range dims {
		if strings.TrimSpace(dim) == "" {
			return nil, fmt.Errorf("vocabulary: empty dim (fail-closed)")
		}
		if _, dup := v.dims[dim]; dup {
			return nil, fmt.Errorf("vocabulary: duplicate dim %q (fail-closed)", dim)
		}
		v.dims[dim] = struct{}{}
	}
	for from, to := range aliases {
		if _, ok := v.dims[from]; !ok {
			return nil, fmt.Errorf("vocabulary: alias %q is not a known dim (fail-closed)", from)
		}
		if _, ok := v.dims[to]; !ok {
			return nil, fmt.Errorf("vocabulary: alias %q target %q is not a known dim (fail-closed)", from, to)
		}
		if from == to {
			return nil, fmt.Errorf("vocabulary: alias %q maps to itself (fail-closed)", from)
		}
		if _, chain := aliases[to]; chain {
			return nil, fmt.Errorf("vocabulary: alias %q -> %q is a chain (fail-closed)", from, to)
		}
		v.aliases[from] = to
	}
	v.aliasKeys = make(map[string][]string, len(v.aliases))
	for from, to := range v.aliases {
		v.aliasKeys[to] = append(v.aliasKeys[to], from)
	}
	for to := range v.aliasKeys {
		sort.Strings(v.aliasKeys[to])
	}
	return v, nil
}

// defaultVocabulary is the embedded floor. The generated sets are trusted
// compile-time data; TestDefaultVocabularyMatchesGenerated proves they are
// valid, so a construction failure is a broken build, not a runtime input.
var defaultVocabulary = mustVocabulary(VocabularyVersion, knownDims, dimAliases)

func mustVocabulary(version string, dims map[string]struct{}, aliases map[string]string) *Vocabulary {
	list := make([]string, 0, len(dims))
	for dim := range dims {
		list = append(list, dim)
	}
	sort.Strings(list)
	v, err := NewVocabulary(version, list, aliases)
	if err != nil {
		panic("matcher: generated vocabulary is invalid: " + err.Error())
	}
	return v
}

// DefaultVocabulary returns the embedded floor vocabulary. The value is
// immutable and shared; callers must not mutate the maps returned by Aliases or
// Dims (both return copies).
func DefaultVocabulary() *Vocabulary {
	return defaultVocabulary
}

// Version is the vocabulary identity. In v1 it is the floor digest; the
// control-plane revision uses its canonical document digest (M2).
func (v *Vocabulary) Version() string {
	if v == nil {
		return ""
	}
	return v.version
}

// Knows reports exact dimension membership. Aliases are not dimensions unless
// they are also declared as dims.
func (v *Vocabulary) Knows(dim string) bool {
	if v == nil {
		return false
	}
	_, ok := v.dims[dim]
	return ok
}

// Resolve maps an alias spelling to its canonical dim; a non-alias dim is
// returned unchanged. Aliases are validated single-hop, so one lookup is final.
func (v *Vocabulary) Resolve(dim string) string {
	if v == nil {
		return dim
	}
	if canonical, ok := v.aliases[dim]; ok {
		return canonical
	}
	return dim
}

// Aliases returns a copy of the alias table.
func (v *Vocabulary) Aliases() map[string]string {
	if v == nil {
		return nil
	}
	out := make(map[string]string, len(v.aliases))
	for from, to := range v.aliases {
		out[from] = to
	}
	return out
}

// Dims returns the sorted dimension set as a copy.
func (v *Vocabulary) Dims() []string {
	if v == nil {
		return nil
	}
	out := make([]string, 0, len(v.dims))
	for dim := range v.dims {
		out = append(out, dim)
	}
	sort.Strings(out)
	return out
}

// aliasesFor returns the sorted alias spellings of one canonical dim. The order
// makes the state lookup fallback deterministic when several aliases exist.
func (v *Vocabulary) aliasesFor(canonical string) []string {
	if v == nil {
		return nil
	}
	return v.aliasKeys[canonical]
}
