package supply

// Known-parameter set (C5 M6).
//
// probeApi 3 replaces the global vocabulary equality fence with a per-parameter
// fence: the Agent reports the (id, schemaVersion) contracts it can resolve, and
// the Engine fences only the parameters outside that set. The set is the Agent's
// embedded floor in v1; C5b extends it with verified signed supplements.

import (
	"sort"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// KnownParametersCap is the maximum number of (id, schemaVersion) pairs an Agent
// reports. Beyond the cap the set is truncated and the Engine conservatively
// fences every parameter that was not reported.
const KnownParametersCap = 1024

// KnownParameter is one contract the Agent can resolve.
type KnownParameter struct {
	ID            string `json:"id"`
	SchemaVersion int    `json:"schemaVersion"`
}

// KnownParameters is the Agent's resolvable parameter set as reported in
// ObservedState. Parameters is sorted by (id, schemaVersion) with duplicates
// removed; Truncated reports that the set hit KnownParametersCap and therefore
// is incomplete (the Engine fences every unreported parameter).
type KnownParameters struct {
	Parameters []KnownParameter `json:"parameters"`
	Truncated  bool             `json:"truncated,omitempty"`
}

// NormalizeKnownParameters sorts, de-duplicates and caps a known set. It is the
// single constructor for wire output, so two Agents with the same catalog emit
// the same bytes.
func NormalizeKnownParameters(params []KnownParameter) KnownParameters {
	out := make([]KnownParameter, 0, len(params))
	for _, param := range params {
		if param.ID == "" || param.SchemaVersion <= 0 {
			continue
		}
		out = append(out, param)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].SchemaVersion < out[j].SchemaVersion
	})
	deduped := out[:0]
	for _, param := range out {
		if n := len(deduped); n > 0 && deduped[n-1] == param {
			continue
		}
		deduped = append(deduped, param)
	}
	truncated := false
	if len(deduped) > KnownParametersCap {
		deduped = deduped[:KnownParametersCap]
		truncated = true
	}
	return KnownParameters{Parameters: deduped, Truncated: truncated}
}

// KnownParametersFromCatalog builds the Agent's v1 known set from a catalog
// document (the embedded floor). The whole vocabulary is included, not only
// observed parameters: the Agent's matcher must resolve every dim.
func KnownParametersFromCatalog(catalog *paramcatalog.Catalog) KnownParameters {
	if catalog == nil {
		return KnownParameters{}
	}
	params := make([]KnownParameter, 0, len(catalog.Parameters))
	for _, p := range catalog.Parameters {
		params = append(params, KnownParameter{ID: p.ID, SchemaVersion: p.SchemaVersion})
	}
	return NormalizeKnownParameters(params)
}

// Normalize canonicalizes an unmarshalled set in place (the Engine normalizes a
// host-reported set before it is exposed for diagnosis).
func (k *KnownParameters) Normalize() {
	if k == nil {
		return
	}
	normalized := NormalizeKnownParameters(k.Parameters)
	*k = normalized
}

// Has reports whether the set contains the exact (id, schemaVersion) contract.
// A nil set knows nothing, so every parameter is fenced (fail closed). The
// lookup is a linear scan because the set is capped at 1024 entries and the
// resolver asks only for the parameters a host actually needs.
func (k *KnownParameters) Has(id string, schemaVersion int) bool {
	if k == nil {
		return false
	}
	for _, param := range k.Parameters {
		if param.ID == id && param.SchemaVersion == schemaVersion {
			return true
		}
	}
	return false
}

// Count returns the number of reported pairs.
func (k *KnownParameters) Count() int {
	if k == nil {
		return 0
	}
	return len(k.Parameters)
}
