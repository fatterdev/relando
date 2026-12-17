package matcher

import (
	"bytes"
	"encoding/json"
)

// Collision is a publish-time ambiguity between two catalog entries (P2 / Phase 4.1.2).
type Collision struct {
	EntryID string
	OtherID string
	Reason  string
}

// DetectPublishCollisions checks candidate against existing enabled catalog rows.
// Blocks equal (whenDoc, requiresDoc, priority) in the same family (ambiguous matcher candidates).
// Also blocks requires that reference unknown entry IDs (missing deps).
func DetectPublishCollisions(candidate Entry, existing []Entry) []Collision {
	var out []Collision
	candWhen, _ := json.Marshal(candidate.When)
	candReq, _ := json.Marshal(candidate.Requires)

	known := map[string]struct{}{candidate.ID: {}}
	for _, e := range existing {
		known[e.ID] = struct{}{}
	}
	// Only positive entryApplied dependencies must reference a known entry.
	// `not entryApplied eq unknown` is a negative constraint and must not block;
	// `not entryApplied neq unknown` is positive and must block.
	for _, id := range EntryDependencies(candidate.Requires) {
		if _, ok := known[id]; !ok {
			out = append(out, Collision{
				EntryID: candidate.ID,
				OtherID: id,
				Reason:  "requires entryApplied references unknown entryId",
			})
		}
	}

	for _, e := range existing {
		if e.ID == candidate.ID {
			continue
		}
		if e.Family != candidate.Family {
			continue
		}
		if e.Priority != candidate.Priority {
			continue
		}
		ew, _ := json.Marshal(e.When)
		er, _ := json.Marshal(e.Requires)
		if bytes.Equal(compactJSON(candWhen), compactJSON(ew)) &&
			bytes.Equal(compactJSON(candReq), compactJSON(er)) {
			out = append(out, Collision{
				EntryID: candidate.ID,
				OtherID: e.ID,
				Reason:  "same family/priority/when/requires as existing entry (ambiguous candidates)",
			})
		}
	}
	return out
}

func compactJSON(b []byte) []byte {
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		return b
	}
	return buf.Bytes()
}
