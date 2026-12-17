package supply

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// Collection states (D11). The collection phase is the read-only state between
// evaluation and execution: the plan first decides which data it needs, then
// becomes executable once the observations arrive.
const (
	CollectionCollecting = "collecting"
	CollectionReady      = "ready"
)

// Collection requirement reasons.
const (
	CollectionReasonMissing = "missing"
	CollectionReasonStale   = "stale"
	CollectionReasonError   = "error"
)

// CollectionRequirement is one missing/stale/error input that blocks at least
// one entry. Blocks lists the collecting entries that would become executable
// once the observation is fresh.
type CollectionRequirement struct {
	ID          string `json:"id"`
	ParameterID string `json:"parameterId"`
	EndpointID  string `json:"endpointId,omitempty"`
	ProviderRef string `json:"providerRef"`
	Reason      string `json:"reason"`
	// Detail is a capped, operator-facing explanation (for example the probe
	// error code or the stale age). It is display-only: the digest hashes the
	// requirement identity/provider/reason/blocks, never the detail, so a
	// relative-age tick cannot look like a transition.
	Detail string   `json:"detail,omitempty"`
	Blocks []string `json:"blocks,omitempty"`
}

// CollectionEntry is one entry blocked solely by collection requirements.
type CollectionEntry struct {
	EntryID      string   `json:"entryId"`
	Status       string   `json:"status"`
	Requirements []string `json:"requirements"`
}

// CollectionState is the per-host collection projection. The digest is
// informational/audit only: executable gating remains planDigest +
// supplyLockDigest (P14 unchanged), because collection is read-only and needs
// no confirmation. The digest identifies the requirement set
// (identity/provider/reason/blocks); requirement details and the vocabulary
// version are excluded.
type CollectionState struct {
	State        string                  `json:"state"`
	Digest       string                  `json:"digest"`
	Requirements []CollectionRequirement `json:"requirements"`
	Entries      []CollectionEntry       `json:"entries"`
}

// CollectionDetail normalizes an operator-facing requirement detail: collapse
// whitespace and cap the length so an error message cannot flood the Portal or
// the digest surface.
func CollectionDetail(detail string) string {
	detail = strings.Join(strings.Fields(detail), " ")
	if len(detail) > 512 {
		detail = detail[:512] + "..."
	}
	return detail
}

// RequirementID names one requirement deterministically.
func RequirementID(parameterID, endpointID string) string {
	if endpointID == "" {
		return parameterID
	}
	return parameterID + "@" + endpointID
}

// Normalize deduplicates and sorts the projection, then computes the state and
// digest. Identical requirement sets produce identical digests (T6).
func (c *CollectionState) Normalize(hostID, vocabularyVersion string) {
	if c == nil {
		return
	}
	byID := make(map[string]*CollectionRequirement, len(c.Requirements))
	for _, requirement := range c.Requirements {
		if requirement.ID == "" {
			requirement.ID = RequirementID(requirement.ParameterID, requirement.EndpointID)
		}
		if prev, ok := byID[requirement.ID]; ok {
			prev.Blocks = append(prev.Blocks, requirement.Blocks...)
			if reasonRank(requirement.Reason) > reasonRank(prev.Reason) {
				prev.Reason = requirement.Reason
				prev.Detail = requirement.Detail
			} else if prev.Detail == "" {
				prev.Detail = requirement.Detail
			}
			continue
		}
		copied := requirement
		copied.Blocks = append([]string(nil), requirement.Blocks...)
		byID[requirement.ID] = &copied
	}
	requirements := make([]CollectionRequirement, 0, len(byID))
	for _, requirement := range byID {
		requirement.Blocks = sortedUnique(requirement.Blocks)
		requirements = append(requirements, *requirement)
	}
	sort.Slice(requirements, func(i, j int) bool {
		a, b := requirements[i], requirements[j]
		if a.ParameterID != b.ParameterID {
			return a.ParameterID < b.ParameterID
		}
		if a.EndpointID != b.EndpointID {
			return a.EndpointID < b.EndpointID
		}
		return a.ProviderRef < b.ProviderRef
	})
	c.Requirements = requirements
	for i := range c.Entries {
		c.Entries[i].Status = CollectionCollecting
		c.Entries[i].Requirements = sortedUnique(c.Entries[i].Requirements)
	}
	sort.Slice(c.Entries, func(i, j int) bool { return c.Entries[i].EntryID < c.Entries[j].EntryID })
	if c.Requirements == nil {
		c.Requirements = []CollectionRequirement{}
	}
	if c.Entries == nil {
		c.Entries = []CollectionEntry{}
	}
	if len(c.Requirements) == 0 {
		c.State = CollectionReady
	} else {
		c.State = CollectionCollecting
	}
	c.Digest = c.ComputeDigest(hostID, vocabularyVersion)
}

// collectionDigestRequirement is the identity-bearing part of a requirement.
// Detail is display-only (it carries the relative age of a stale read), so it
// is excluded: identical identity/provider/reason/blocks must produce an
// identical digest.
type collectionDigestRequirement struct {
	ID          string   `json:"id"`
	ParameterID string   `json:"parameterId"`
	EndpointID  string   `json:"endpointId,omitempty"`
	ProviderRef string   `json:"providerRef"`
	Reason      string   `json:"reason"`
	Blocks      []string `json:"blocks,omitempty"`
}

// ComputeDigest hashes the canonical collection document. Requirements must be
// normalized first. The requirement detail is display-only and excluded, and so
// is the vocabulary version: an Engine vocabulary/build bump does not change
// the host's collection state and must not look like a transition. The
// vocabularyVersion parameter is kept for call-site compatibility.
func (c CollectionState) ComputeDigest(hostID, vocabularyVersion string) string {
	requirements := make([]collectionDigestRequirement, 0, len(c.Requirements))
	for _, requirement := range c.Requirements {
		requirements = append(requirements, collectionDigestRequirement{
			ID:          requirement.ID,
			ParameterID: requirement.ParameterID,
			EndpointID:  requirement.EndpointID,
			ProviderRef: requirement.ProviderRef,
			Reason:      requirement.Reason,
			Blocks:      requirement.Blocks,
		})
	}
	doc := struct {
		HostID       string                        `json:"hostId"`
		Requirements []collectionDigestRequirement `json:"requirements"`
	}{HostID: hostID, Requirements: requirements}
	raw, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte("relando-collection-v1\n"), raw...))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// collectionReason maps an effective observation status to a collection
// requirement reason. Only missing/stale/error are collectable; an unknown
// probe result cannot be turned into a fresh value by re-reading the same
// provider without operator action.
func collectionReason(status string) (string, bool) {
	switch status {
	case EffectiveMissing:
		return CollectionReasonMissing, true
	case EffectiveStale:
		return CollectionReasonStale, true
	case EffectiveError:
		return CollectionReasonError, true
	default:
		return "", false
	}
}

func isProbeReason(code string) bool {
	switch code {
	case ReasonProbeRequired, ReasonProbeStale, ReasonProbeError, ReasonProbeUnknown:
		return true
	default:
		return false
	}
}

func reasonRank(reason string) int {
	switch reason {
	case CollectionReasonError:
		return 3
	case CollectionReasonStale:
		return 2
	case CollectionReasonMissing:
		return 1
	default:
		return 0
	}
}

func sortedUnique(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, item := range in {
		if item == "" {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}
