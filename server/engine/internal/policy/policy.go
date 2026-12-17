// Package policy evaluates Release policyDoc fields (canary / wave fleet cap).
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// Policy bounds and defaults (O4). They are exported so the pacer and the HTTP
// layer share one definition.
const (
	DefaultRetryBackoffSeconds = 900
	DefaultMaxAttempts         = 5
	MaxStartsPerWindow         = 100000
	MaxCooldownSeconds         = 86400
	MaxRetryBackoffSeconds     = 86400
	MaxAttemptsLimit           = 20
)

// ReleasePolicy is the release policyDoc subset evaluated by the Engine.
//
// Pre-O4 documents that omit the pacing fields keep working: absent
// canaryPercent is 100, absent retryBackoffSeconds is 900, absent maxAttempts
// is 5, and the other pacing fields default to 0 (unlimited/none).
type ReleasePolicy struct {
	CanaryPercent int `json:"canaryPercent"` // 1–100 (absent = 100%)
	FleetCap      int `json:"fleetCap"`      // 0 = unlimited; >0 = wave blast-radius cap

	// MaxStartsPerDay caps first starts per UTC reporting day. 0 = unlimited;
	// 1–100000. Retries do not consume this budget.
	MaxStartsPerDay int `json:"maxStartsPerDay"`
	// MaxStartsPerHour caps first starts in the trailing 60 minutes (not a
	// clock hour). 0 = unlimited; 1–100000. Retries do not consume it.
	MaxStartsPerHour int `json:"maxStartsPerHour"`
	// CooldownSeconds is validated and exposed for operators. V1 admission has
	// no separate cooldown stage: retries are governed by RetryBackoffSeconds
	// and MaxAttempts (spec §7.2). A later stage can consume it without a
	// schema change.
	CooldownSeconds int `json:"cooldownSeconds"` // 0–86400
	// RetryBackoffSeconds is the fixed delay after a failed attempt. Default
	// 900; 0 = immediate. Exponential backoff would need a new policy field and
	// is deliberately not inferred from this one.
	RetryBackoffSeconds int `json:"retryBackoffSeconds"`
	// MaxAttempts is the failed-attempt budget before retry-exhausted.
	// Default 5; 1–20.
	MaxAttempts int `json:"maxAttempts"`
}

// ValidateReleasePolicy strictly validates policyDoc JSON on create/patch.
// Absent fields take the documented defaults; a present value must be in range.
// A present JSON null or a non-integer is an error (fail closed), not a
// silent default. Unknown fields are ignored for forward compatibility.
func ValidateReleasePolicy(raw json.RawMessage) (ReleasePolicy, error) {
	p := ReleasePolicy{
		CanaryPercent:       100,
		RetryBackoffSeconds: DefaultRetryBackoffSeconds,
		MaxAttempts:         DefaultMaxAttempts,
	}
	if isAbsentJSON(raw) {
		return p, nil
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return p, fmt.Errorf("policyDoc: %w", err)
	}
	if v, ok, err := policyInt(rawMap, "canaryPercent"); err != nil {
		return p, err
	} else if ok {
		if v < 1 || v > 100 {
			return p, fmt.Errorf("policyDoc.canaryPercent must be between 1 and 100 (got %d)", v)
		}
		p.CanaryPercent = v
	}
	if v, ok, err := policyInt(rawMap, "fleetCap"); err != nil {
		return p, err
	} else if ok {
		if v < 0 {
			return p, fmt.Errorf("policyDoc.fleetCap must be >= 0 (got %d)", v)
		}
		p.FleetCap = v
	}
	if v, ok, err := policyInt(rawMap, "maxStartsPerDay"); err != nil {
		return p, err
	} else if ok {
		if v < 0 || v > MaxStartsPerWindow {
			return p, fmt.Errorf("policyDoc.maxStartsPerDay must be 0 (unlimited) or between 1 and %d (got %d)", MaxStartsPerWindow, v)
		}
		p.MaxStartsPerDay = v
	}
	if v, ok, err := policyInt(rawMap, "maxStartsPerHour"); err != nil {
		return p, err
	} else if ok {
		if v < 0 || v > MaxStartsPerWindow {
			return p, fmt.Errorf("policyDoc.maxStartsPerHour must be 0 (unlimited) or between 1 and %d (got %d)", MaxStartsPerWindow, v)
		}
		p.MaxStartsPerHour = v
	}
	if v, ok, err := policyInt(rawMap, "cooldownSeconds"); err != nil {
		return p, err
	} else if ok {
		if v < 0 || v > MaxCooldownSeconds {
			return p, fmt.Errorf("policyDoc.cooldownSeconds must be between 0 and %d (got %d)", MaxCooldownSeconds, v)
		}
		p.CooldownSeconds = v
	}
	if v, ok, err := policyInt(rawMap, "retryBackoffSeconds"); err != nil {
		return p, err
	} else if ok {
		if v < 0 || v > MaxRetryBackoffSeconds {
			return p, fmt.Errorf("policyDoc.retryBackoffSeconds must be between 0 and %d (got %d)", MaxRetryBackoffSeconds, v)
		}
		p.RetryBackoffSeconds = v
	}
	if v, ok, err := policyInt(rawMap, "maxAttempts"); err != nil {
		return p, err
	} else if ok {
		if v < 1 || v > MaxAttemptsLimit {
			return p, fmt.Errorf("policyDoc.maxAttempts must be between 1 and %d (got %d)", MaxAttemptsLimit, v)
		}
		p.MaxAttempts = v
	}
	return p, nil
}

// isAbsentJSON reports an empty or JSON-null document. Whitespace is ignored so
// a pretty-printed "null" is still the absent-document default.
func isAbsentJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))
}

// policyInt reads one optional integer field. A present null is an error: it is
// not the same as omitting the field, and silently mapping it to a default
// (unlimited, immediate, or the maximum attempt budget) would fail open.
func policyInt(rawMap map[string]json.RawMessage, name string) (int, bool, error) {
	raw, ok := rawMap[name]
	if !ok {
		return 0, false, nil
	}
	if isAbsentJSON(raw) {
		return 0, false, fmt.Errorf("policyDoc.%s must be an integer (got null)", name)
	}
	var v int
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, false, fmt.Errorf("policyDoc.%s: %w", name, err)
	}
	return v, true, nil
}

// ParseReleasePolicy reads stored policyDoc JSON; empty/null → defaults
// (backward compatible with pre-O4 documents).
func ParseReleasePolicy(raw json.RawMessage) (ReleasePolicy, error) {
	return ValidateReleasePolicy(raw)
}

// HostInCanary returns whether hostID is selected for this release's canary percent.
// Stable hash of releaseID|hostID so membership does not churn when canaryPercent increases.
func HostInCanary(releaseID, hostID string, canaryPercent int) bool {
	if canaryPercent >= 100 {
		return true
	}
	if canaryPercent <= 0 {
		return false
	}
	sum := sha256.Sum256([]byte(releaseID + "|" + hostID))
	bucket := binary.BigEndian.Uint32(sum[:4]) % 100
	return int(bucket) < canaryPercent
}

// FilterCampaignForHost applies canary: if host is outside canary, campaign entry IDs are empty
// (when_required packages stay pulled only via requires; always-offer entries still match in matcher).
func FilterCampaignForHost(releaseID, hostID string, pol ReleasePolicy, campaign []string) []string {
	if HostInCanary(releaseID, hostID, pol.CanaryPercent) {
		return campaign
	}
	return nil
}

// OrderHostsForRelease deterministically orders hostIDs by sha256(releaseID + "|" + hostID)
// so a wave fleetCap distributes evenly instead of biasing alphabetically toward "a*" hostnames,
// and raising fleetCap monotonically expands the existing wave without reshuffling admitted hosts.
func OrderHostsForRelease(releaseID string, hostIDs []string) []string {
	type keyed struct {
		id  string
		key string
	}
	items := make([]keyed, len(hostIDs))
	for i, h := range hostIDs {
		sum := sha256.Sum256([]byte(releaseID + "|" + h))
		items[i] = keyed{id: h, key: hex.EncodeToString(sum[:])}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].key != items[j].key {
			return items[i].key < items[j].key
		}
		return items[i].id < items[j].id
	})
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.id
	}
	return out
}

// ApplyFleetCap keeps at most fleetCap host IDs from the given deterministic ordering.
// Returns the allowed set as a map for O(1) lookup. cap<=0 means unlimited.
func ApplyFleetCap(orderedHostIDs []string, fleetCap int) map[string]struct{} {
	out := map[string]struct{}{}
	if fleetCap <= 0 {
		for _, h := range orderedHostIDs {
			out[h] = struct{}{}
		}
		return out
	}
	n := fleetCap
	if n > len(orderedHostIDs) {
		n = len(orderedHostIDs)
	}
	for _, h := range orderedHostIDs[:n] {
		out[h] = struct{}{}
	}
	return out
}
