package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

// impactDigestDomain separates the admission impact digest from other SHA-256
// uses.
const impactDigestDomain = "relando-admission-impact-v1\n"

// Impact is the computed reference set for a contract: active catalog entries,
// open releases, and hosts whose effective supply lock pins the contract.
type Impact struct {
	Entries  []string `json:"entries"`
	Releases []string `json:"releases"`
	Hosts    []string `json:"hosts"`
}

// Normalize sorts and deduplicates each list in place and replaces every nil
// list with an empty slice, so the JSON form is [] and never null. It is safe
// to call on a zero Impact.
func (i *Impact) Normalize() {
	if i == nil {
		return
	}
	*i = i.normalizedCopy()
}

// Digest returns the hex SHA-256 of "relando-admission-impact-v1\n" + the
// compact canonical JSON of the normalized impact. Order and duplicates never
// change the digest; an empty impact has a stable digest. The receiver is not
// modified. There is no "sha256:" prefix: the value is exactly 64 hex
// characters.
func (i Impact) Digest() string {
	canonical, err := json.Marshal(i.normalizedCopy())
	if err != nil {
		// The fields are []string: marshal cannot fail. Keep the signature
		// total and fail closed on an empty digest.
		return ""
	}
	sum := sha256.Sum256(append([]byte(impactDigestDomain), canonical...))
	return hex.EncodeToString(sum[:])
}

// Empty reports whether the impact references nothing.
func (i Impact) Empty() bool {
	return len(i.Entries) == 0 && len(i.Releases) == 0 && len(i.Hosts) == 0
}

// normalizedCopy returns a normalized copy without touching the receiver's
// slices.
func (i Impact) normalizedCopy() Impact {
	return Impact{
		Entries:  normalizeIDs(i.Entries),
		Releases: normalizeIDs(i.Releases),
		Hosts:    normalizeIDs(i.Hosts),
	}
}

// normalizeIDs copies, sorts, and deduplicates one id list. An empty input
// becomes an empty (non-nil) slice.
func normalizeIDs(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	if len(out) < 2 {
		return out
	}
	w := 1
	for r := 1; r < len(out); r++ {
		if out[r] != out[w-1] {
			out[w] = out[r]
			w++
		}
	}
	return out[:w]
}
