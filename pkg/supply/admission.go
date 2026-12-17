package supply

import (
	"fmt"
	"strconv"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// Parameter admission states (C5 §1.3). The projection carries the state of one
// (id, schemaVersion) contract. They are distinct from paramcatalog lifecycles:
// `admitted` is the governance decision that a contract may be used, while
// `active` is the document lifecycle that the matcher follows.
const (
	ParameterStateProposed   = "proposed"
	ParameterStateInReview   = "in_review"
	ParameterStateAdmitted   = "admitted"
	ParameterStateDeprecated = "deprecated"
	ParameterStateRetired    = "retired"
	ParameterStateRejected   = "rejected"
	ParameterStateWithdrawn  = "withdrawn"
)

// Provider edge admission states (C5 §1.3). Every provider edge starts
// `proposed`; only an `admitted` edge is selectable, and a `revoked` edge is a
// fail-closed security action.
const (
	ProviderStateProposed = "proposed"
	ProviderStateAdmitted = "admitted"
	ProviderStateRevoked  = "revoked"
)

// ParameterAdmission is the admission state of one contract. ReplacedBy is the
// replacement schemaVersion recorded by the admission transition (0 when none),
// so a publish pre-scan can name the replacement without a second read.
type ParameterAdmission struct {
	ID            string
	SchemaVersion int
	State         string
	ReplacedBy    int
}

// AdmissionView is the read-only admission projection the resolver needs in
// addition to the catalog (C5 M4 decision 10). A retired or not-admitted
// version is absent from the active document, so only the projection can tell
// "retired" apart from "never existed".
//
// A nil view (or a contract absent from the view) means "no projection": the
// resolver keeps its pre-M4 parameter-missing/catalog behavior and never
// invents an admission reason. The view is read-only and safe for concurrent
// resolution (the Engine shares it through the fleet snapshot); the resolver
// does not mutate it.
type AdmissionView struct {
	Parameters []ParameterAdmission
	// Retired holds id@v keys (AdmissionKey). It is the authoritative retired
	// set because a retired contract is omitted from the document and may not
	// have a Parameters row in the projection.
	Retired map[string]struct{}
}

// AdmissionKey names one contract in an admission projection.
func AdmissionKey(id string, schemaVersion int) string {
	return id + "@" + strconv.Itoa(schemaVersion)
}

// ProviderAdmissionKey names one provider edge in an admission projection. The
// schemaVersion is the contract version the pack edge pins, so a proposed edge
// for a deprecated or retired version is a distinct key from the active one.
func ProviderAdmissionKey(id string, schemaVersion int, packID string, rev int) string {
	return AdmissionKey(id, schemaVersion) + "@" + packID + "@" + strconv.Itoa(rev)
}

// Parameter returns the projected admission row of one contract. A contract
// absent from the projection is not found.
func (v *AdmissionView) Parameter(id string, schemaVersion int) (ParameterAdmission, bool) {
	if v == nil {
		return ParameterAdmission{}, false
	}
	for _, admission := range v.Parameters {
		if admission.ID == id && admission.SchemaVersion == schemaVersion {
			return admission, true
		}
	}
	return ParameterAdmission{}, false
}

// State returns the projected admission state of one contract. A contract
// absent from the projection is not found.
func (v *AdmissionView) State(id string, schemaVersion int) (string, bool) {
	admission, ok := v.Parameter(id, schemaVersion)
	if !ok {
		return "", false
	}
	return admission.State, true
}

// IsRetired reports whether the projection marks the exact contract retired.
func (v *AdmissionView) IsRetired(id string, schemaVersion int) bool {
	if v == nil {
		return false
	}
	if _, ok := v.Retired[AdmissionKey(id, schemaVersion)]; ok {
		return true
	}
	state, ok := v.State(id, schemaVersion)
	return ok && state == ParameterStateRetired
}

// admissionBlock applies the admission projection before the catalog lookup.
// It returns the precise reason only for a contract the projection knows about;
// an absent contract is left to the catalog (parameter-missing), so a host
// resolved without a projection keeps the pre-M4 behavior.
//
// Deprecation is a versioned-edge gate (C5 §1.4): a bare predicate dim resolves
// to the active version and is not blocked, while a versioned executor edge
// fails closed unless a lock pins the exact (id, schemaVersion), because the
// lock is the compatibility mechanism.
func admissionBlock(view *AdmissionView, catalog *paramcatalog.Catalog, lock *ReleaseSupplyLock, req ParameterRequirement, schemaVersion int, versionedEdge bool) (IneligibleReason, bool) {
	if view == nil || schemaVersion <= 0 {
		return IneligibleReason{}, false
	}
	if view.IsRetired(req.ID, schemaVersion) {
		return IneligibleReason{Code: ReasonParameterRetired, ParameterID: req.ID, Detail: "contract retired (fail-closed)"}, true
	}
	state, ok := view.State(req.ID, schemaVersion)
	if !ok {
		return IneligibleReason{}, false
	}
	switch state {
	case ParameterStateRetired:
		return IneligibleReason{Code: ReasonParameterRetired, ParameterID: req.ID, Detail: "contract retired (fail-closed)"}, true
	case ParameterStateProposed, ParameterStateInReview, ParameterStateRejected, ParameterStateWithdrawn:
		return IneligibleReason{
			Code: ReasonParameterNotAdmitted, ParameterID: req.ID,
			Detail: fmt.Sprintf("contract state %s is not admitted (fail-closed)", state),
		}, true
	case ParameterStateDeprecated:
		if !versionedEdge || lockPinsParameter(lock, req.ID, schemaVersion) {
			return IneligibleReason{}, false
		}
		detail := "contract deprecated (fail-closed for a new plan)"
		if catalog != nil {
			if p, ok := catalog.LookupVersion(req.ID, schemaVersion); ok && p.ReplacedBy > 0 {
				detail = fmt.Sprintf("contract deprecated; replacedBy schemaVersion %d", p.ReplacedBy)
			}
		}
		return IneligibleReason{Code: ReasonParameterDeprecated, ParameterID: req.ID, Detail: detail}, true
	}
	// admitted (or a state this build does not know): the catalog decides.
	return IneligibleReason{}, false
}

// lockPinsParameter reports whether the persisted release lock pins the exact
// contract. Only the lock's parameter set is consulted: that is the contract
// statement the resolver produced, while executor requires/produces entries are
// edges.
func lockPinsParameter(lock *ReleaseSupplyLock, id string, schemaVersion int) bool {
	if lock == nil {
		return false
	}
	for _, p := range lock.Parameters {
		if p.ID == id && p.SchemaVersion == schemaVersion {
			return true
		}
	}
	return false
}
