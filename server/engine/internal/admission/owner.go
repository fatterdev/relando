package admission

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Owner kinds. An owner is an authorization subject, never free text.
const (
	OwnerKindUser = "user"
	OwnerKindSeat = "seat"
)

// CatalogOwnerSeat is the only seat v1 resolves: ENGINE_CATALOG_OWNERS is the
// subject list for it. Any other seat name fails closed until C5b resolves
// seats from the IdP.
const CatalogOwnerSeat = "catalog-owner"

// ownerPattern is the owner subject syntax: user:<subject> or seat:<name>.
var ownerPattern = regexp.MustCompile(`^(user|seat):[a-z0-9][a-z0-9._-]*$`)

var (
	// ErrOwnerRequired reports a contract with no owner. An owner is always
	// required, even for an admin.
	ErrOwnerRequired = errors.New("owner required")
	// ErrOwnerInvalid reports an owner outside the user:<subject> /
	// seat:<name> syntax (owner-invalid, fail closed).
	ErrOwnerInvalid = errors.New("owner invalid")
)

// Authorization reasons recorded with the audit decision.
const (
	ReasonAdminOverride   = "admin-override"
	ReasonOwnerMatch      = "owner-match"
	ReasonSeatMatch       = "seat-match"
	ReasonOwnerRequired   = "owner-required"
	ReasonSeatUnsupported = "seat-unsupported"
)

// Actor is the authenticated caller of an admission transition. Subject is
// auth.Identity.Subject, never a request body field; Admin is the effective
// admin role. A machine identity is not special here: the HTTP layer denies
// machine identities the admission routes.
type Actor struct {
	Subject string
	Admin   bool
}

// Authorization is one owner-gate decision.
//
// Seat is the owner subject the decision was made against: the full
// "seat:<name>" or "user:<subject>" string stored on the contract. Override is
// true when an admin overrode the owner gate; the audit records override: true
// together with Seat and the actor. Reason is one of the Reason* constants.
type Authorization struct {
	Allowed  bool
	Override bool
	Seat     string
	Reason   string
}

// Authorize evaluates the owner gate for one admission transition.
//
// owner is the contract owner: user:<subject> or seat:<name>. An empty owner
// fails with ErrOwnerRequired and malformed syntax with ErrOwnerInvalid; the
// stored owner is validated even for an admin (fail closed). configuredOwners
// is the ENGINE_CATALOG_OWNERS subject list for the catalog-owner seat; entries
// are trimmed, empty entries are ignored, and matching is case-sensitive.
//
// admin overrides every gate and is reported as Override. A user:<subject>
// owner matches only that exact subject. seat:catalog-owner matches any
// configured subject; an empty list leaves only admin able to admit. Any other
// seat is denied (ReasonSeatUnsupported) until C5b.
func Authorize(actor Actor, owner string, configuredOwners []string) (Authorization, error) {
	kind, name, err := parseOwner(owner)
	if err != nil {
		return Authorization{}, err
	}
	authz := Authorization{Seat: owner}
	if actor.Admin {
		authz.Allowed = true
		authz.Override = true
		authz.Reason = ReasonAdminOverride
		return authz, nil
	}
	switch kind {
	case OwnerKindUser:
		if actor.Subject == name {
			authz.Allowed = true
			authz.Reason = ReasonOwnerMatch
			return authz, nil
		}
		authz.Reason = ReasonOwnerRequired
		return authz, nil
	case OwnerKindSeat:
		if name != CatalogOwnerSeat {
			authz.Reason = ReasonSeatUnsupported
			return authz, nil
		}
		if seatHasSubject(configuredOwners, actor.Subject) {
			authz.Allowed = true
			authz.Reason = ReasonSeatMatch
			return authz, nil
		}
		authz.Reason = ReasonOwnerRequired
		return authz, nil
	default:
		// parseOwner already rejected this; keep the gate fail-closed.
		authz.Reason = ReasonOwnerRequired
		return authz, nil
	}
}

// ValidateOwner checks that owner is a well-formed authorization subject
// (user:<subject> or seat:<name>). A proposal records the owner before any
// transition exists, so the syntax is validated at proposal time: an
// unparseable owner would otherwise make the row unadmittable and its stored
// contract inconsistent with the gate (fail closed).
func ValidateOwner(owner string) error {
	_, _, err := parseOwner(owner)
	return err
}

// parseOwner validates the owner syntax and splits it into kind and name.
func parseOwner(owner string) (kind, name string, err error) {
	if strings.TrimSpace(owner) == "" {
		return "", "", fmt.Errorf("%w: contract has no owner", ErrOwnerRequired)
	}
	if !ownerPattern.MatchString(owner) {
		return "", "", fmt.Errorf("%w: %q must be user:<subject> or seat:<name>", ErrOwnerInvalid, owner)
	}
	kind, name, _ = strings.Cut(owner, ":")
	return kind, name, nil
}

// seatHasSubject reports whether subject is configured for the catalog-owner
// seat. A blank subject never matches, so an identity with no subject cannot
// satisfy a seat.
func seatHasSubject(configuredOwners []string, subject string) bool {
	if subject == "" {
		return false
	}
	for _, candidate := range configuredOwners {
		if strings.TrimSpace(candidate) == subject {
			return true
		}
	}
	return false
}
