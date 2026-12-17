// Package admission is the pure control-plane admission model for C5: the
// closed parameter and provider state machines, the owner gate, the catalog
// document projection, and the retirement impact digest.
//
// The package has no database, HTTP, or trust-store dependency; the Engine
// wires it into the store and the API. Admission decides which contracts may be
// resolved; execution stays gated by the plan and supply-lock digests (P14).
// Admission rows hold no key material: the trust decision is always
// pkg/packsig against the existing pack trust store (C5-D3).
package admission

import (
	"errors"
	"fmt"
)

// Parameter admission states. The set is closed: a contract moves proposed →
// in_review → admitted → deprecated → retired, with in_review → proposed on
// request_changes and the terminal rejected/withdrawn branches.
const (
	ParameterProposed   = "proposed"
	ParameterInReview   = "in_review"
	ParameterAdmitted   = "admitted"
	ParameterDeprecated = "deprecated"
	ParameterRetired    = "retired"
	ParameterRejected   = "rejected"
	ParameterWithdrawn  = "withdrawn"
)

// Provider admission states. A provider edge moves proposed → admitted →
// revoked; revoked is terminal and breaks every lock that pins the edge.
const (
	ProviderProposed = "proposed"
	ProviderAdmitted = "admitted"
	ProviderRevoked  = "revoked"
)

// State kinds accepted by ValidateState.
const (
	StateKindParameter = "parameter"
	StateKindProvider  = "provider"
)

// ErrUnknownState reports a state outside the closed set of its kind.
var ErrUnknownState = errors.New("unknown admission state")

// parameterTransitions is the closed parameter transition table and the only
// source of truth for allowed moves. Every state is present, so a terminal
// state is explicit as an empty target set and an unknown state fails closed.
var parameterTransitions = map[string]map[string]struct{}{
	ParameterProposed: {
		ParameterInReview:  {},
		ParameterRejected:  {},
		ParameterWithdrawn: {},
	},
	ParameterInReview: {
		ParameterProposed:  {},
		ParameterAdmitted:  {},
		ParameterRejected:  {},
		ParameterWithdrawn: {},
	},
	ParameterAdmitted: {
		ParameterDeprecated: {},
		ParameterRetired:    {},
	},
	ParameterDeprecated: {
		ParameterRetired: {},
	},
	ParameterRejected:  {},
	ParameterWithdrawn: {},
	ParameterRetired:   {},
}

// providerTransitions is the closed provider-edge transition table. Revocation
// is allowed at any time (a security action); revoked is terminal.
var providerTransitions = map[string]map[string]struct{}{
	ProviderProposed: {
		ProviderAdmitted: {},
		ProviderRevoked:  {},
	},
	ProviderAdmitted: {
		ProviderRevoked: {},
	},
	ProviderRevoked: {},
}

// CanTransitionParameter reports whether a parameter contract may move from
// one state to another. A no-op, an unknown state, or a transition out of a
// terminal state is false (fail closed).
func CanTransitionParameter(from, to string) bool {
	return canTransition(parameterTransitions, from, to)
}

// CanTransitionProvider reports whether a provider edge may move from one state
// to another. A no-op, an unknown state, or a transition out of revoked is
// false (fail closed).
func CanTransitionProvider(from, to string) bool {
	return canTransition(providerTransitions, from, to)
}

func canTransition(table map[string]map[string]struct{}, from, to string) bool {
	targets, ok := table[from]
	if !ok {
		return false
	}
	_, ok = targets[to]
	return ok
}

// parameterStateOrder is the closed parameter state set in lifecycle order. It
// is the enumeration the metrics and the Portal iterate; the transition table
// stays the authority on what may move.
var parameterStateOrder = []string{
	ParameterProposed,
	ParameterInReview,
	ParameterAdmitted,
	ParameterDeprecated,
	ParameterRetired,
	ParameterRejected,
	ParameterWithdrawn,
}

// ParameterStates returns the closed parameter state set in lifecycle order. The
// returned slice is a copy: callers may not mutate the table.
func ParameterStates() []string {
	return append([]string(nil), parameterStateOrder...)
}

// ValidateState validates state against the closed set of the given kind
// (StateKindParameter or StateKindProvider).
func ValidateState(kind, state string) error {
	var table map[string]map[string]struct{}
	switch kind {
	case StateKindParameter:
		table = parameterTransitions
	case StateKindProvider:
		table = providerTransitions
	default:
		return fmt.Errorf("%w: unknown state kind %q", ErrUnknownState, kind)
	}
	if _, ok := table[state]; !ok {
		return fmt.Errorf("%w: %q is not a %s state", ErrUnknownState, state, kind)
	}
	return nil
}

// TerminalParameterState reports whether state is a terminal parameter state:
// rejected, withdrawn, or retired. An unknown state is not terminal; callers
// validate the state first.
func TerminalParameterState(state string) bool {
	switch state {
	case ParameterRejected, ParameterWithdrawn, ParameterRetired:
		return true
	default:
		return false
	}
}

// TerminalProviderState reports whether state is a terminal provider state:
// revoked. An unknown state is not terminal; callers validate the state first.
func TerminalProviderState(state string) bool {
	return state == ProviderRevoked
}

// actionTargets maps the transition action names used by the API to their
// target state. The map covers both machines: admit is shared, revoke is the
// provider counterpart. Callers validate the action with the matching
// transition function (CanTransitionParameter or CanTransitionProvider), so an
// action that is valid for one machine is still rejected for the other.
var actionTargets = map[string]string{
	"review":          ParameterInReview,
	"admit":           ParameterAdmitted,
	"reject":          ParameterRejected,
	"withdraw":        ParameterWithdrawn,
	"deprecate":       ParameterDeprecated,
	"retire":          ParameterRetired,
	"request_changes": ParameterProposed,
	"revoke":          ProviderRevoked,
}

// ActionTarget resolves a transition action name (review, admit, reject,
// withdraw, deprecate, retire, request_changes, revoke) to its target state.
// An unknown action returns false (fail closed).
func ActionTarget(action string) (string, bool) {
	target, ok := actionTargets[action]
	return target, ok
}
