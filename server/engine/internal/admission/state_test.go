package admission

import (
	"errors"
	"testing"
)

// parameterEdges is the expected transition table written independently of the
// implementation: the memo's closed parameter state machine.
var parameterEdges = map[[2]string]bool{
	{ParameterProposed, ParameterInReview}:  true,
	{ParameterProposed, ParameterRejected}:  true,
	{ParameterProposed, ParameterWithdrawn}: true,

	{ParameterInReview, ParameterProposed}:  true,
	{ParameterInReview, ParameterAdmitted}:  true,
	{ParameterInReview, ParameterRejected}:  true,
	{ParameterInReview, ParameterWithdrawn}: true,

	{ParameterAdmitted, ParameterDeprecated}: true,
	{ParameterAdmitted, ParameterRetired}:    true,

	{ParameterDeprecated, ParameterRetired}: true,
}

// providerEdges is the expected provider transition table.
var providerEdges = map[[2]string]bool{
	{ProviderProposed, ProviderAdmitted}: true,
	{ProviderProposed, ProviderRevoked}:  true,
	{ProviderAdmitted, ProviderRevoked}:  true,
}

// parameterStates is the closed parameter set, written independently of the
// implementation so the pair test covers every state.
var parameterStates = []string{
	ParameterProposed,
	ParameterInReview,
	ParameterAdmitted,
	ParameterDeprecated,
	ParameterRetired,
	ParameterRejected,
	ParameterWithdrawn,
}

// providerStates is the closed provider set, written independently of the
// implementation.
var providerStates = []string{
	ProviderProposed,
	ProviderAdmitted,
	ProviderRevoked,
}

func TestCanTransitionParameter(t *testing.T) {
	if len(parameterStates) != 7 {
		t.Fatalf("parameter state set has %d entries, want 7", len(parameterStates))
	}
	seen := make(map[string]bool, len(parameterStates))
	for _, state := range parameterStates {
		if seen[state] {
			t.Fatalf("duplicate parameter state %q", state)
		}
		seen[state] = true
	}
	for _, from := range parameterStates {
		for _, to := range parameterStates {
			want := parameterEdges[[2]string{from, to}]
			if got := CanTransitionParameter(from, to); got != want {
				t.Errorf("CanTransitionParameter(%q, %q) = %v, want %v", from, to, got, want)
			}
		}
	}
	for edge := range parameterEdges {
		if !seen[edge[0]] || !seen[edge[1]] {
			t.Errorf("allowed edge %q -> %q references an unknown state", edge[0], edge[1])
		}
	}
}

func TestCanTransitionProvider(t *testing.T) {
	if len(providerStates) != 3 {
		t.Fatalf("provider state set has %d entries, want 3", len(providerStates))
	}
	for _, from := range providerStates {
		for _, to := range providerStates {
			want := providerEdges[[2]string{from, to}]
			if got := CanTransitionProvider(from, to); got != want {
				t.Errorf("CanTransitionProvider(%q, %q) = %v, want %v", from, to, got, want)
			}
		}
	}
	for edge := range providerEdges {
		if !containsState(providerStates, edge[0]) || !containsState(providerStates, edge[1]) {
			t.Errorf("allowed edge %q -> %q references an unknown state", edge[0], edge[1])
		}
	}
}

func TestTerminalStatesCannotMove(t *testing.T) {
	for _, from := range parameterStates {
		if !TerminalParameterState(from) {
			continue
		}
		for _, to := range parameterStates {
			if CanTransitionParameter(from, to) {
				t.Errorf("terminal parameter state %q moved to %q", from, to)
			}
		}
	}
	for _, from := range providerStates {
		if !TerminalProviderState(from) {
			continue
		}
		for _, to := range providerStates {
			if CanTransitionProvider(from, to) {
				t.Errorf("terminal provider state %q moved to %q", from, to)
			}
		}
	}
}

func TestTerminalStateSets(t *testing.T) {
	terminalParameters := map[string]bool{
		ParameterRejected:  true,
		ParameterWithdrawn: true,
		ParameterRetired:   true,
	}
	for _, state := range parameterStates {
		if got, want := TerminalParameterState(state), terminalParameters[state]; got != want {
			t.Errorf("TerminalParameterState(%q) = %v, want %v", state, got, want)
		}
	}
	for _, state := range providerStates {
		if got, want := TerminalProviderState(state), state == ProviderRevoked; got != want {
			t.Errorf("TerminalProviderState(%q) = %v, want %v", state, got, want)
		}
	}
	for _, unknown := range []string{"", "bogus", "Admitted", "retired "} {
		if TerminalParameterState(unknown) {
			t.Errorf("TerminalParameterState(%q) = true for an unknown state", unknown)
		}
		if TerminalProviderState(unknown) {
			t.Errorf("TerminalProviderState(%q) = true for an unknown state", unknown)
		}
	}
}

func TestUnknownStatesAndNoOps(t *testing.T) {
	unknowns := []string{"", "bogus", "Admitted", "in-review", "in_review ", "rejected "}
	for _, unknown := range unknowns {
		if CanTransitionParameter(unknown, ParameterAdmitted) {
			t.Errorf("unknown from state %q was accepted", unknown)
		}
		if CanTransitionParameter(ParameterProposed, unknown) {
			t.Errorf("unknown to state %q was accepted", unknown)
		}
		if CanTransitionParameter(unknown, unknown) {
			t.Errorf("unknown state %q transitioned to itself", unknown)
		}
		if CanTransitionProvider(unknown, ProviderAdmitted) {
			t.Errorf("unknown provider from state %q was accepted", unknown)
		}
		if CanTransitionProvider(ProviderProposed, unknown) {
			t.Errorf("unknown provider to state %q was accepted", unknown)
		}
	}
	// No-op transitions are not transitions.
	for _, state := range parameterStates {
		if CanTransitionParameter(state, state) {
			t.Errorf("parameter no-op %q -> %q was accepted", state, state)
		}
	}
	for _, state := range providerStates {
		if CanTransitionProvider(state, state) {
			t.Errorf("provider no-op %q -> %q was accepted", state, state)
		}
	}
	// The two machines are disjoint apart from the shared state names.
	if CanTransitionParameter(ParameterAdmitted, ProviderRevoked) {
		t.Error("parameter admitted -> revoked was accepted")
	}
	if CanTransitionProvider(ProviderAdmitted, ParameterRetired) {
		t.Error("provider admitted -> retired was accepted")
	}
}

func TestValidateState(t *testing.T) {
	for _, state := range parameterStates {
		if err := ValidateState(StateKindParameter, state); err != nil {
			t.Errorf("ValidateState(parameter, %q): %v", state, err)
		}
	}
	for _, state := range providerStates {
		if err := ValidateState(StateKindProvider, state); err != nil {
			t.Errorf("ValidateState(provider, %q): %v", state, err)
		}
	}
	// Cross-kind states are not valid.
	for _, state := range providerStates {
		if state == ParameterProposed || state == ParameterAdmitted {
			continue // shared names are valid in both sets
		}
		if err := ValidateState(StateKindParameter, state); !errors.Is(err, ErrUnknownState) {
			t.Errorf("ValidateState(parameter, %q) = %v, want ErrUnknownState", state, err)
		}
	}
	for _, state := range parameterStates {
		if state == ProviderProposed || state == ProviderAdmitted {
			continue
		}
		if err := ValidateState(StateKindProvider, state); !errors.Is(err, ErrUnknownState) {
			t.Errorf("ValidateState(provider, %q) = %v, want ErrUnknownState", state, err)
		}
	}
	for _, state := range []string{"", "bogus", "Admitted", "retired "} {
		if err := ValidateState(StateKindParameter, state); !errors.Is(err, ErrUnknownState) {
			t.Errorf("ValidateState(parameter, %q) = %v, want ErrUnknownState", state, err)
		}
	}
	for _, kind := range []string{"", "contract", "Parameter", "provider "} {
		if err := ValidateState(kind, ParameterProposed); !errors.Is(err, ErrUnknownState) {
			t.Errorf("ValidateState(%q, proposed) = %v, want ErrUnknownState", kind, err)
		}
	}
}

func TestActionTarget(t *testing.T) {
	want := map[string]string{
		"review":          ParameterInReview,
		"admit":           ParameterAdmitted,
		"reject":          ParameterRejected,
		"withdraw":        ParameterWithdrawn,
		"deprecate":       ParameterDeprecated,
		"retire":          ParameterRetired,
		"request_changes": ParameterProposed,
		"revoke":          ProviderRevoked,
	}
	for action, target := range want {
		got, ok := ActionTarget(action)
		if !ok || got != target {
			t.Errorf("ActionTarget(%q) = (%q, %v), want (%q, true)", action, got, ok, target)
		}
	}
	for _, unknown := range []string{"", "approve", "Review", "admit ", "request-changes", "retired"} {
		if got, ok := ActionTarget(unknown); ok {
			t.Errorf("ActionTarget(%q) = (%q, true), want (_, false)", unknown, got)
		}
	}
	// Every action target must be reachable from at least one state of its
	// machine, and the parameter actions must not be reachable on the provider
	// machine.
	parameterFroms := map[string][]string{
		"review":          {ParameterProposed},
		"admit":           {ParameterInReview},
		"reject":          {ParameterProposed, ParameterInReview},
		"withdraw":        {ParameterProposed, ParameterInReview},
		"deprecate":       {ParameterAdmitted},
		"retire":          {ParameterAdmitted, ParameterDeprecated},
		"request_changes": {ParameterInReview},
	}
	for action, froms := range parameterFroms {
		target, ok := ActionTarget(action)
		if !ok {
			t.Fatalf("ActionTarget(%q) not found", action)
		}
		reachable := false
		for _, from := range froms {
			if CanTransitionParameter(from, target) {
				reachable = true
			}
			if CanTransitionProvider(from, target) {
				t.Errorf("parameter action %q is accepted by the provider machine from %q", action, from)
			}
		}
		if !reachable {
			t.Errorf("parameter action %q target %q is not reachable from %v", action, target, froms)
		}
	}
	revoke, ok := ActionTarget("revoke")
	if !ok {
		t.Fatal(`ActionTarget("revoke") not found`)
	}
	if !CanTransitionProvider(ProviderProposed, revoke) || !CanTransitionProvider(ProviderAdmitted, revoke) {
		t.Error("revoke target is not reachable on the provider machine")
	}
	for _, from := range parameterStates {
		if CanTransitionParameter(from, revoke) {
			t.Errorf("provider action revoke is accepted by the parameter machine from %q", from)
		}
	}
}

func containsState(states []string, state string) bool {
	for _, candidate := range states {
		if candidate == state {
			return true
		}
	}
	return false
}
