package admission

import (
	"errors"
	"testing"
)

func TestOwnerSyntax(t *testing.T) {
	valid := []string{
		"user:alice",
		"user:a",
		"user:0alice",
		"user:a.b_c-d",
		"seat:catalog-owner",
		"seat:platform.owner_1",
	}
	for _, owner := range valid {
		authz, err := Authorize(Actor{Subject: "alice", Admin: true}, owner, nil)
		if err != nil {
			t.Errorf("owner %q: unexpected error: %v", owner, err)
			continue
		}
		if !authz.Allowed {
			t.Errorf("owner %q: admin was denied", owner)
		}
		if authz.Seat != owner {
			t.Errorf("owner %q: Seat = %q, want the owner subject", owner, authz.Seat)
		}
	}
	invalid := []string{
		"alice",
		"role:catalog-owner",
		"user:",
		"seat:",
		"user:Alice",
		"user:-alice",
		"user:.alice",
		"user:alice bob",
		"user:alice ",
		" user:alice",
		"USER:alice",
		"user:alice@example.com",
	}
	for _, owner := range invalid {
		if _, err := Authorize(Actor{Subject: "alice", Admin: true}, owner, nil); !errors.Is(err, ErrOwnerInvalid) {
			t.Errorf("owner %q: error = %v, want ErrOwnerInvalid", owner, err)
		}
	}
	for _, owner := range []string{"", "   ", "\t"} {
		if _, err := Authorize(Actor{Subject: "alice", Admin: true}, owner, nil); !errors.Is(err, ErrOwnerRequired) {
			t.Errorf("owner %q: error = %v, want ErrOwnerRequired", owner, err)
		}
	}
}

func TestAuthorize(t *testing.T) {
	cases := []struct {
		name       string
		actor      Actor
		owner      string
		configured []string
		allowed    bool
		override   bool
		reason     string
	}{
		{
			name: "admin overrides a seat", actor: Actor{Subject: "ops", Admin: true},
			owner: "seat:catalog-owner", allowed: true, override: true, reason: ReasonAdminOverride,
		},
		{
			name: "admin overrides an unconfigured seat", actor: Actor{Subject: "ops", Admin: true},
			owner: "seat:catalog-owner", configured: []string{"alice"},
			allowed: true, override: true, reason: ReasonAdminOverride,
		},
		{
			name: "admin overrides a user owner", actor: Actor{Subject: "ops", Admin: true},
			owner: "user:alice", allowed: true, override: true, reason: ReasonAdminOverride,
		},
		{
			name: "user owner matches", actor: Actor{Subject: "alice"},
			owner: "user:alice", allowed: true, reason: ReasonOwnerMatch,
		},
		{
			name: "user owner mismatch", actor: Actor{Subject: "bob"},
			owner: "user:alice", reason: ReasonOwnerRequired,
		},
		{
			name: "user owner is case-sensitive", actor: Actor{Subject: "Alice"},
			owner: "user:alice", reason: ReasonOwnerRequired,
		},
		{
			name: "empty subject cannot own a user contract", actor: Actor{},
			owner: "user:alice", reason: ReasonOwnerRequired,
		},
		{
			name: "seat member", actor: Actor{Subject: "alice"},
			owner: "seat:catalog-owner", configured: []string{"alice"},
			allowed: true, reason: ReasonSeatMatch,
		},
		{
			name: "seat member among several", actor: Actor{Subject: "alice"},
			owner: "seat:catalog-owner", configured: []string{"bob", "alice", "carol"},
			allowed: true, reason: ReasonSeatMatch,
		},
		{
			name: "seat entries are trimmed", actor: Actor{Subject: "alice"},
			owner: "seat:catalog-owner", configured: []string{" alice ", "", "   "},
			allowed: true, reason: ReasonSeatMatch,
		},
		{
			name: "seat matching is case-sensitive", actor: Actor{Subject: "alice"},
			owner: "seat:catalog-owner", configured: []string{"Alice"},
			reason: ReasonOwnerRequired,
		},
		{
			name: "nil seat config leaves only admin", actor: Actor{Subject: "alice"},
			owner: "seat:catalog-owner", reason: ReasonOwnerRequired,
		},
		{
			name: "empty seat config leaves only admin", actor: Actor{Subject: "alice"},
			owner: "seat:catalog-owner", configured: []string{},
			reason: ReasonOwnerRequired,
		},
		{
			name: "blank seat config leaves only admin", actor: Actor{Subject: "alice"},
			owner: "seat:catalog-owner", configured: []string{"", "  "},
			reason: ReasonOwnerRequired,
		},
		{
			name: "empty subject cannot satisfy a seat", actor: Actor{},
			owner: "seat:catalog-owner", configured: []string{"", "   "},
			reason: ReasonOwnerRequired,
		},
		{
			name: "other seats fail closed until C5b", actor: Actor{Subject: "alice"},
			owner: "seat:platform-owner", configured: []string{"alice"},
			reason: ReasonSeatUnsupported,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			authz, err := Authorize(tc.actor, tc.owner, tc.configured)
			if err != nil {
				t.Fatalf("Authorize: %v", err)
			}
			if authz.Allowed != tc.allowed {
				t.Errorf("Allowed = %v, want %v", authz.Allowed, tc.allowed)
			}
			if authz.Override != tc.override {
				t.Errorf("Override = %v, want %v", authz.Override, tc.override)
			}
			if authz.Reason != tc.reason {
				t.Errorf("Reason = %q, want %q", authz.Reason, tc.reason)
			}
			if authz.Seat != tc.owner {
				t.Errorf("Seat = %q, want %q", authz.Seat, tc.owner)
			}
			if authz.Override && !authz.Allowed {
				t.Error("Override is set on a denied decision")
			}
		})
	}
}

func TestAuthorizeInvalidOwnerReturnsZeroDecision(t *testing.T) {
	for _, owner := range []string{"", "alice", "role:catalog-owner"} {
		authz, err := Authorize(Actor{Subject: "alice", Admin: true}, owner, []string{"alice"})
		if err == nil {
			t.Fatalf("owner %q: expected an error", owner)
		}
		if authz.Allowed || authz.Override || authz.Seat != "" || authz.Reason != "" {
			t.Errorf("owner %q: decision = %+v, want the zero value", owner, authz)
		}
	}
}
