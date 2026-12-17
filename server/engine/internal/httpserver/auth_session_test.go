package httpserver

import (
	"testing"
	"time"
)

func TestSanitizeNext(t *testing.T) {
	cases := map[string]string{
		"":            "/",
		"/publish":    "/publish",
		"/ops?x=1":    "/ops?x=1",
		"//evil":      "/",
		"https://x":   "/",
		`/a\b`:        "/",
		" /settings ": "/settings",
	}
	for in, want := range cases {
		if got := sanitizeNext(in); got != want {
			t.Fatalf("sanitizeNext(%q)=%q want %q", in, got, want)
		}
	}
}

func TestOIDCStateSignVerify(t *testing.T) {
	s := &Server{TicketSecret: []byte("01234567890123456789012345678901")}
	p := oidcStatePayload{
		State: "state-1", Nonce: "nonce-1", Verifier: "verifier-1",
		Next: "/publish", RedirectURL: "http://localhost:8081/api/rm/v1/auth/callback",
		Exp: time.Now().Add(time.Minute).Unix(),
	}
	signed, err := s.signOIDCState(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.verifyOIDCState(signed)
	if err != nil || got.State != p.State || got.Nonce != p.Nonce || got.Next != p.Next {
		t.Fatalf("verify: %+v err=%v", got, err)
	}
	if _, err := s.verifyOIDCState(signed + "x"); err == nil {
		t.Fatal("tampered state must fail")
	}
	p.Exp = time.Now().Add(-time.Minute).Unix()
	expired, err := s.signOIDCState(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.verifyOIDCState(expired); err == nil {
		t.Fatal("expired state must fail")
	}
}
