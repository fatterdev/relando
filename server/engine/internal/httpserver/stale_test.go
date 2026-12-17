package httpserver

import (
	"testing"
	"time"
)

func TestDurFromEnv(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", 48 * time.Hour},
		{"3600", time.Hour},
		{"0", 48 * time.Hour},
		{"-5", 48 * time.Hour},
		{"abc", 48 * time.Hour},
	}
	for _, c := range cases {
		t.Setenv("ENGINE_STALE_AFTER_S", c.raw)
		if got := durFromEnv("ENGINE_STALE_AFTER_S", 48*time.Hour); got != c.want {
			t.Fatalf("ENGINE_STALE_AFTER_S=%q: got %v want %v", c.raw, got, c.want)
		}
	}
	t.Setenv("ENGINE_JOB_STUCK_AFTER_S", "900")
	if got := durFromEnv("ENGINE_JOB_STUCK_AFTER_S", 7*24*time.Hour); got != 15*time.Minute {
		t.Fatalf("ENGINE_JOB_STUCK_AFTER_S=900: got %v want 15m", got)
	}
}

func TestStaleRowFields(t *testing.T) {
	s := &Server{StaleAfter: 48 * time.Hour}

	if at, stale, secs := s.staleRowFields(nil); at != "" || stale || secs != 0 {
		t.Fatalf("nil lastSeen: at=%q stale=%v secs=%d", at, stale, secs)
	}

	fresh := time.Now().Add(-1 * time.Hour)
	at, stale, secs := s.staleRowFields(&fresh)
	if at == "" || stale || secs != 0 {
		t.Fatalf("fresh: at=%q stale=%v secs=%d", at, stale, secs)
	}

	old := time.Now().Add(-30 * 24 * time.Hour)
	at, stale, secs = s.staleRowFields(&old)
	if at == "" || !stale || secs < int64(29*24*3600) {
		t.Fatalf("old: at=%q stale=%v secs=%d", at, stale, secs)
	}

	disabled := &Server{StaleAfter: 0}
	if at, stale, secs := disabled.staleRowFields(&old); at == "" || stale || secs != 0 {
		t.Fatalf("threshold disabled: at=%q stale=%v secs=%d", at, stale, secs)
	}
}

func TestJobAgeFields(t *testing.T) {
	s := &Server{JobStuckAfter: 7 * 24 * time.Hour}

	if secs, stuck := s.jobAgeFields(nil); secs != 0 || stuck {
		t.Fatalf("no jobs: secs=%d stuck=%v", secs, stuck)
	}

	fresh := []map[string]any{
		{"state": "queued", "updatedAt": time.Now().Add(-2 * time.Hour)},
		{"state": "installing", "updatedAt": time.Now().Add(-1 * time.Hour)},
	}
	secs, stuck := s.jobAgeFields(fresh)
	if stuck || secs < int64(1*3600) || secs > int64(3*3600) {
		t.Fatalf("fresh jobs: secs=%d stuck=%v", secs, stuck)
	}

	mixed := []map[string]any{
		{"state": "queued", "updatedAt": time.Now().Add(-30 * 24 * time.Hour)},
		{"state": "queued", "updatedAt": time.Now().Add(-1 * time.Hour)},
	}
	secs, stuck = s.jobAgeFields(mixed)
	if !stuck || secs < int64(29*24*3600) {
		t.Fatalf("mixed jobs: secs=%d stuck=%v", secs, stuck)
	}

	disabled := &Server{JobStuckAfter: 0}
	if _, stuck := disabled.jobAgeFields(mixed); stuck {
		t.Fatalf("threshold disabled: stuck=%v", stuck)
	}

	noTimestamp := []map[string]any{{"state": "queued"}}
	if secs, stuck := s.jobAgeFields(noTimestamp); secs != 0 || stuck {
		t.Fatalf("missing timestamp: secs=%d stuck=%v", secs, stuck)
	}
}
