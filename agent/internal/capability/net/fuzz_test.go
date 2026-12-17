package net

import (
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// FuzzHTTPCheckTarget drives URL parsing and exact allowlist matching for
// net_http. Malformed or unlisted targets must be denied; a successful check
// must always agree with the allowlist entry it matched.
func FuzzHTTPCheckTarget(f *testing.F) {
	seeds := []struct {
		url    string
		method string
	}{
		{"https://example.com/v1/x", "GET"},
		{"http://example.com/", "GET"},
		{"https://example.com:443/", "get"},
		{"https://user:pass@example.com/", "GET"},
		{"http://169.254.169.254/latest/meta-data/", "GET"},
		{"https://example.com:99999/", "GET"},
		{"not a url", "GET"},
		{"", ""},
		{"https://example.com/", "CONNECT"},
		{"https://example.com/", "TRACE"},
		{"//example.com/path", "GET"},
		{"https://[::1]/", "GET"},
	}
	for _, seed := range seeds {
		f.Add(seed.url, seed.method)
	}

	allow := capability.HTTPPolicy{Allow: []capability.HTTPAllow{{
		Host:    "example.com",
		Ports:   []int{443},
		Schemes: []string{"https"},
		Methods: []string{"GET"},
	}}}

	f.Fuzz(func(t *testing.T, rawURL, method string) {
		u, err := url.Parse(strings.TrimSpace(rawURL))
		if err != nil {
			return
		}
		// Default deny: an empty allowlist can never produce a target.
		if _, err := httpCheckTarget(capability.HTTPPolicy{}, method, u); err == nil {
			t.Fatalf("empty allowlist accepted %q %q", method, rawURL)
		}
		// A successful allowlist check must return the exact matching target.
		target, err := httpCheckTarget(allow, method, u)
		if err != nil {
			return
		}
		if target == nil {
			t.Fatal("nil target without error")
		}
		if target.Host != "example.com" || target.Port != 443 || target.Method != "GET" || target.URL.Scheme != "https" {
			t.Fatalf("allowlisted target = %+v", target)
		}
	})
}

// FuzzTCPValidateDialTarget drives raw TCP host/port validation. Malformed
// targets must be rejected before any allowlist match or dial.
func FuzzTCPValidateDialTarget(f *testing.F) {
	seeds := []struct {
		host string
		port int
	}{
		{"device.local", 9000},
		{"127.0.0.1", 1},
		{"::1", 65535},
		{"[::1]", 80},
		{"example.com:80", 80},
		{"bad host", 80},
		{"", 0},
		{"host/with/slash", 80},
		{"host?query", 80},
		{"host@user", 80},
		{"127.0.0.1", -1},
		{"127.0.0.1", 65536},
		{strings.Repeat("a", 256), 80},
	}
	for _, seed := range seeds {
		f.Add(seed.host, seed.port)
	}

	f.Fuzz(func(t *testing.T, host string, port int) {
		err := tcpValidateDialTarget(host, port)
		// The empty default-deny policy never allowlists anything.
		if tcpAllowlistMatch(capability.TCPPolicy{}, host, port, false) {
			t.Fatalf("empty tcp allowlist accepted %q:%d", host, port)
		}
		if err != nil {
			return
		}
		if port < 1 || port > 65535 {
			t.Fatalf("accepted out-of-range port %d", port)
		}
		if host == "" || len(host) > 255 {
			t.Fatalf("accepted invalid host length %d", len(host))
		}
		if strings.ContainsAny(host, " \t\r\n\x00/?#@[]") || strings.Contains(host, "://") {
			t.Fatalf("accepted forbidden host characters %q", host)
		}
		if strings.Contains(host, ":") {
			if _, err := netip.ParseAddr(host); err != nil {
				t.Fatalf("accepted non-IP host with colon %q", host)
			}
		}
	})
}
