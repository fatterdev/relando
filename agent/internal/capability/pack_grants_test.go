package capability

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
)

func packGrantProfile(t *testing.T) *Profile {
	t.Helper()
	rootA := t.TempDir()
	rootB := t.TempDir()
	if err := os.WriteFile(filepath.Join(rootA, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootB, "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Profile{
		Grant:   []string{"fs_read", "store_exec"},
		FS:      FSConfig{Roots: map[string]string{"a": rootA, "b": rootB}},
		Stores:  map[string]StorePolicy{"a-db": {Driver: "sqlite", DSNSecret: "aDsn"}, "b-db": {Driver: "sqlite", DSNSecret: "bDsn"}},
		Secrets: []string{"aDsn", "bDsn"},
		Packs: map[string]PackPolicy{
			"ext.a.pack": {Grant: []string{"fs_read", "store_exec"}, FSRoots: []string{"a"}, Stores: []string{"a-db"}, Secrets: []string{"aDsn"}},
			"ext.b.pack": {Grant: []string{"fs_read", "store_exec"}, FSRoots: []string{"b"}, Stores: []string{"b-db"}, Secrets: []string{"bDsn"}},
		},
	}
}

func TestGrantsForPackScopesCapabilities(t *testing.T) {
	profile := &Profile{
		Grant: []string{"fs_read", "store_exec"},
		Packs: map[string]PackPolicy{
			"ext.a.pack": {Grant: []string{"fs_read"}},
		},
	}
	if !profile.GrantsForPack("ext.a.pack", packmanifest.CapFSRead) {
		t.Fatal("pack A should receive fs_read")
	}
	if profile.GrantsForPack("ext.a.pack", packmanifest.CapStoreExec) {
		t.Fatal("pack A must not receive a host capability it did not declare")
	}
	if profile.GrantsForPack("ext.b.pack", packmanifest.CapFSRead) {
		t.Fatal("unlisted pack must be denied entirely")
	}
	if !profile.Grants(packmanifest.CapStoreExec) {
		t.Fatal("host-wide grant must remain available to native host operations")
	}
}

func TestBrokerPerPackFSAndStoreScope(t *testing.T) {
	profile := packGrantProfile(t)
	a := NewBroker(BrokerOptions{
		Profile: profile,
		Entry:   Entry{PackRef: "ext.a.pack@1", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead, packmanifest.CapStoreExec}},
		Logf:    func(string, ...any) {},
	})
	b := NewBroker(BrokerOptions{
		Profile: profile,
		Entry:   Entry{PackRef: "ext.b.pack@1", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead, packmanifest.CapStoreExec}},
		Logf:    func(string, ...any) {},
	})

	if data, err := a.FSRead("a", "a.txt"); err != nil || string(data) != "a" {
		t.Fatalf("pack A read its root: %q, %v", data, err)
	}
	if _, err := a.FSRead("b", "b.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("pack A must not read pack B's root, got %v", err)
	}
	if data, err := b.FSRead("b", "b.txt"); err != nil || string(data) != "b" {
		t.Fatalf("pack B read its root: %q, %v", data, err)
	}
	if _, err := b.FSRead("a", "a.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("pack B must not read pack A's root, got %v", err)
	}

	if _, ok := a.storePolicies()["a-db"]; !ok {
		t.Fatal("pack A should see its store profile")
	}
	if _, ok := a.storePolicies()["b-db"]; ok {
		t.Fatal("pack A must not see pack B's store profile")
	}
	if _, ok := b.storePolicies()["b-db"]; !ok {
		t.Fatal("pack B should see its store profile")
	}
	if _, ok := b.storePolicies()["a-db"]; ok {
		t.Fatal("pack B must not see pack A's store profile")
	}
}

func TestBrokerPerPackNetworkPolicyNarrows(t *testing.T) {
	profile := &Profile{
		Grant: []string{"net_http", "net_tcp"},
		Net: NetConfig{
			HTTP: HTTPPolicy{Allow: []HTTPAllow{{Host: "api.example.com", Ports: []int{443}, Schemes: []string{"https"}, Methods: []string{"GET"}}}},
			TCP:  TCPPolicy{Allow: []TCPAllow{{Host: "device.local", Port: 9000, TLS: true}}},
		},
		Packs: map[string]PackPolicy{
			"ext.a.pack": {
				Grant: []string{"net_http"},
				Net:   PackNetConfig{HTTP: []HTTPAllow{{Host: "api.example.com", Ports: []int{443}, Schemes: []string{"https"}, Methods: []string{"GET"}}}},
			},
		},
	}
	a := NewBroker(BrokerOptions{Profile: profile, Entry: Entry{PackRef: "ext.a.pack@1", Capabilities: []packmanifest.Capability{packmanifest.CapNetHTTP}}, Logf: func(string, ...any) {}})
	if got := a.httpPolicy(); len(got.Allow) != 1 || got.Allow[0].Host != "api.example.com" {
		t.Fatalf("pack A http policy = %+v", got)
	}
	if got := a.tcpPolicy(); len(got.Allow) != 0 {
		t.Fatalf("pack A must not inherit host TCP allowlist: %+v", got)
	}
	b := NewBroker(BrokerOptions{Profile: profile, Entry: Entry{PackRef: "ext.b.pack@1", Capabilities: []packmanifest.Capability{packmanifest.CapNetHTTP}}, Logf: func(string, ...any) {}})
	if got := b.httpPolicy(); len(got.Allow) != 0 {
		t.Fatalf("unlisted pack B must have no HTTP destinations: %+v", got)
	}
}

func TestBrokerLegacyProfileRemainsHostWide(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	profile := &Profile{
		Grant: []string{"fs_read"},
		FS:    FSConfig{Roots: map[string]string{"app": root}},
	}
	b := NewBroker(BrokerOptions{
		Profile: profile,
		Entry:   Entry{PackRef: "ext.a.pack@1", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}},
		Logf:    func(string, ...any) {},
	})
	if _, err := b.FSRead("app", "file.txt"); err != nil {
		t.Fatalf("legacy host-wide profile should still grant fs_read: %v", err)
	}
}

func TestProfileRejectsPerPackEscalation(t *testing.T) {
	root := t.TempDir()
	base := map[string]any{
		"grant":   []string{"fs_read", "store_exec"},
		"fs":      map[string]any{"roots": map[string]string{"app": root}},
		"secrets": []string{"dbDsn"},
		"stores": map[string]any{
			"appdb": map[string]any{"driver": "sqlite", "dsnSecret": "dbDsn"},
		},
	}
	cases := []struct {
		name string
		pack map[string]any
		want string
	}{
		{
			name: "grant not in host",
			pack: map[string]any{"grant": []string{"tool_run"}},
			want: "not granted at host level",
		},
		{
			name: "unknown fs root",
			pack: map[string]any{"grant": []string{"fs_read"}, "fsRoots": []string{"other"}},
			want: "fs root",
		},
		{
			name: "unknown store",
			pack: map[string]any{"grant": []string{"store_exec"}, "stores": []string{"other"}},
			want: "store",
		},
		{
			name: "unknown secret",
			pack: map[string]any{"grant": []string{"store_exec"}, "secrets": []string{"other"}},
			want: "secret",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := cloneDoc(base)
			doc["packs"] = map[string]any{"ext.a.pack": tc.pack}
			raw := mustJSON(t, doc)
			_, err := LoadProfile(raw)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q validation error, got %v", tc.want, err)
			}
		})
	}
}

func TestProfileRejectsPerPackNetworkEscalation(t *testing.T) {
	doc := map[string]any{
		"grant": []string{"net_http", "net_tcp"},
		"net": map[string]any{
			"http": map[string]any{
				"allow": []any{map[string]any{"host": "api.example.com", "ports": []int{443}, "schemes": []string{"https"}, "methods": []string{"GET"}}},
			},
			"tcp": map[string]any{
				"allow": []any{map[string]any{"host": "device.local", "port": 9000, "tls": true}},
			},
		},
		"packs": map[string]any{
			"ext.a.pack": map[string]any{
				"grant": []string{"net_http", "net_tcp"},
				"net": map[string]any{
					"http": []any{map[string]any{"host": "evil.example.com", "ports": []int{443}, "schemes": []string{"https"}, "methods": []string{"GET"}}},
					"tcp":  []any{map[string]any{"host": "evil.local", "port": 9000, "tls": true}},
				},
			},
		},
	}
	raw := mustJSON(t, doc)
	if _, err := LoadProfile(raw); err == nil || !strings.Contains(err.Error(), "exceeds the host allowlist") {
		t.Fatalf("expected network escalation rejection, got %v", err)
	}
}

func cloneDoc(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func mustJSON(t *testing.T, doc any) string {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
