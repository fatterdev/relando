package capability

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/packmanifest"
)

func profileDoc(t *testing.T) map[string]any {
	t.Helper()
	root := t.TempDir()
	tool := filepath.Join(root, "psql.exe")
	return map[string]any{
		"grant": []string{
			"fs_read", "fs_write_scoped", "tool_run", "resolve_secret",
			"emit_evidence", "store_exec", "net_http",
		},
		"fs": map[string]any{
			"roots": map[string]string{"app": root, "staging": root},
		},
		"tools": map[string]any{
			"psql": map[string]any{
				"path":       tool,
				"fixedArgs":  []string{"-X"},
				"allowFlags": []string{"-f", "-c"},
				"pathArgs":   []string{"-f"},
				"timeout":    "5s",
			},
		},
		"secrets": []string{"dbCred"},
		"stores": map[string]any{
			"appdb": map[string]any{
				"driver":    "postgres",
				"dsnSecret": "dbDsn",
				"mode":      "read-only",
			},
		},
		"net": map[string]any{
			"http": map[string]any{
				"allow": []any{
					map[string]any{
						"host":    "api.example.com",
						"ports":   []int{443},
						"schemes": []string{"HTTPS"},
						"methods": []string{"get", "POST"},
					},
				},
			},
			"tcp": map[string]any{
				"allow": []any{
					map[string]any{"host": "device.local", "port": 9000, "tls": true},
				},
			},
		},
		"overrides": map[string]string{"store_publish": "ext.acme.dbmodel@3"},
	}
}

func profileJSON(t *testing.T, mutate func(map[string]any)) string {
	t.Helper()
	doc := profileDoc(t)
	if mutate != nil {
		mutate(doc)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestLoadProfileValid(t *testing.T) {
	profile, err := LoadProfile(profileJSON(t, nil))
	if err != nil {
		t.Fatalf("LoadProfile: %v", err)
	}
	if !profile.Grants(packmanifest.CapFSRead) || !profile.Grants(packmanifest.CapNetHTTP) {
		t.Fatalf("expected granted capabilities, got %v", profile.Grant)
	}
	if profile.Grants(packmanifest.CapNetTCP) {
		t.Fatal("net_tcp must not be granted")
	}
	if got := profile.Override("store_publish"); got != "ext.acme.dbmodel@3" {
		t.Fatalf("override = %q", got)
	}
	if got := profile.Override("sync_tree"); got != "" {
		t.Fatalf("unexpected override %q", got)
	}
	tool := profile.Tools["psql"]
	if tool.TimeoutDuration() != 5*time.Second {
		t.Fatalf("tool timeout = %v", tool.TimeoutDuration())
	}
	if tool.MaxOutputBytes != DefaultToolMaxOutputBytes {
		t.Fatalf("tool maxOutputBytes = %d", tool.MaxOutputBytes)
	}
	store := profile.Stores["appdb"]
	if store.TimeoutDuration() != DefaultStoreTimeout || store.MaxRows != DefaultStoreMaxRows || store.MaxBytes != DefaultStoreMaxBytes {
		t.Fatalf("store defaults not applied: %+v", store)
	}
	httpPolicy := profile.Net.HTTP
	if httpPolicy.MaxRequestBytes != DefaultHTTPMaxRequest || httpPolicy.MaxResponseBytes != DefaultHTTPMaxResponse {
		t.Fatalf("http defaults not applied: %+v", httpPolicy)
	}
	if httpPolicy.Allow[0].Schemes[0] != "https" || httpPolicy.Allow[0].Methods[0] != "GET" {
		t.Fatalf("http allow normalization failed: %+v", httpPolicy.Allow[0])
	}
	if profile.Net.TCP.MaxConns != DefaultTCPMaxConns || profile.Net.TCP.MaxBytes != DefaultTCPMaxBytes {
		t.Fatalf("tcp defaults not applied: %+v", profile.Net.TCP)
	}
}

func TestLoadProfileFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, []byte(profileJSON(t, nil)), 0o600); err != nil {
		t.Fatal(err)
	}
	profile, err := LoadProfile(path)
	if err != nil {
		t.Fatalf("LoadProfile(file): %v", err)
	}
	if !profile.Grants(packmanifest.CapToolRun) {
		t.Fatal("expected tool_run grant from file profile")
	}
}

func TestLoadProfileFromEnvUnsetIsDefaultDeny(t *testing.T) {
	t.Setenv(EnvHandlerProfile, "")
	profile, err := LoadProfileFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if profile == nil {
		t.Fatal("expected a non-nil default-deny profile")
	}
	for _, capability := range packmanifest.KnownCapabilities() {
		if profile.Grants(capability) {
			t.Fatalf("default profile granted %s", capability)
		}
	}
	if got := profile.EffectiveGrants(); len(got) != 0 {
		t.Fatalf("effective grants = %v", got)
	}
}

func TestLoadProfileValidationFailures(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]any)
		want   string
	}{
		{
			name: "unknown grant",
			mutate: func(doc map[string]any) {
				doc["grant"] = []string{"fs_read", "root_everything"}
			},
			want: "unknown grant",
		},
		{
			name: "duplicate grant",
			mutate: func(doc map[string]any) {
				doc["grant"] = []string{"fs_read", "fs_read"}
			},
			want: "duplicate grant",
		},
		{
			name: "unknown store driver",
			mutate: func(doc map[string]any) {
				doc["stores"] = map[string]any{"appdb": map[string]any{"driver": "oracle", "dsnSecret": "dbDsn"}}
			},
			want: "unsupported driver",
		},
		{
			name: "store missing dsn secret",
			mutate: func(doc map[string]any) {
				doc["stores"] = map[string]any{"appdb": map[string]any{"driver": "sqlite"}}
			},
			want: "dsnSecret required",
		},
		{
			name: "bad store mode",
			mutate: func(doc map[string]any) {
				doc["stores"] = map[string]any{"appdb": map[string]any{"driver": "sqlite", "dsnSecret": "dbDsn", "mode": "root"}}
			},
			want: "unsupported mode",
		},
		{
			name: "store maxConns above cap",
			mutate: func(doc map[string]any) {
				doc["stores"] = map[string]any{"appdb": map[string]any{
					"driver": "sqlite", "dsnSecret": "dbDsn", "maxConns": MaxStoreConns + 1,
				}}
			},
			want: "maxConns",
		},
		{
			name: "store negative maxConns",
			mutate: func(doc map[string]any) {
				doc["stores"] = map[string]any{"appdb": map[string]any{
					"driver": "sqlite", "dsnSecret": "dbDsn", "maxConns": -1,
				}}
			},
			want: "maxConns",
		},
		{
			name: "bad tool timeout",
			mutate: func(doc map[string]any) {
				doc["tools"] = map[string]any{"psql": map[string]any{"path": filepath.Join(t.TempDir(), "psql.exe"), "timeout": "soon"}}
			},
			want: "invalid duration",
		},
		{
			name: "relative tool path",
			mutate: func(doc map[string]any) {
				doc["tools"] = map[string]any{"psql": map[string]any{"path": "psql.exe"}}
			},
			want: "must be absolute",
		},
		{
			name: "path arg not allowlisted",
			mutate: func(doc map[string]any) {
				doc["tools"] = map[string]any{"psql": map[string]any{
					"path": filepath.Join(t.TempDir(), "psql.exe"), "allowFlags": []string{"-c"}, "pathArgs": []string{"-f"},
				}}
			},
			want: "not in allowFlags",
		},
		{
			name: "relative fs root",
			mutate: func(doc map[string]any) {
				doc["fs"] = map[string]any{"roots": map[string]string{"app": "relative/path"}}
			},
			want: "must be absolute",
		},
		{
			name: "unknown http scheme",
			mutate: func(doc map[string]any) {
				doc["net"] = map[string]any{"http": map[string]any{"allow": []any{
					map[string]any{"host": "api.example.com", "ports": []int{443}, "schemes": []string{"gopher"}, "methods": []string{"GET"}},
				}}}
			},
			want: "unsupported scheme",
		},
		{
			name: "http allow missing ports",
			mutate: func(doc map[string]any) {
				doc["net"] = map[string]any{"http": map[string]any{"allow": []any{
					map[string]any{"host": "api.example.com", "schemes": []string{"https"}, "methods": []string{"GET"}},
				}}}
			},
			want: "ports required",
		},
		{
			name: "tcp bad port",
			mutate: func(doc map[string]any) {
				doc["net"] = map[string]any{"tcp": map[string]any{"allow": []any{
					map[string]any{"host": "device.local", "port": 70000},
				}}}
			},
			want: "invalid port",
		},
		{
			name: "override native op",
			mutate: func(doc map[string]any) {
				doc["overrides"] = map[string]string{"log": "ext.acme.dbmodel@3"}
			},
			want: "not handler-backed",
		},
		{
			name: "override unknown op",
			mutate: func(doc map[string]any) {
				doc["overrides"] = map[string]string{"nope": "ext.acme.dbmodel@3"}
			},
			want: "unknown core op",
		},
		{
			name: "override bad pack ref",
			mutate: func(doc map[string]any) {
				doc["overrides"] = map[string]string{"store_publish": "acme@3"}
			},
			want: "must start with ext.",
		},
		{
			name: "unknown field",
			mutate: func(doc map[string]any) {
				doc["grantEverything"] = true
			},
			want: "unknown field",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadProfile(profileJSON(t, tc.mutate))
			if err == nil {
				t.Fatal("expected validation failure")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err, tc.want)
			}
		})
	}
}

func TestLoadProfileTrailingJSONFails(t *testing.T) {
	raw := profileJSON(t, nil) + "\n{}"
	if _, err := LoadProfile(raw); err == nil || !strings.Contains(err.Error(), "trailing") {
		t.Fatalf("expected trailing JSON failure, got %v", err)
	}
}

func TestProfileNilSafe(t *testing.T) {
	var profile *Profile
	if profile.Grants(packmanifest.CapFSRead) {
		t.Fatal("nil profile must deny")
	}
	if got := profile.Override("store_publish"); got != "" {
		t.Fatalf("nil profile override = %q", got)
	}
	if got := profile.EffectiveGrants(); len(got) != 0 {
		t.Fatalf("nil profile grants = %v", got)
	}
}

func TestStatusForError(t *testing.T) {
	cases := []struct {
		err  error
		want int32
	}{
		{nil, StatusOK},
		{ErrInvalid, StatusInvalidArgument},
		{ErrDenied, StatusDenied},
		{ErrNotFound, StatusNotFound},
		{ErrIO, StatusIOError},
		{ErrLimit, StatusLimitExceeded},
		{ErrUnavailable, StatusUnavailable},
		{errors.New("other"), StatusIOError},
	}
	for _, tc := range cases {
		if got := StatusForError(tc.err); got != tc.want {
			t.Fatalf("StatusForError(%v) = %d, want %d", tc.err, got, tc.want)
		}
	}
}
