package packmanifest

import (
	"fmt"
	"strings"
	"testing"
)

func TestValidateValid(t *testing.T) {
	m := validManifest()
	if err := Validate(m); err != nil {
		t.Fatalf("Validate(valid) = %v", err)
	}
	if m.GuestABI != SupportedGuestABI {
		t.Errorf("GuestABI = %d, want %d", m.GuestABI, SupportedGuestABI)
	}
	if m.MinAgentAPI != SupportedAgentAPI {
		t.Errorf("MinAgentAPI = %d, want %d", m.MinAgentAPI, SupportedAgentAPI)
	}
	if m.Handlers[0].Export != "handle_store_publish" {
		t.Errorf("explicit export changed to %q", m.Handlers[0].Export)
	}
}

func TestValidateDefaults(t *testing.T) {
	m := &Manifest{
		APIVersion: APIVersion,
		ID:         "ext.acme.pack",
		Rev:        1,
		Handlers: []Handler{
			{ID: "sync", Op: "sync_tree", Module: "handlers/sync.wasm"},
		},
	}
	if err := Validate(m); err != nil {
		t.Fatalf("Validate(defaults) = %v", err)
	}
	if m.GuestABI != 1 || m.MinAgentAPI != 1 {
		t.Errorf("defaults = guestAbi %d minAgentApi %d, want 1/1", m.GuestABI, m.MinAgentAPI)
	}
	if m.Handlers[0].Export != DefaultExport {
		t.Errorf("default export = %q, want %q", m.Handlers[0].Export, DefaultExport)
	}
}

func TestValidateInertPack(t *testing.T) {
	m := &Manifest{APIVersion: APIVersion, ID: "ext.acme.inert", Rev: 1}
	if err := Validate(m); err != nil {
		t.Fatalf("Validate(inert) = %v", err)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{
			name:   "empty api version",
			mutate: func(m *Manifest) { m.APIVersion = "" },
			want:   "unsupported apiVersion",
		},
		{
			name:   "unsupported api version",
			mutate: func(m *Manifest) { m.APIVersion = "relando.ext/v3" },
			want:   "unsupported apiVersion",
		},
		{
			name:   "bad pack id",
			mutate: func(m *Manifest) { m.ID = "acme.dbmodel" },
			want:   "must start with ext.",
		},
		{
			name:   "pack id missing name",
			mutate: func(m *Manifest) { m.ID = "ext.acme" },
			want:   "ext.<publisher>.<name>",
		},
		{
			name:   "pack id forbidden character",
			mutate: func(m *Manifest) { m.ID = "ext.acme.db$model" },
			want:   "forbidden character",
		},
		{
			name:   "rev zero",
			mutate: func(m *Manifest) { m.Rev = 0 },
			want:   "rev must be >= 1",
		},
		{
			name:   "guest abi too new",
			mutate: func(m *Manifest) { m.GuestABI = 2 },
			want:   "unsupported guestAbi",
		},
		{
			name:   "agent api too new",
			mutate: func(m *Manifest) { m.MinAgentAPI = 2 },
			want:   "requires agent API",
		},
		{
			name:   "unknown pack capability",
			mutate: func(m *Manifest) { m.Capabilities = append(m.Capabilities, "net_udp") },
			want:   "unknown capability",
		},
		{
			name:   "duplicate handler id",
			mutate: func(m *Manifest) { m.Handlers[1].ID = m.Handlers[0].ID },
			want:   "duplicate id",
		},
		{
			name:   "duplicate op and executor id",
			mutate: func(m *Manifest) { m.Executors[0].ID = m.Ops[0].ID },
			want:   "duplicate id",
		},
		{
			name: "bad op id prefix",
			mutate: func(m *Manifest) {
				*m = Manifest{
					APIVersion: APIVersion, ID: "ext.acme.pack", Rev: 1,
					Ops: []OpEntry{{ID: "lint", Module: "handlers/op.wasm"}},
				}
			},
			want: "must be ext.acme.pack:<localId>",
		},
		{
			name: "bad executor id prefix",
			mutate: func(m *Manifest) {
				*m = Manifest{
					APIVersion: APIVersion, ID: "ext.acme.pack", Rev: 1,
					Executors: []ExecutorEntry{{ID: "engine", Module: "engines/engine.wasm"}},
				}
			},
			want: "must be ext.acme.pack:<localId>",
		},
		{
			name: "native op handler",
			mutate: func(m *Manifest) {
				m.Handlers[0].Op = "verify_digest"
				m.Handlers[0].Match = nil
			},
			want: "not handler-backed",
		},
		{
			name: "unknown core op",
			mutate: func(m *Manifest) {
				m.Handlers[0].Op = "store_publish_v2"
				m.Handlers[0].Match = nil
			},
			want: "unknown core op",
		},
		{
			name:   "extension op other pack",
			mutate: func(m *Manifest) { m.Handlers[1].Op = "ext.other.pack:lint_model" },
			want:   "must belong to pack",
		},
		{
			name:   "extension op not declared",
			mutate: func(m *Manifest) { m.Handlers[1].Op = "ext.acme.dbmodel:missing" },
			want:   "not declared in this pack's ops",
		},
		{
			name:   "match key not selector",
			mutate: func(m *Manifest) { m.Handlers[0].Match = map[string]string{"bogus": "x"} },
			want:   "not a selector key",
		},
		{
			name: "duplicate op match",
			mutate: func(m *Manifest) {
				dup := m.Handlers[0]
				dup.ID = "duplicate-handler"
				m.Handlers = append(m.Handlers, dup)
			},
			want: "same (op, match)",
		},
		{
			name:   "handler capability not at pack level",
			mutate: func(m *Manifest) { m.Handlers[0].Capabilities = []string{"net_http"} },
			want:   "not declared at pack level",
		},
		{
			name:   "handler capability missing from module imports",
			mutate: func(m *Manifest) { m.Modules[0].Imports = []string{"fs_read"} },
			want:   "imports do not cover capability",
		},
		{
			name:   "shared module without modules entry",
			mutate: func(m *Manifest) { m.Modules = nil },
			want:   "a modules entry is required",
		},
		{
			name: "unreferenced modules entry",
			mutate: func(m *Manifest) {
				m.Modules = append(m.Modules, Module{Path: "handlers/unused.wasm", Imports: []string{"fs_read"}})
			},
			want: "is not referenced",
		},
		{
			name:   "module path traversal",
			mutate: func(m *Manifest) { m.Modules[0].Path = "../shared.wasm" },
			want:   "escapes the bundle root",
		},
		{
			name:   "module path backslash",
			mutate: func(m *Manifest) { m.Modules[0].Path = `handlers\shared.wasm` },
			want:   "must use '/' separators",
		},
		{
			name:   "handler module json",
			mutate: func(m *Manifest) { m.Handlers[0].Module = "handlers/shared.json" },
			want:   "handler modules must be wasm",
		},
		{
			name:   "op module json",
			mutate: func(m *Manifest) { m.Ops[0].Module = "handlers/op.json" },
			want:   "op modules must be wasm",
		},
		{
			name:   "json executor with export",
			mutate: func(m *Manifest) { m.Executors[0].Export = "apply" },
			want:   "must not declare export",
		},
		{
			name:   "json executor with capabilities",
			mutate: func(m *Manifest) { m.Executors[0].Capabilities = []string{"fs_read"} },
			want:   "must not declare capabilities",
		},
		{
			name:   "invalid secret name",
			mutate: func(m *Manifest) { m.Handlers[0].Secrets = []string{"db cred"} },
			want:   "forbidden character",
		},
		{
			name: "too many secrets",
			mutate: func(m *Manifest) {
				secrets := make([]string, 0, MaxSecrets+1)
				for i := 0; i <= MaxSecrets; i++ {
					secrets = append(secrets, fmt.Sprintf("secret%d", i))
				}
				m.Handlers[0].Secrets = secrets
			},
			want: "limit",
		},
		{
			name:   "duplicate secret",
			mutate: func(m *Manifest) { m.Handlers[0].Secrets = []string{"dbCred", "dbCred"} },
			want:   "duplicate secret",
		},
		{
			name:   "unknown module import",
			mutate: func(m *Manifest) { m.Modules[0].Imports = append(m.Modules[0].Imports, "net_udp") },
			want:   "unknown capability",
		},
		{
			name:   "module import not at pack level",
			mutate: func(m *Manifest) { m.Modules[0].Imports = append(m.Modules[0].Imports, "net_http") },
			want:   "not declared at pack level",
		},
		{
			name:   "duplicate modules path",
			mutate: func(m *Manifest) { m.Modules = append(m.Modules, m.Modules[0]) },
			want:   "duplicate modules path",
		},
		{
			name:   "empty handler op",
			mutate: func(m *Manifest) { m.Handlers[0].Op = "" },
			want:   "op required",
		},
		{
			name:   "empty handler module",
			mutate: func(m *Manifest) { m.Handlers[0].Module = "" },
			want:   "module required",
		},
		{
			name:   "empty op module",
			mutate: func(m *Manifest) { m.Ops[0].Module = "" },
			want:   "module required",
		},
		{
			name:   "empty executor module",
			mutate: func(m *Manifest) { m.Executors[0].Module = "" },
			want:   "module required",
		},
		{
			name:   "invalid handler id",
			mutate: func(m *Manifest) { m.Handlers[0].ID = "bad id" },
			want:   "forbidden character",
		},
		{
			name:   "extension handler match not allowed",
			mutate: func(m *Manifest) { m.Handlers[1].Match = map[string]string{"x": "y"} },
			want:   "match is not allowed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := cloneManifest(t, validManifest())
			tc.mutate(m)
			err := Validate(m)
			if err == nil {
				t.Fatalf("Validate() = nil, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestDecodeManifestRejectsUnknownFields(t *testing.T) {
	raw := []byte(`{"apiVersion":"relando.ext/v1","id":"ext.a.b","rev":1,"bogus":true}`)
	_, err := DecodeManifest(raw)
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("DecodeManifest(unknown field) = %v, want unknown field error", err)
	}
}

func TestDecodeManifestRejectsTrailingContent(t *testing.T) {
	raw := []byte(`{"apiVersion":"relando.ext/v1","id":"ext.a.b","rev":1}{}`)
	_, err := DecodeManifest(raw)
	if err == nil || !strings.Contains(err.Error(), "trailing JSON") {
		t.Fatalf("DecodeManifest(trailing) = %v, want trailing JSON error", err)
	}
}

func TestDecodeManifestRejectsOversize(t *testing.T) {
	raw := make([]byte, MaxManifestBytes+1)
	_, err := DecodeManifest(raw)
	if err == nil || !strings.Contains(err.Error(), "exceeds cap") {
		t.Fatalf("DecodeManifest(oversize) = %v, want size error", err)
	}
}
