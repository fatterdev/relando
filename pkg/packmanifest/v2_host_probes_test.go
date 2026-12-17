package packmanifest

import (
	"strings"
	"testing"
)

func hostProbeManifest(kind string) *Manifest {
	contract := ParameterContract{ID: "os.build", SchemaVersion: 1, Type: "string"}
	probe := Probe{
		Parameter: "os.build", Kind: kind, Placement: "host",
		Output: &ProbeOutput{Type: "string"},
	}
	switch kind {
	case ProbeKindSQLQuery:
		contract = ParameterContract{ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}, Type: "version"}
		probe = Probe{
			Parameter: "db.engine.version", Kind: kind, EndpointKind: "sqlserver",
			Query:   "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128))",
			Output:  &ProbeOutput{Column: 0, Type: "version"},
			Timeout: "10s", MaxBytes: 4096, MaxRows: 1,
			Capabilities: []string{"store_read"}, Placement: "host",
		}
	case ProbeKindFileRead:
		probe.Path = "/etc/os-release"
		probe.Output.Selector = ProbeSelectorText
		probe.Capabilities = []string{"fs_read"}
	case ProbeKindRegistryRead:
		probe.Hive = "HKLM"
		probe.Key = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
		probe.Value = "CurrentBuild"
		probe.View = "64"
		probe.Capabilities = []string{"os_read"}
	case ProbeKindWMIQuery:
		probe.Query = "SELECT Version FROM Win32_OperatingSystem"
		probe.Output.Column = 0
		probe.Capabilities = []string{"os_read"}
	case ProbeKindCommand:
		probe.Tool = "hostname"
		probe.Output.Selector = ProbeSelectorText
		probe.Capabilities = []string{"tool_run"}
	}
	return &Manifest{
		APIVersion:   APIVersionV2,
		ID:           "ext.demo.hostprobe",
		Rev:          1,
		MinAgentAPI:  SupportedAgentAPIV2,
		Kind:         "probe",
		Capabilities: append([]string(nil), probe.Capabilities...),
		Parameters:   &Parameters{Provides: []ParameterContract{contract}},
		Probes:       []Probe{probe},
	}
}

func TestValidateV2HostProbeKinds(t *testing.T) {
	for _, kind := range []string{
		ProbeKindSQLQuery, ProbeKindFileRead, ProbeKindRegistryRead,
		ProbeKindWMIQuery, ProbeKindCommand,
	} {
		t.Run(kind, func(t *testing.T) {
			m := hostProbeManifest(kind)
			if err := Validate(m); err != nil {
				t.Fatalf("valid %s pack rejected: %v", kind, err)
			}
			if kind == ProbeKindRegistryRead || kind == ProbeKindWMIQuery {
				if len(m.Probes[0].Platforms) != 1 || m.Probes[0].Platforms[0] != "windows" {
					t.Fatalf("%s platforms = %v, want [windows]", kind, m.Probes[0].Platforms)
				}
			}
		})
	}
}

func TestValidateV2HostProbeKindMatrix(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manifest)
		want   string
	}{
		{
			name: "file_read requires fs_read",
			mutate: func(m *Manifest) {
				m.Capabilities = []string{"fs_read", "emit_evidence"}
				m.Probes[0].Capabilities = []string{"emit_evidence"}
			},
			want: "fs_read",
		},
		{
			name: "registry_read requires os_read",
			mutate: func(m *Manifest) {
				m.Capabilities = []string{"os_read", "emit_evidence"}
				m.Probes[0].Capabilities = []string{"emit_evidence"}
			},
			want: "os_read",
		},
		{
			name: "wmi_query requires os_read",
			mutate: func(m *Manifest) {
				m.Capabilities = []string{"os_read", "emit_evidence"}
				m.Probes[0].Capabilities = []string{"emit_evidence"}
			},
			want: "os_read",
		},
		{
			name: "command requires tool_run",
			mutate: func(m *Manifest) {
				m.Capabilities = []string{"tool_run", "emit_evidence"}
				m.Probes[0].Capabilities = []string{"emit_evidence"}
			},
			want: "tool_run",
		},
		{
			name: "relative file path rejected",
			mutate: func(m *Manifest) {
				m.Probes[0].Path = `relative\version.txt`
			},
			want: "must be absolute",
		},
		{
			name: "file path traversal rejected",
			mutate: func(m *Manifest) {
				m.Probes[0].Path = `/var/lib/../etc/passwd`
			},
			want: "traversal",
		},
		{
			name: "file json pointer required",
			mutate: func(m *Manifest) {
				m.Probes[0].Output.Selector = ProbeSelectorJSON
			},
			want: "output.pointer required",
		},
		{
			name: "file version selector is windows",
			mutate: func(m *Manifest) {
				m.Probes[0].Output.Selector = ProbeSelectorVersion
				m.Probes[0].Platforms = []string{"linux"}
			},
			want: "windows platform",
		},
		{
			name: "registry view rejected",
			mutate: func(m *Manifest) {
				m.Probes[0].View = "16"
			},
			want: "view",
		},
		{
			name: "registry hive rejected",
			mutate: func(m *Manifest) {
				m.Probes[0].Hive = "HKCR"
			},
			want: "hive",
		},
		{
			name: "wmi multiple columns rejected",
			mutate: func(m *Manifest) {
				m.Probes[0].Query = "SELECT Version, BuildNumber FROM Win32_OperatingSystem"
			},
			want: "exactly one scalar column",
		},
		{
			name: "wmi star rejected",
			mutate: func(m *Manifest) {
				m.Probes[0].Query = "SELECT * FROM Win32_OperatingSystem"
			},
			want: "exactly one scalar column",
		},
		{
			name: "wmi comments rejected",
			mutate: func(m *Manifest) {
				m.Probes[0].Query = "SELECT Version FROM Win32_OperatingSystem -- x"
			},
			want: "comments",
		},
		{
			name: "command interpolation rejected",
			mutate: func(m *Manifest) {
				m.Probes[0].Args = []string{"--value", "${secret}"}
			},
			want: "interpolation",
		},
		{
			name: "command json pointer required",
			mutate: func(m *Manifest) {
				m.Probes[0].Output.Selector = ProbeSelectorJSON
			},
			want: "output.pointer required",
		},
		{
			name: "probe kind rejects unrelated field",
			mutate: func(m *Manifest) {
				m.Probes[0].Query = "SELECT 1"
			},
			want: "does not support query",
		},
		{
			name: "pack capability without matching probe rejected",
			mutate: func(m *Manifest) {
				m.Capabilities = []string{"fs_read", "os_read"}
			},
			want: "not allowed for a read-only probe",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := hostProbeManifest(ProbeKindFileRead)
			if tc.name == "registry_read requires os_read" || tc.name == "registry view rejected" || tc.name == "registry hive rejected" {
				m = hostProbeManifest(ProbeKindRegistryRead)
			}
			if tc.name == "wmi_query requires os_read" || tc.name == "wmi multiple columns rejected" || tc.name == "wmi star rejected" || tc.name == "wmi comments rejected" {
				m = hostProbeManifest(ProbeKindWMIQuery)
			}
			if tc.name == "command requires tool_run" || tc.name == "command interpolation rejected" || tc.name == "command json pointer required" {
				m = hostProbeManifest(ProbeKindCommand)
			}
			tc.mutate(m)
			err := Validate(m)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestWMIProperty(t *testing.T) {
	cases := []struct {
		query string
		want  string
		ok    bool
	}{
		{"SELECT Version FROM Win32_OperatingSystem", "Version", true},
		{"select Version from Win32_OperatingSystem", "Version", true},
		{"SELECT Version AS V FROM Win32_OperatingSystem", "V", true},
		{"SELECT Version, BuildNumber FROM Win32_OperatingSystem", "", false},
		{"SELECT * FROM Win32_OperatingSystem", "", false},
		{"SELECT COUNT(*) FROM Win32_OperatingSystem", "", false},
		{"SELECT Version", "", false},
		{"DELETE FROM Win32_OperatingSystem", "", false},
	}
	for _, tc := range cases {
		got, err := WMIProperty(tc.query)
		if tc.ok && (err != nil || got != tc.want) {
			t.Errorf("WMIProperty(%q) = (%q, %v), want (%q, nil)", tc.query, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Errorf("WMIProperty(%q) = (%q, nil), want error", tc.query, got)
		}
	}
}

func TestValidateV2ProbePlatformRestrictions(t *testing.T) {
	for _, platforms := range [][]string{{"linux"}, {"windows", "linux"}, {"windows", "darwin"}} {
		m := hostProbeManifest(ProbeKindRegistryRead)
		m.Probes[0].Platforms = platforms
		if err := Validate(m); err == nil || !strings.Contains(err.Error(), "windows platform") {
			t.Fatalf("registry_read platforms %v = %v, want windows-only rejection", platforms, err)
		}
		m = hostProbeManifest(ProbeKindWMIQuery)
		m.Probes[0].Platforms = platforms
		if err := Validate(m); err == nil || !strings.Contains(err.Error(), "windows platform") {
			t.Fatalf("wmi_query platforms %v = %v, want windows-only rejection", platforms, err)
		}
	}
}

func TestValidateV2ProbeQueryInterpolation(t *testing.T) {
	for _, kind := range []string{ProbeKindSQLQuery, ProbeKindWMIQuery} {
		m := hostProbeManifest(kind)
		m.Probes[0].Query = "SELECT ${secret} FROM Win32_OperatingSystem"
		if err := Validate(m); err == nil || !strings.Contains(err.Error(), "interpolation") {
			t.Fatalf("%s query interpolation = %v, want rejection", kind, err)
		}
		m = hostProbeManifest(kind)
		m.Probes[0].Query = "SELECT Version\x00 FROM Win32_OperatingSystem"
		if err := Validate(m); err == nil || !strings.Contains(err.Error(), "NUL") {
			t.Fatalf("%s query NUL = %v, want rejection", kind, err)
		}
	}
}

func TestValidateV2ProbeDuplicateParameterEndpoint(t *testing.T) {
	m := hostProbeManifest(ProbeKindFileRead)
	m.Capabilities = []string{"fs_read", "tool_run"}
	m.Probes = append(m.Probes, Probe{
		Parameter: "os.build", Kind: ProbeKindCommand, Tool: "hostname",
		Output:       &ProbeOutput{Selector: ProbeSelectorText, Type: "string"},
		Capabilities: []string{"tool_run"},
	})
	if err := Validate(m); err == nil || !strings.Contains(err.Error(), "duplicate probe") {
		t.Fatalf("duplicate (parameter, endpointKind) = %v, want rejection", err)
	}
}

// T10 policy matrix: probe reads are admitted under per-pack grants without the
// high-risk sign-off; write/spawn/network grants keep the gate.
func TestReadClassPolicyMatrix(t *testing.T) {
	m := &Manifest{
		APIVersion: APIVersionV2, ID: "ext.demo.reads", Rev: 1,
		MinAgentAPI: SupportedAgentAPIV2, Kind: "probe",
		Capabilities: []string{"store_read", "os_read", "fs_read"},
		Parameters: &Parameters{Provides: []ParameterContract{
			{ID: "db.engine.version", SchemaVersion: 1, EndpointKinds: []string{"sqlserver"}, Type: "version"},
			{ID: "os.build", SchemaVersion: 1, Type: "string"},
			{ID: "app.version.line", SchemaVersion: 1, Type: "version"},
		}},
		Probes: []Probe{
			{
				Parameter: "db.engine.version", Kind: ProbeKindSQLQuery, EndpointKind: "sqlserver",
				Query:        "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128))",
				Output:       &ProbeOutput{Column: 0, Type: "version"},
				Capabilities: []string{"store_read"}, Placement: "host",
			},
			{
				Parameter: "os.build", Kind: ProbeKindRegistryRead,
				Hive: "HKLM", Key: `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, Value: "CurrentBuild",
				Output:       &ProbeOutput{Type: "string"},
				Capabilities: []string{"os_read"}, Placement: "host",
			},
			{
				Parameter: "app.version.line", Kind: ProbeKindFileRead, Path: "/etc/os-release",
				Output:       &ProbeOutput{Selector: ProbeSelectorText, Type: "version"},
				Capabilities: []string{"fs_read"}, Placement: "host",
			},
		},
	}
	if err := Validate(m); err != nil {
		t.Fatalf("read-only probe pack rejected: %v", err)
	}
	for _, c := range []Capability{CapStoreRead, CapOSRead, CapFSRead} {
		if IsHighRisk(c) {
			t.Errorf("%s must not require the high-risk sign-off", c)
		}
	}
	for _, c := range []Capability{CapStoreExec, CapToolRun, CapNetHTTP, CapNetTCP} {
		if !IsHighRisk(c) {
			t.Errorf("%s must keep the high-risk sign-off", c)
		}
	}
}
