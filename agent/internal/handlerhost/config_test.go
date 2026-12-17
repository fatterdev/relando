package handlerhost

import (
	"os"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

func clearIsolationEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{EnvIsolation, EnvHostPath, EnvRequireIsolation, EnvMemoryMB, EnvSandbox} {
		t.Setenv(name, "")
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	clearIsolationEnv(t)
	cfg, err := LoadConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != ModeInProcess {
		t.Fatalf("mode = %q, want inprocess (lab default)", cfg.Mode)
	}
	if cfg.MemoryLimitMB != DefaultMemoryLimitMB {
		t.Fatalf("memory = %d, want %d", cfg.MemoryLimitMB, DefaultMemoryLimitMB)
	}
	if cfg.RequireIsolation {
		t.Fatal("require isolation must default off")
	}
	if cfg.SandboxPolicy != SandboxPolicyRequire {
		t.Fatalf("sandbox policy = %q, want require (secure default)", cfg.SandboxPolicy)
	}
}

func TestLoadConfigSandboxPolicy(t *testing.T) {
	clearIsolationEnv(t)
	t.Setenv(EnvSandbox, "auto")
	cfg, err := LoadConfigFromEnv()
	if err != nil || cfg.SandboxPolicy != SandboxPolicyAuto {
		t.Fatalf("sandbox policy = %q, err = %v; want auto", cfg.SandboxPolicy, err)
	}
	for _, raw := range []string{"bogus", "REQUIRE", "allow", "1"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv(EnvSandbox, raw)
			if _, err := LoadConfigFromEnv(); err == nil {
				t.Fatalf("%s=%q must fail startup closed", EnvSandbox, raw)
			}
		})
	}
}

func TestLoadConfigInvalidValuesFailClosed(t *testing.T) {
	clearIsolationEnv(t)
	t.Setenv(EnvIsolation, "bogus")
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("invalid mode must fail closed")
	}
	t.Setenv(EnvIsolation, "auto")
	t.Setenv(EnvMemoryMB, "4")
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("below-minimum memory must fail closed")
	}
	t.Setenv(EnvMemoryMB, "99999")
	if _, err := LoadConfigFromEnv(); err == nil {
		t.Fatal("above-maximum memory must fail closed")
	}
	t.Setenv(EnvMemoryMB, "512")
	cfg, err := LoadConfigFromEnv()
	if err != nil || cfg.MemoryLimitMB != 512 {
		t.Fatalf("memory = %d, err = %v", cfg.MemoryLimitMB, err)
	}
}

func TestConfigResolve(t *testing.T) {
	cases := []struct {
		name     string
		cfg      Config
		highRisk bool
		unsigned bool
		want     Mode
		wantErr  bool
	}{
		{"inprocess ignores high risk", Config{Mode: ModeInProcess}, true, true, ModeInProcess, false},
		{"subprocess without path fails closed", Config{Mode: ModeSubprocess}, false, false, "", true},
		{"subprocess with path", Config{Mode: ModeSubprocess, HostPath: "child"}, false, false, ModeSubprocess, false},
		{"auto low risk stays in process", Config{Mode: ModeAuto}, false, false, ModeInProcess, false},
		{"auto unsigned low risk routes to child", Config{Mode: ModeAuto, HostPath: "child"}, false, true, ModeSubprocess, false},
		{"auto unsigned without path fails closed", Config{Mode: ModeAuto}, false, true, "", true},
		{"auto high risk without path fails closed", Config{Mode: ModeAuto}, true, false, "", true},
		{"auto high risk with path", Config{Mode: ModeAuto, HostPath: "child"}, true, false, ModeSubprocess, false},
		{"zero mode defaults to inprocess", Config{}, true, true, ModeInProcess, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode, err := tc.cfg.Resolve(tc.highRisk, tc.unsigned)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got mode %q", mode)
				}
				return
			}
			if err != nil || mode != tc.want {
				t.Fatalf("mode = %q, err = %v; want %q", mode, err, tc.want)
			}
		})
	}
}

func TestHighRiskCaps(t *testing.T) {
	if HighRiskCaps([]packmanifest.Capability{packmanifest.CapFSRead, packmanifest.CapResolveSecret}) {
		t.Fatal("low/medium capabilities must not be high-risk")
	}
	for _, c := range []packmanifest.Capability{packmanifest.CapToolRun, packmanifest.CapStoreExec, packmanifest.CapNetHTTP, packmanifest.CapNetTCP} {
		if !HighRiskCaps([]packmanifest.Capability{c}) {
			t.Fatalf("%s must be high-risk", c)
		}
	}
}

func TestProfileHasHighRiskGrant(t *testing.T) {
	profile := &capability.Profile{
		Grant: []string{"fs_read"},
		Packs: map[string]capability.PackPolicy{
			"ext.a.pack": {Grant: []string{"store_exec"}},
		},
	}
	if !ProfileHasHighRiskGrant(profile) {
		t.Fatal("per-pack high-risk grant must be detected")
	}
	if ProfileHasHighRiskGrant(&capability.Profile{Grant: []string{"fs_read"}}) {
		t.Fatal("low/medium grants are not high-risk")
	}
	if ProfileHasHighRiskGrant(nil) {
		t.Fatal("nil profile has no grants")
	}
}

func TestCheckStartupRequireIsolation(t *testing.T) {
	highRisk := &capability.Profile{Grant: []string{"tool_run"}}
	lowRisk := &capability.Profile{Grant: []string{"fs_read"}}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	require := Config{Mode: ModeSubprocess, HostPath: self, RequireIsolation: true}
	if err := require.CheckStartup(highRisk); err != nil {
		t.Fatalf("active subprocess path with require=1 must pass: %v", err)
	}
	if err := require.CheckStartup(lowRisk); err != nil {
		t.Fatalf("require=1 without high-risk grants must pass: %v", err)
	}

	inProcess := Config{Mode: ModeInProcess, RequireIsolation: true}
	if err := inProcess.CheckStartup(highRisk); err == nil {
		t.Fatal("require=1 with high-risk grants in inprocess mode must fail startup")
	}
	if err := inProcess.CheckStartup(lowRisk); err == nil {
		t.Fatal("require=1 in inprocess mode must fail startup even without high-risk grants")
	}
	auto := Config{Mode: ModeAuto, HostPath: self, RequireIsolation: true}
	if err := auto.CheckStartup(lowRisk); err != nil {
		t.Fatalf("require=1 auto with a child binary must pass without high-risk grants: %v", err)
	}
	if err := auto.CheckStartup(highRisk); err != nil {
		t.Fatalf("require=1 auto with a child binary must pass for high-risk grants: %v", err)
	}
	noPath := Config{Mode: ModeSubprocess, RequireIsolation: true}
	if err := noPath.CheckStartup(highRisk); err == nil {
		t.Fatal("require=1 without a child binary must fail startup")
	}
	missingPath := Config{Mode: ModeSubprocess, HostPath: self + ".missing", RequireIsolation: true}
	if err := missingPath.CheckStartup(highRisk); err == nil || !strings.Contains(err.Error(), "handler host binary") {
		t.Fatalf("missing binary must fail startup, got %v", err)
	}
	notRequired := Config{Mode: ModeInProcess}
	if err := notRequired.CheckStartup(highRisk); err != nil {
		t.Fatalf("require=0 must not fail startup: %v", err)
	}
}
