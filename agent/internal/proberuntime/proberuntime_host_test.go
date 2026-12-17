package proberuntime

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/supply"
)

func hostPlan(requests ...supply.ProbeRequest) supply.ProbePlan {
	p := supply.ProbePlan{
		SchemaVersion: 1, VocabularyVersion: matcher.VocabularyVersion,
		LockDigest: "lock", HostID: "h1", Requests: requests,
	}
	p.Normalize()
	return p
}

func hostRequest(parameter string, schema int) supply.ProbeRequest {
	return supply.ProbeRequest{
		ParameterID: parameter, SchemaVersion: schema, ProviderRef: "ext.demo.probe@1",
		ProviderContentHash: "probehash", Placement: "host",
		Deadline:       time.Now().Add(time.Minute).Format(time.RFC3339Nano),
		ContractDigest: floorContractDigest(parameter),
	}
}

func fileProbeManifest(path, parameter string, output *packmanifest.ProbeOutput) packmanifest.Manifest {
	return packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: parameter, Kind: packmanifest.ProbeKindFileRead, Path: path,
			Output: output, MaxBytes: 4096, Timeout: "5s",
			Capabilities: []string{"fs_read"}, Placement: "host",
		}},
	}
}

func fsProfile(root string) *capability.Profile {
	return &capability.Profile{
		Grant: []string{"fs_read"},
		FS:    capability.FSConfig{Roots: map[string]string{"app": root}},
		Packs: map[string]capability.PackPolicy{
			"ext.demo.probe": {Grant: []string{"fs_read"}, FSRoots: []string{"app"}},
		},
	}
}

// TestContractDigestMismatchIsolatedToRequest proves a refused contract does not
// stop the other requests in the same plan: only the affected parameter reports
// vocabulary-contract-mismatch and no value.
func TestContractDigestMismatchIsolatedToRequest(t *testing.T) {
	root := t.TempDir()
	versionPath := filepath.Join(root, "version.txt")
	if err := os.WriteFile(versionPath, []byte("1.2.3.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(jsonPath, []byte(`{"counter": 42}`), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{
			{
				Parameter: "app.version.line", Kind: packmanifest.ProbeKindFileRead, Path: versionPath,
				Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "version"},
				Capabilities: []string{"fs_read"}, Placement: "host",
			},
			{
				Parameter: "app.config.counter", Kind: packmanifest.ProbeKindFileRead, Path: jsonPath,
				Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorJSON, Pointer: "/counter", Type: "integer"},
				Capabilities: []string{"fs_read"}, Placement: "host",
			},
		},
	}
	p := hostPlan(hostRequest("app.version.line", 2), hostRequest("app.config.counter", 2))
	for i := range p.Requests {
		if p.Requests[i].ParameterID == "app.config.counter" {
			p.Requests[i].ContractDigest = "sha256:deadbeef"
		}
	}
	p.Normalize()
	e := &Engine{HostID: "h1", Profile: fsProfile(root), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 2 {
		t.Fatalf("observations = %+v", report.Observations)
	}
	byParameter := map[string]supply.Observation{}
	for _, observation := range report.Observations {
		byParameter[observation.ParameterID] = observation
	}
	if got := byParameter["app.version.line"]; got.Status != supply.StatusOK {
		t.Fatalf("unrelated request must still run: %+v", got)
	}
	refused := byParameter["app.config.counter"]
	if refused.Status != supply.StatusError || refused.ErrorCode != supply.ReasonVocabularyContractMismatch || refused.Value != nil {
		t.Fatalf("refused request = %+v, want vocabulary-contract-mismatch without a value", refused)
	}
}

func TestFileReadTextAndJSON(t *testing.T) {
	root := t.TempDir()
	versionPath := filepath.Join(root, "version.txt")
	if err := os.WriteFile(versionPath, []byte("1.2.3.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(jsonPath, []byte(`{"counter": 42, "name": "lab"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{
			{
				Parameter: "app.version.line", Kind: packmanifest.ProbeKindFileRead, Path: versionPath,
				Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "version"},
				Capabilities: []string{"fs_read"}, Placement: "host",
			},
			{
				Parameter: "app.config.counter", Kind: packmanifest.ProbeKindFileRead, Path: jsonPath,
				Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorJSON, Pointer: "/counter", Type: "integer"},
				Capabilities: []string{"fs_read"}, Placement: "host",
			},
		},
	}
	e := &Engine{
		HostID: "h1", Profile: fsProfile(root), Loader: fakeLoader{manifest: manifest},
	}
	report, err := e.Run(context.Background(), hostPlan(
		hostRequest("app.version.line", 2),
		hostRequest("app.config.counter", 2),
	))
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 2 {
		t.Fatalf("observations = %+v", report.Observations)
	}
	byParameter := map[string]supply.Observation{}
	for _, observation := range report.Observations {
		byParameter[observation.ParameterID] = observation
	}
	version := byParameter["app.version.line"]
	if version.Status != supply.StatusOK || version.Value != "1.2.3.4" {
		t.Fatalf("version observation = %+v", version)
	}
	counter := byParameter["app.config.counter"]
	if counter.Status != supply.StatusOK {
		t.Fatalf("counter observation = %+v", counter)
	}
	if got, ok := counter.Value.(interface{ String() string }); !ok || got.String() != "42" {
		t.Fatalf("counter value = %#v, want json.Number 42", counter.Value)
	}
}

func TestFileReadOutsideRootDenied(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("1.2.3"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := fileProbeManifest(outside, "app.version.line", &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "version"})
	e := &Engine{HostID: "h1", Profile: fsProfile(root), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("app.version.line", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].Status != supply.StatusError || report.Observations[0].ErrorCode != supply.ReasonProbeError {
		t.Fatalf("outside-root observation = %+v", report.Observations[0])
	}
	if !strings.Contains(report.Observations[0].ErrorDetail, "outside") {
		t.Fatalf("detail = %q", report.Observations[0].ErrorDetail)
	}
}

func TestFileReadBadValueAndMissingGrant(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "version.txt")
	if err := os.WriteFile(path, []byte("not-a-version"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := fileProbeManifest(path, "app.version.line", &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "version"})
	e := &Engine{HostID: "h1", Profile: fsProfile(root), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("app.version.line", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonValueInvalid {
		t.Fatalf("bad value observation = %+v", report.Observations[0])
	}

	noGrant := &capability.Profile{FS: capability.FSConfig{Roots: map[string]string{"app": root}}}
	e = &Engine{HostID: "h1", Profile: noGrant, Loader: fakeLoader{manifest: manifest}}
	report, err = e.Run(context.Background(), hostPlan(hostRequest("app.version.line", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonCapabilityNotGranted {
		t.Fatalf("missing grant observation = %+v", report.Observations[0])
	}
}

func TestFileReadCaps(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "version.txt")
	if err := os.WriteFile(path, []byte("1.2.3.4-extra-long"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := fileProbeManifest(path, "app.version.line", &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "version"})
	manifest.Probes[0].MaxBytes = 4
	e := &Engine{HostID: "h1", Profile: fsProfile(root), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("app.version.line", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonProbeError || !strings.Contains(report.Observations[0].ErrorDetail, "maxBytes") {
		t.Fatalf("cap observation = %+v", report.Observations[0])
	}
}

func TestCommandProbe(t *testing.T) {
	hostname, err := exec.LookPath("hostname")
	if err != nil {
		t.Skip("hostname tool is not available")
	}
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: "os.hostname", Kind: packmanifest.ProbeKindCommand, Tool: "hostname",
			Output:   &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "string"},
			MaxBytes: 4096, Timeout: "5s", Capabilities: []string{"tool_run"}, Placement: "host",
		}},
	}
	profile := &capability.Profile{
		Grant: []string{"tool_run"},
		Tools: map[string]capability.ToolPolicy{
			"hostname": {Path: hostname, Timeout: "5s", MaxOutputBytes: 4096},
		},
		Packs: map[string]capability.PackPolicy{
			"ext.demo.probe": {Grant: []string{"tool_run"}, Tools: []string{"hostname"}},
		},
	}
	e := &Engine{HostID: "h1", Profile: profile, Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("os.hostname", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Observations) != 1 || report.Observations[0].Status != supply.StatusOK {
		t.Fatalf("command observation = %+v", report.Observations)
	}
	if strings.TrimSpace(report.Observations[0].Value.(string)) == "" {
		t.Fatalf("empty hostname value: %+v", report.Observations[0])
	}
}

func TestCommandProbeDeniedWithoutGrant(t *testing.T) {
	hostname, err := exec.LookPath("hostname")
	if err != nil {
		t.Skip("hostname tool is not available")
	}
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: "os.hostname", Kind: packmanifest.ProbeKindCommand, Tool: "hostname",
			Output:       &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "string"},
			Capabilities: []string{"tool_run"}, Placement: "host",
		}},
	}
	profile := &capability.Profile{
		Tools: map[string]capability.ToolPolicy{"hostname": {Path: hostname}},
	}
	e := &Engine{HostID: "h1", Profile: profile, Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("os.hostname", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonCapabilityNotGranted {
		t.Fatalf("observation = %+v", report.Observations[0])
	}
}

func TestHostScopedProbeRejectsEndpoint(t *testing.T) {
	manifest := fileProbeManifest("/tmp/x", "app.version.line", &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "version"})
	e := &Engine{HostID: "h1", Profile: fsProfile(t.TempDir()), Loader: fakeLoader{manifest: manifest}}
	req := hostRequest("app.version.line", 2)
	req.EndpointID = "ep1"
	report, err := e.Run(context.Background(), hostPlan(req))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != "endpoint-invalid" {
		t.Fatalf("observation = %+v", report.Observations[0])
	}
}

func TestPlatformMismatchFailsClosed(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "version.txt")
	if err := os.WriteFile(path, []byte("1.2.3"), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := fileProbeManifest(path, "app.version.line", &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorText, Type: "version"})
	manifest.Probes[0].Platforms = []string{"plan9"}
	e := &Engine{HostID: "h1", Platform: "windows", Profile: fsProfile(root), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("app.version.line", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonProviderIncompatible {
		t.Fatalf("observation = %+v", report.Observations[0])
	}
}

func TestFileVersionSelector(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("PE version selector is Windows-only")
	}
	systemRoot := os.Getenv("SystemRoot")
	if systemRoot == "" {
		t.Skip("SystemRoot is not set")
	}
	notepad := filepath.Join(systemRoot, "System32", "notepad.exe")
	if _, err := os.Stat(notepad); err != nil {
		t.Skipf("notepad.exe not available: %v", err)
	}
	manifest := fileProbeManifest(notepad, "app.version.line", &packmanifest.ProbeOutput{Selector: packmanifest.ProbeSelectorVersion, Type: "version"})
	manifest.Probes[0].Platforms = []string{"windows"}
	e := &Engine{HostID: "h1", Profile: fsProfile(filepath.Dir(notepad)), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("app.version.line", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].Status != supply.StatusOK {
		t.Fatalf("PE version observation = %+v", report.Observations[0])
	}
	value, _ := report.Observations[0].Value.(string)
	if strings.Count(value, ".") != 3 {
		t.Fatalf("PE version = %q, want major.minor.build.revision", value)
	}
}
