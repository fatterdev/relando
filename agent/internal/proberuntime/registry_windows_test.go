//go:build windows

package proberuntime

import (
	"context"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/supply"
)

func registryProfile(grant bool) *capability.Profile {
	grants := []string{}
	if grant {
		grants = []string{"os_read"}
	}
	return &capability.Profile{
		Grant: grants,
		Packs: map[string]capability.PackPolicy{
			"ext.demo.probe": {Grant: grants},
		},
	}
}

func registryManifest(view string) packmanifest.Manifest {
	return packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: "os.build", Kind: packmanifest.ProbeKindRegistryRead,
			Hive: "HKLM", Key: `SOFTWARE\Microsoft\Windows\CurrentVersion`, Value: "ProgramFilesDir", View: view,
			Output:       &packmanifest.ProbeOutput{Type: "string"},
			Capabilities: []string{"os_read"}, Placement: "host",
		}},
	}
}

func TestRegistryReadStringBothViews(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{
			{
				Parameter: "os.build", Kind: packmanifest.ProbeKindRegistryRead,
				Hive: "HKLM", Key: `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, Value: "CurrentVersion", View: "64",
				Output:       &packmanifest.ProbeOutput{Type: "string"},
				Capabilities: []string{"os_read"}, Placement: "host",
			},
			{
				Parameter: "os.hostname", Kind: packmanifest.ProbeKindRegistryRead,
				Hive: "HKLM", Key: `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, Value: "CurrentVersion", View: "32",
				Output:       &packmanifest.ProbeOutput{Type: "string"},
				Capabilities: []string{"os_read"}, Placement: "host",
			},
		},
	}
	e := &Engine{HostID: "h1", Profile: registryProfile(true), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(
		hostRequest("os.build", 2),
		hostRequest("os.hostname", 2),
	))
	if err != nil {
		t.Fatal(err)
	}
	byParameter := map[string]supply.Observation{}
	for _, observation := range report.Observations {
		byParameter[observation.ParameterID] = observation
	}
	for _, parameter := range []string{"os.build", "os.hostname"} {
		observation := byParameter[parameter]
		if observation.Status != supply.StatusOK {
			t.Fatalf("%s observation = %+v", parameter, observation)
		}
		if value, _ := observation.Value.(string); value == "" {
			t.Fatalf("%s value is empty", parameter)
		}
	}
}

func TestRegistryReadDword(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: "app.config.counter", Kind: packmanifest.ProbeKindRegistryRead,
			Hive: "HKLM", Key: `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, Value: "CurrentMajorVersionNumber", View: "64",
			Output:       &packmanifest.ProbeOutput{Type: "integer"},
			Capabilities: []string{"os_read"}, Placement: "host",
		}},
	}
	e := &Engine{HostID: "h1", Profile: registryProfile(true), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("app.config.counter", 2)))
	if err != nil {
		t.Fatal(err)
	}
	observation := report.Observations[0]
	if observation.Status != supply.StatusOK {
		t.Skipf("CurrentMajorVersionNumber is not available on this host: %+v", observation)
	}
	if value, ok := observation.Value.(int64); !ok || value <= 0 {
		t.Fatalf("dword value = %#v, want positive int64", observation.Value)
	}
}

func TestRegistryReadDeniedWithoutGrant(t *testing.T) {
	e := &Engine{HostID: "h1", Profile: registryProfile(false), Loader: fakeLoader{manifest: registryManifest("64")}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("os.build", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonCapabilityNotGranted {
		t.Fatalf("observation = %+v", report.Observations[0])
	}
}
