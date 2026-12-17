//go:build windows

package proberuntime

import (
	"context"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/supply"
)

func wmiProfile(grant bool) *capability.Profile {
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

func TestWMIQueryStringAndInteger(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{
			{
				Parameter: "os.build", Kind: packmanifest.ProbeKindWMIQuery,
				Query:        "SELECT Version FROM Win32_OperatingSystem",
				Output:       &packmanifest.ProbeOutput{Column: 0, Type: "string"},
				Capabilities: []string{"os_read"}, Platforms: []string{"windows"}, Placement: "host",
			},
			{
				Parameter: "app.config.counter", Kind: packmanifest.ProbeKindWMIQuery,
				Query:        "SELECT NumberOfLogicalProcessors FROM Win32_ComputerSystem",
				Output:       &packmanifest.ProbeOutput{Column: 0, Type: "integer"},
				Capabilities: []string{"os_read"}, Platforms: []string{"windows"}, Placement: "host",
			},
		},
	}
	e := &Engine{HostID: "h1", Profile: wmiProfile(true), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(
		hostRequest("os.build", 2),
		hostRequest("app.config.counter", 2),
	))
	if err != nil {
		t.Fatal(err)
	}
	byParameter := map[string]supply.Observation{}
	for _, observation := range report.Observations {
		byParameter[observation.ParameterID] = observation
	}
	version := byParameter["os.build"]
	if version.Status != supply.StatusOK {
		t.Fatalf("os.build observation = %+v", version)
	}
	if value, _ := version.Value.(string); value == "" {
		t.Fatalf("os.build value is empty")
	}
	counter := byParameter["app.config.counter"]
	if counter.Status != supply.StatusOK {
		t.Fatalf("counter observation = %+v", counter)
	}
	if value, ok := counter.Value.(int64); !ok || value <= 0 {
		t.Fatalf("counter value = %#v, want positive int64", counter.Value)
	}
}

func TestWMIDeniedWithoutGrant(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: "os.build", Kind: packmanifest.ProbeKindWMIQuery,
			Query:        "SELECT Version FROM Win32_OperatingSystem",
			Output:       &packmanifest.ProbeOutput{Column: 0, Type: "string"},
			Capabilities: []string{"os_read"}, Platforms: []string{"windows"}, Placement: "host",
		}},
	}
	e := &Engine{HostID: "h1", Profile: wmiProfile(false), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("os.build", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonCapabilityNotGranted {
		t.Fatalf("observation = %+v", report.Observations[0])
	}
}

func TestWMIPlatformMismatch(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: "os.build", Kind: packmanifest.ProbeKindWMIQuery,
			Query:        "SELECT Version FROM Win32_OperatingSystem",
			Output:       &packmanifest.ProbeOutput{Column: 0, Type: "string"},
			Capabilities: []string{"os_read"}, Platforms: []string{"windows"}, Placement: "host",
		}},
	}
	e := &Engine{HostID: "h1", Platform: "linux", Profile: wmiProfile(true), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("os.build", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonProviderIncompatible {
		t.Fatalf("observation = %+v", report.Observations[0])
	}
}

func TestWMIBadPropertyFailsClosed(t *testing.T) {
	manifest := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Probes: []packmanifest.Probe{{
			Parameter: "os.build", Kind: packmanifest.ProbeKindWMIQuery,
			Query:        "SELECT NoSuchProperty FROM Win32_OperatingSystem",
			Output:       &packmanifest.ProbeOutput{Column: 0, Type: "string"},
			Capabilities: []string{"os_read"}, Platforms: []string{"windows"}, Placement: "host",
		}},
	}
	e := &Engine{HostID: "h1", Profile: wmiProfile(true), Loader: fakeLoader{manifest: manifest}}
	report, err := e.Run(context.Background(), hostPlan(hostRequest("os.build", 2)))
	if err != nil {
		t.Fatal(err)
	}
	if report.Observations[0].ErrorCode != supply.ReasonProbeError {
		t.Fatalf("observation = %+v", report.Observations[0])
	}
}
