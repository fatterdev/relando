package store

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
)

func jsonObjectKeys(t *testing.T, raw any) []string {
	t.Helper()
	obj, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("not a JSON object: %v", raw)
	}
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// TestProvidesFromManifestJSONContract locks the Agent-facing provides shape:
// provides {handlers, ops, executors, probes}; handlers {id, op, match,
// capabilities}; ops/executors {id, capabilities}.
func TestProvidesFromManifestJSONContract(t *testing.T) {
	m := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.acme.dbmodel",
		Rev:        3,
		Handlers: []packmanifest.Handler{
			{ID: "publish", Op: "store_publish", Match: map[string]string{"packageFormat": "declarative_model"}, Capabilities: []string{"store_exec"}},
			{ID: "sync", Op: "sync_tree"},
		},
		Ops:       []packmanifest.OpEntry{{ID: "ext.acme.dbmodel:lint", Capabilities: []string{"fs_read"}}},
		Executors: []packmanifest.ExecutorEntry{{ID: "ext.acme.dbmodel:engine"}},
	}
	raw, err := json.Marshal(ProvidesFromManifest(m))
	if err != nil {
		t.Fatalf("marshal provides: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal provides: %v", err)
	}
	if got, want := jsonObjectKeys(t, doc), []string{"executors", "handlers", "ops", "probes"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("provides keys = %v, want %v", got, want)
	}
	handlers := doc["handlers"].([]any)
	if len(handlers) != 2 {
		t.Fatalf("handlers len = %d, want 2", len(handlers))
	}
	if got, want := jsonObjectKeys(t, handlers[0]), []string{"capabilities", "id", "match", "op"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("handler keys = %v, want %v", got, want)
	}
	if got := handlers[1].(map[string]any)["match"]; !reflect.DeepEqual(got, map[string]any{}) {
		t.Fatalf("empty handler match = %v, want {}", got)
	}
	if got := handlers[1].(map[string]any)["capabilities"]; !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("empty handler capabilities = %v, want []", got)
	}
	ops := doc["ops"].([]any)
	if got, want := jsonObjectKeys(t, ops[0]), []string{"capabilities", "id"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("op keys = %v, want %v", got, want)
	}
	executors := doc["executors"].([]any)
	if got, want := jsonObjectKeys(t, executors[0]), []string{"capabilities", "id"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("executor keys = %v, want %v", got, want)
	}
	if got := executors[0].(map[string]any)["capabilities"]; !reflect.DeepEqual(got, []any{}) {
		t.Fatalf("empty executor capabilities = %v, want []", got)
	}
}

func TestSynthesizedProvidesLegacyPack(t *testing.T) {
	p := SynthesizedProvides("ext.acme.legacy")
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal synthesized provides: %v", err)
	}
	if strings.Contains(string(raw), "null") {
		t.Fatalf("synthesized provides contains null: %s", raw)
	}
	if len(p.Handlers) != 0 || len(p.Ops) != 0 || len(p.Executors) != 1 {
		t.Fatalf("synthesized provides shape = %+v", p)
	}
	if p.Executors[0].ID != "ext.acme.legacy" {
		t.Fatalf("synthesized executor = %q, want pack id", p.Executors[0].ID)
	}
}

func TestMergeCapabilitiesStableOrder(t *testing.T) {
	got := mergeCapabilities(
		[]string{"store_exec", "fs_read"},
		[]string{"net_tcp", "fs_read", "forward_cap"},
	)
	want := []string{"fs_read", "store_exec", "net_tcp", "forward_cap"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mergeCapabilities = %v, want %v", got, want)
	}
}

func TestBuildExtensionManifestRejectsRegistryMismatch(t *testing.T) {
	m := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersion,
		ID:         "ext.acme.pack",
		Rev:        2,
	}
	if _, err := BuildExtensionManifest("ext.acme.pack", 1, m); err == nil || !strings.Contains(err.Error(), "does not match registry") {
		t.Fatalf("BuildExtensionManifest rev mismatch = %v, want registry mismatch error", err)
	}
	if _, err := BuildExtensionManifest("ext.acme.other", 2, m); err == nil || !strings.Contains(err.Error(), "does not match registry") {
		t.Fatalf("BuildExtensionManifest id mismatch = %v, want registry mismatch error", err)
	}
}

func TestBuildExtensionManifestPersistsProbePlatforms(t *testing.T) {
	m := packmanifest.Manifest{
		APIVersion: packmanifest.APIVersionV2, ID: "ext.demo.probe", Rev: 1,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2, Kind: "probe",
		Capabilities: []string{"os_read"},
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID: "os.build", SchemaVersion: 1, Type: "string",
		}}},
		Probes: []packmanifest.Probe{{
			Parameter: "os.build", Kind: "wmi_query",
			Query:        "SELECT Version FROM Win32_OperatingSystem",
			Output:       &packmanifest.ProbeOutput{Column: 0, Type: "string"},
			Capabilities: []string{"os_read"},
		}},
	}
	row, err := BuildExtensionManifest("ext.demo.probe", 1, m)
	if err != nil {
		t.Fatalf("BuildExtensionManifest: %v", err)
	}
	var provides PackProvides
	if err := json.Unmarshal(row.ProvidesJSON, &provides); err != nil {
		t.Fatalf("unmarshal provides: %v", err)
	}
	if len(provides.Probes) != 1 || !reflect.DeepEqual(provides.Probes[0].Platforms, []string{"windows"}) {
		t.Fatalf("probe platforms = %+v, want [windows]", provides.Probes)
	}
	if provides.Probes[0].Kind != "wmi_query" || provides.Probes[0].Capabilities[0] != "os_read" {
		t.Fatalf("probe projection = %+v", provides.Probes[0])
	}
}
