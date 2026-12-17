package wasmrun

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/wasmfixture"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// secretCallModule builds a module importing env.log/env.fail/env.secret_get
// and calling secret_get(name, buf, bufLen) with the name stored at 1024.
func secretCallModule(name string, bufPtr, bufLen uint32, log bool) []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),                  // alloc
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}), // apply
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, nil),                     // log/fail
		wasmfixture.FuncType(wasmfixture.I32Params(4), []byte{wasmfixture.I32}),                 // secret_get
	}
	imports := [][]byte{
		wasmfixture.Import("env", "log", 2),
		wasmfixture.Import("env", "fail", 2),
		wasmfixture.Import("env", "secret_get", 3),
	}
	exports := [][]byte{
		wasmfixture.Export("memory", 0x02, 0),
		wasmfixture.Export("alloc", 0x00, 3),
		wasmfixture.Export("apply", 0x00, 4),
	}
	body := &wasmfixture.Builder{}
	body.Raw(wasmfixture.I32Const)
	body.S(1024)
	body.Raw(wasmfixture.I32Const)
	body.S(int32(len(name)))
	body.Raw(wasmfixture.I32Const)
	body.S(int32(bufPtr))
	body.Raw(wasmfixture.I32Const)
	body.S(int32(bufLen))
	body.Raw(wasmfixture.Call, 0x02)
	if log {
		// Keep the returned length on the stack while logging the buffer.
		body.Raw(wasmfixture.I32Const)
		body.S(2048)
		body.Raw(wasmfixture.I32Const)
		body.S(256)
		body.Raw(wasmfixture.Call, 0x00)
	}
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wasmfixture.AllocBody(), body.B}, []wasmfixture.Data{{Offset: 1024, Data: []byte(name)}})
}

// resultSizeModule calls env.result(0, size) and returns its status.
func resultSizeModule(size uint32) []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, nil),
	}
	imports := [][]byte{
		wasmfixture.Import("env", "log", 2),
		wasmfixture.Import("env", "fail", 2),
		wasmfixture.Import("env", "result", 1),
	}
	exports := [][]byte{
		wasmfixture.Export("memory", 0x02, 0),
		wasmfixture.Export("alloc", 0x00, 3),
		wasmfixture.Export("apply", 0x00, 4),
	}
	body := &wasmfixture.Builder{}
	body.Raw(wasmfixture.I32Const)
	body.S(0)
	body.Raw(wasmfixture.I32Const)
	body.S(int32(size))
	body.Raw(wasmfixture.Call, 0x02)
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wasmfixture.AllocBody(), body.B}, nil)
}

// namedModule exports alloc plus a custom entrypoint with the apply signature.
func namedModule(export string) []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}),
	}
	exports := [][]byte{
		wasmfixture.Export("memory", 0x02, 0),
		wasmfixture.Export("alloc", 0x00, 0),
		wasmfixture.Export(export, 0x00, 1),
	}
	body := &wasmfixture.Builder{}
	body.Raw(wasmfixture.I32Const)
	body.S(0)
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, nil, []uint32{0, 1}, 1, exports, [][]byte{wasmfixture.AllocBody(), body.B}, nil)
}

// memoryMinModule declares an initial memory above the 16 MiB cap.
func memoryMinModule(pages uint32) []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}),
	}
	exports := [][]byte{
		wasmfixture.Export("memory", 0x02, 0),
		wasmfixture.Export("alloc", 0x00, 0),
		wasmfixture.Export("apply", 0x00, 1),
	}
	body := &wasmfixture.Builder{}
	body.Raw(wasmfixture.I32Const)
	body.S(0)
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, nil, []uint32{0, 1}, pages, exports, [][]byte{wasmfixture.AllocBody(), body.B}, nil)
}

// storeExecModule calls env.store_exec(profile, req, resp) with the profile
// name and request JSON stored in memory.
func storeExecModule(profileName, request string) []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, nil),
		wasmfixture.FuncType(wasmfixture.I32Params(6), []byte{wasmfixture.I32}), // store_exec
	}
	imports := [][]byte{
		wasmfixture.Import("env", "log", 2),
		wasmfixture.Import("env", "fail", 2),
		wasmfixture.Import("env", "store_exec", 3),
	}
	exports := [][]byte{
		wasmfixture.Export("memory", 0x02, 0),
		wasmfixture.Export("alloc", 0x00, 3),
		wasmfixture.Export("apply", 0x00, 4),
	}
	body := &wasmfixture.Builder{}
	body.Raw(wasmfixture.I32Const)
	body.S(1024)
	body.Raw(wasmfixture.I32Const)
	body.S(int32(len(profileName)))
	body.Raw(wasmfixture.I32Const)
	body.S(2048)
	body.Raw(wasmfixture.I32Const)
	body.S(int32(len(request)))
	body.Raw(wasmfixture.I32Const)
	body.S(0)
	body.Raw(wasmfixture.I32Const)
	body.S(0)
	body.Raw(wasmfixture.Call, 0x02)
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wasmfixture.AllocBody(), body.B}, []wasmfixture.Data{
		{Offset: 1024, Data: []byte(profileName)},
		{Offset: 2048, Data: []byte(request)},
	})
}

func testBroker(t *testing.T, profile *capability.Profile, entry capability.Entry, secrets map[string]string) *capability.Broker {
	t.Helper()
	return capability.NewBroker(capability.BrokerOptions{
		Profile:  profile,
		Entry:    entry,
		Secrets:  secrets,
		Evidence: capability.NewEvidenceStore(t.TempDir()),
		Logf:     func(string, ...any) {},
	})
}

func secretEntry() capability.Entry {
	return capability.Entry{
		ID:           "handler",
		Op:           "store_publish",
		Capabilities: []packmanifest.Capability{packmanifest.CapResolveSecret},
		Secrets:      []string{"dbCred"},
		Params: map[string]any{
			"credentials": map[string]any{"secretRef": "dbCred"},
		},
	}
}

// --- ABI tests ---

func TestBrokerDenyStubReturnsMinusThree(t *testing.T) {
	profile := &capability.Profile{} // default deny
	entry := capability.Entry{ID: "deny", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	b := testBroker(t, profile, entry, nil)

	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.deny_probe",
		ExecRev: 1,
		Code:    fixture(t, "deny_probe.wasm"),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
		Broker:  b,
	})
	if err == nil {
		t.Fatal("expected nonzero status")
	}
	if out.Status != capability.StatusDenied {
		t.Fatalf("status = %d, want %d", out.Status, capability.StatusDenied)
	}
	if strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("deny stub must not fail instantiation: %v", err)
	}
}

func TestBrokerUndeclaredImportFailsInstantiation(t *testing.T) {
	profile := &capability.Profile{Grant: []string{"fs_read"}}
	entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	b := testBroker(t, profile, entry, nil)

	_, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.bad_import",
		ExecRev: 1,
		Code:    fixture(t, "bad_import.wasm"),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
		Broker:  b,
	})
	if err == nil || !strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("expected undeclared import to fail instantiation, got %v", err)
	}
}

func TestBrokerTwoCallSecretSizeProbe(t *testing.T) {
	value := "TOP_SECRET_VALUE_999"
	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	b := testBroker(t, profile, secretEntry(), map[string]string{"dbCred": value})

	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.secret_probe",
		ExecRev: 1,
		Code:    secretCallModule("dbCred", 0, 0, false),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapResolveSecret},
		Broker:  b,
	})
	// The size probe returns the secret length as the apply status, which is
	// intentionally nonzero; the host must not treat it as a trap.
	if err == nil {
		t.Fatal("expected nonzero status from the size probe")
	}
	if out.Status != int32(len(value)) {
		t.Fatalf("size probe status = %d, want %d", out.Status, len(value))
	}
}

func TestBrokerTwoCallSecretReadRedactsLogs(t *testing.T) {
	value := "TOP_SECRET_VALUE_999"
	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	b := testBroker(t, profile, secretEntry(), map[string]string{"dbCred": value})

	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.secret_echo",
		ExecRev: 1,
		Code:    secretCallModule("dbCred", 2048, 256, true),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapResolveSecret},
		Broker:  b,
	})
	if err == nil {
		t.Fatal("expected nonzero status from the read probe")
	}
	if out.Status != int32(len(value)) {
		t.Fatalf("read status = %d, want %d", out.Status, len(value))
	}
	joined := strings.Join(out.Logs, "\n")
	if strings.Contains(joined, value) {
		t.Fatalf("secret leaked into captured logs: %q", joined)
	}
	if !strings.Contains(joined, capability.Redacted) {
		t.Fatalf("expected redaction marker in logs, got %q", joined)
	}
}

func TestBrokerProvidesEveryDeclaredImport(t *testing.T) {
	cases := []struct {
		fixture    string
		capability packmanifest.Capability
		wantStatus bool // true when the zeroed call must return a negative status
	}{
		{"fs_read.wasm", packmanifest.CapFSRead, true},
		{"fs_write.wasm", packmanifest.CapFSWriteScoped, true},
		{"secret.wasm", packmanifest.CapResolveSecret, true},
		{"tool.wasm", packmanifest.CapToolRun, true},
		{"store.wasm", packmanifest.CapStoreExec, true},
		{"http.wasm", packmanifest.CapNetHTTP, true},
		{"tcp.wasm", packmanifest.CapNetTCP, true},
		{"log_only.wasm", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			profile := &capability.Profile{}
			entry := capability.Entry{ID: "probe"}
			var imports []packmanifest.Capability
			if tc.capability != "" {
				profile.Grant = []string{string(tc.capability)}
				entry.Capabilities = []packmanifest.Capability{tc.capability}
				imports = []packmanifest.Capability{tc.capability}
			}
			b := testBroker(t, profile, entry, nil)
			out, err := Invoke(context.Background(), Invocation{
				ExecID:  "exec." + tc.fixture,
				ExecRev: 1,
				Code:    fixture(t, tc.fixture),
				Params:  []byte(`{}`),
				Imports: imports,
				Broker:  b,
			})
			if err != nil && strings.Contains(err.Error(), "instantiate") {
				t.Fatalf("declared import not provided by broker: %v", err)
			}
			if tc.wantStatus && out.Status >= 0 {
				t.Fatalf("zeroed capability call status = %d, want negative", out.Status)
			}
			if !tc.wantStatus && err != nil {
				t.Fatalf("mandatory-only fixture failed: %v", err)
			}
		})
	}
}

func TestBrokerDenyStubsForAllCapabilities(t *testing.T) {
	cases := []struct {
		fixture    string
		capability packmanifest.Capability
	}{
		{"deny_probe.wasm", packmanifest.CapFSRead},
		{"fs_write.wasm", packmanifest.CapFSWriteScoped},
		{"secret.wasm", packmanifest.CapResolveSecret},
		{"tool.wasm", packmanifest.CapToolRun},
		{"store.wasm", packmanifest.CapStoreExec},
		{"http.wasm", packmanifest.CapNetHTTP},
		{"tcp.wasm", packmanifest.CapNetTCP},
	}
	for _, tc := range cases {
		t.Run(tc.fixture, func(t *testing.T) {
			// The entry declares the capability but the host grants nothing.
			entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{tc.capability}}
			b := testBroker(t, &capability.Profile{}, entry, nil)
			out, err := Invoke(context.Background(), Invocation{
				ExecID:  "exec.deny." + tc.fixture,
				ExecRev: 1,
				Code:    fixture(t, tc.fixture),
				Params:  []byte(`{}`),
				Imports: []packmanifest.Capability{tc.capability},
				Broker:  b,
			})
			if err == nil {
				t.Fatal("expected nonzero status")
			}
			if out.Status != capability.StatusDenied {
				t.Fatalf("status = %d, want %d", out.Status, capability.StatusDenied)
			}
			if strings.Contains(err.Error(), "instantiate") {
				t.Fatalf("deny stub must not fail instantiation: %v", err)
			}
		})
	}
}

func TestLegacyRunHasMandatoryOnlyImports(t *testing.T) {
	_, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.result_writer",
		ExecRev: 1,
		Code:    fixture(t, "result_writer.wasm"),
		Params:  []byte(`{}`),
	})
	if err == nil || !strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("legacy runtime must not provide env.result: %v", err)
	}
}

func TestBrokerFailCaptureRedacted(t *testing.T) {
	value := "fail"
	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	b := testBroker(t, profile, secretEntry(), map[string]string{"dbCred": value})

	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.fail",
		ExecRev: 1,
		Code:    fixture(t, "apply_fail.wasm"),
		Params:  []byte(`{}`),
		Broker:  b,
	})
	if err == nil {
		t.Fatal("expected nonzero status")
	}
	if out.Fail != capability.Redacted {
		t.Fatalf("fail capture = %q, want %q", out.Fail, capability.Redacted)
	}
	if strings.Contains(err.Error(), "status=1: "+value) {
		t.Fatalf("secret leaked into error message: %v", err)
	}
}

func TestBrokerResultCaptureRedacted(t *testing.T) {
	value := `{"ok":1}`
	profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	b := testBroker(t, profile, secretEntry(), map[string]string{"dbCred": value})

	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.result_writer",
		ExecRev: 1,
		Code:    fixture(t, "result_writer.wasm"),
		Params:  []byte(`{}`),
		Broker:  b,
	})
	if err != nil {
		t.Fatalf("Invoke: %v", err)
	}
	if string(out.Result) != capability.Redacted {
		t.Fatalf("result = %q, want %q", out.Result, capability.Redacted)
	}
}

func TestBrokerResultCap(t *testing.T) {
	b := testBroker(t, &capability.Profile{}, capability.Entry{}, nil)
	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.result_cap",
		ExecRev: 1,
		Code:    resultSizeModule(65537),
		Params:  []byte(`{}`),
		Broker:  b,
	})
	if err == nil || out.Status != capability.StatusLimitExceeded {
		t.Fatalf("status = %d, err = %v; want %d", out.Status, err, capability.StatusLimitExceeded)
	}

	b2 := capability.NewBroker(capability.BrokerOptions{
		Profile:        &capability.Profile{},
		MaxResultBytes: 4,
		Logf:           func(string, ...any) {},
	})
	out2, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.result_cap_small",
		ExecRev: 1,
		Code:    resultSizeModule(5),
		Params:  []byte(`{}`),
		Broker:  b2,
	})
	if err == nil || out2.Status != capability.StatusLimitExceeded {
		t.Fatalf("small cap status = %d, err = %v", out2.Status, err)
	}
}

func TestBrokerStoreUnavailableUntilRegistered(t *testing.T) {
	profile := &capability.Profile{
		Grant:  []string{"store_exec"},
		Stores: map[string]capability.StorePolicy{"appdb": {Driver: "sqlite", DSNSecret: "dbDsn"}},
	}
	entry := capability.Entry{ID: "store", Capabilities: []packmanifest.Capability{packmanifest.CapStoreExec}}
	b := testBroker(t, profile, entry, nil)
	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.store",
		ExecRev: 1,
		Code:    storeExecModule("appdb", `{"statements":[]}`),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapStoreExec},
		Broker:  b,
	})
	if err == nil || out.Status != capability.StatusUnavailable {
		t.Fatalf("status = %d, err = %v; want %d", out.Status, err, capability.StatusUnavailable)
	}
}

type fakeStoreHandler struct{}

func (fakeStoreHandler) Exec(context.Context, string, capability.StorePolicy, string, capability.StoreRequest) (capability.StoreResult, error) {
	return capability.StoreResult{RowsAffected: 1}, nil
}

func TestBrokerStoreRegistrationHook(t *testing.T) {
	capability.RegisterStoreHandler(fakeStoreHandler{})
	defer capability.RegisterStoreHandler(nil)

	profile := &capability.Profile{
		Grant:  []string{"store_exec"},
		Stores: map[string]capability.StorePolicy{"appdb": {Driver: "sqlite", DSNSecret: "dbDsn"}},
	}
	entry := capability.Entry{ID: "store", Capabilities: []packmanifest.Capability{packmanifest.CapStoreExec}}
	b := testBroker(t, profile, entry, map[string]string{"dbDsn": "file:test.db"})
	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.store_ok",
		ExecRev: 1,
		Code:    storeExecModule("appdb", `{"statements":[]}`),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapStoreExec},
		Broker:  b,
	})
	if err == nil {
		t.Fatal("expected nonzero status from the store size probe")
	}
	if out.Status <= 0 {
		t.Fatalf("expected two-call size for store response, status = %d", out.Status)
	}
}

func TestInvokeTimeout(t *testing.T) {
	_, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.spin",
		ExecRev: 1,
		Code:    fixture(t, "spin.wasm"),
		Params:  []byte(`{}`),
		Timeout: 100 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected timeout failure")
	}
}

func TestInvokeTrap(t *testing.T) {
	_, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.trap",
		ExecRev: 1,
		Code:    fixture(t, "trap.wasm"),
		Params:  []byte(`{}`),
	})
	if err == nil || !strings.Contains(err.Error(), "trap") {
		t.Fatalf("expected trap failure, got %v", err)
	}
}

func TestInvokeMemoryCap(t *testing.T) {
	_, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.memory",
		ExecRev: 1,
		Code:    memoryMinModule(MaxMemoryPages + 1),
		Params:  []byte(`{}`),
	})
	if err == nil {
		t.Fatal("expected memory cap failure")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "memory") {
		t.Fatalf("expected memory limit error, got %v", err)
	}
}

func TestInvokeNamedEntrypoint(t *testing.T) {
	out, err := Invoke(context.Background(), Invocation{
		ExecID:     "exec.named",
		ExecRev:    1,
		Entrypoint: "handle_custom",
		Code:       namedModule("handle_custom"),
		Params:     []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("named entrypoint failed: %v", err)
	}
	if out.Status != 0 {
		t.Fatalf("status = %d", out.Status)
	}
	_, err = Invoke(context.Background(), Invocation{
		ExecID:  "exec.named_default",
		ExecRev: 1,
		Code:    namedModule("handle_custom"),
		Params:  []byte(`{}`),
	})
	if err == nil || !strings.Contains(err.Error(), "missing required export apply") {
		t.Fatalf("expected default apply export failure, got %v", err)
	}
}

func TestHandlerExecutionGate(t *testing.T) {
	t.Setenv(capability.EnvPackHandlers, "")
	if _, err := InvokeHandler(context.Background(), Invocation{
		ExecID:  "exec.gated",
		ExecRev: 1,
		Code:    fixture(t, "apply_ok.wasm"),
		Params:  []byte(`{}`),
	}); err == nil || !strings.Contains(err.Error(), capability.EnvPackHandlers) {
		t.Fatalf("expected feature gate failure, got %v", err)
	}

	t.Setenv(capability.EnvPackHandlers, "1")
	if _, err := InvokeHandler(context.Background(), Invocation{
		ExecID:  "exec.gated",
		ExecRev: 1,
		Code:    fixture(t, "apply_ok.wasm"),
		Params:  []byte(`{}`),
	}); err != nil {
		t.Fatalf("expected gated handler success, got %v", err)
	}
}

func TestInvokeImportsRequireBroker(t *testing.T) {
	_, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.no_broker",
		ExecRev: 1,
		Code:    fixture(t, "fs_read.wasm"),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead},
	})
	if err == nil || !strings.Contains(err.Error(), "require a broker") {
		t.Fatalf("expected broker requirement, got %v", err)
	}
}
