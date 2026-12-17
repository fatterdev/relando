package wasmrun

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/wasmfixture"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// --- matrix helpers ---

// callImportModule builds a guest that imports one capability entrypoint and
// calls it with zeroed arguments, returning its status from apply.
func callImportModule(field string, argc int) []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, nil),
		wasmfixture.FuncType(wasmfixture.I32Params(argc), []byte{wasmfixture.I32}),
	}
	imports := [][]byte{
		wasmfixture.Import("env", "log", 2),
		wasmfixture.Import("env", "fail", 2),
		wasmfixture.Import("env", field, 3),
	}
	exports := [][]byte{
		wasmfixture.Export("memory", 0x02, 0),
		wasmfixture.Export("alloc", 0x00, 3),
		wasmfixture.Export("apply", 0x00, 4),
	}
	body := &wasmfixture.Builder{}
	for i := 0; i < argc; i++ {
		body.Raw(wasmfixture.I32Const)
		body.S(0)
	}
	body.Raw(wasmfixture.Call, 0x02)
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wasmfixture.AllocBody(), body.B}, nil)
}

// tcpConnectModule builds a guest that connects to a fixed allowlisted target.
func tcpConnectModule(host string, port, tls uint32) []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, nil),
		wasmfixture.FuncType(wasmfixture.I32Params(5), []byte{wasmfixture.I32}),
	}
	imports := [][]byte{
		wasmfixture.Import("env", "log", 2),
		wasmfixture.Import("env", "fail", 2),
		wasmfixture.Import("env", "tcp_connect", 3),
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
	body.S(int32(len(host)))
	body.Raw(wasmfixture.I32Const)
	body.S(int32(port))
	body.Raw(wasmfixture.I32Const)
	body.S(int32(tls))
	body.Raw(wasmfixture.I32Const)
	body.S(2048)
	body.Raw(wasmfixture.Call, 0x02)
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wasmfixture.AllocBody(), body.B},
		[]wasmfixture.Data{{Offset: 1024, Data: []byte(host)}})
}

// hybridWriteModule imports the fs_read+fs_write union but calls fs_write.
func hybridWriteModule() []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, nil),
		wasmfixture.FuncType(wasmfixture.I32Params(6), []byte{wasmfixture.I32}),
	}
	imports := [][]byte{
		wasmfixture.Import("env", "log", 2),
		wasmfixture.Import("env", "fail", 2),
		wasmfixture.Import("env", "fs_read", 3),
		wasmfixture.Import("env", "fs_write", 3),
	}
	exports := [][]byte{
		wasmfixture.Export("memory", 0x02, 0),
		wasmfixture.Export("alloc", 0x00, 4),
		wasmfixture.Export("apply", 0x00, 5),
	}
	body := &wasmfixture.Builder{}
	for i := 0; i < 6; i++ {
		body.Raw(wasmfixture.I32Const)
		body.S(0)
	}
	body.Raw(wasmfixture.Call, 0x03) // env.fs_write
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wasmfixture.AllocBody(), body.B}, nil)
}

// payloadModule logs or fails with a large data segment.
func payloadModule(fail bool, size int) []byte {
	types := [][]byte{
		wasmfixture.FuncType([]byte{wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, []byte{wasmfixture.I32}),
		wasmfixture.FuncType([]byte{wasmfixture.I32, wasmfixture.I32}, nil),
	}
	imports := [][]byte{
		wasmfixture.Import("env", "log", 2),
		wasmfixture.Import("env", "fail", 2),
	}
	exports := [][]byte{
		wasmfixture.Export("memory", 0x02, 0),
		wasmfixture.Export("alloc", 0x00, 2),
		wasmfixture.Export("apply", 0x00, 3),
	}
	body := &wasmfixture.Builder{}
	body.Raw(wasmfixture.I32Const)
	body.S(1024)
	body.Raw(wasmfixture.I32Const)
	body.S(int32(size))
	if fail {
		body.Raw(wasmfixture.Call, 0x01)
	} else {
		body.Raw(wasmfixture.Call, 0x00)
	}
	body.Raw(wasmfixture.I32Const)
	body.S(0)
	body.Raw(wasmfixture.End)
	return wasmfixture.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wasmfixture.AllocBody(), body.B},
		[]wasmfixture.Data{{Offset: 1024, Data: bytes.Repeat([]byte("A"), size)}})
}

type matrixToolRunner struct {
	calls int
	spec  capability.ToolSpec
}

func (r *matrixToolRunner) Run(_ context.Context, spec capability.ToolSpec) (capability.ToolOutput, error) {
	r.calls++
	r.spec = spec
	return capability.ToolOutput{Stdout: []byte("ok")}, nil
}

type matrixStoreHandler struct{ calls int }

func (h *matrixStoreHandler) Exec(context.Context, string, capability.StorePolicy, string, capability.StoreRequest) (capability.StoreResult, error) {
	h.calls++
	return capability.StoreResult{RowsAffected: 1}, nil
}

type matrixHTTPHandler struct {
	calls int
	req   capability.HTTPRequest
}

func (h *matrixHTTPHandler) Do(_ context.Context, _ capability.HTTPPolicy, req capability.HTTPRequest) (capability.HTTPResponse, error) {
	h.calls++
	h.req = req
	return capability.HTTPResponse{Status: 200}, nil
}

type matrixTCPConn struct{ closed bool }

func (c *matrixTCPConn) Read(context.Context, []byte) (int, error) { return 0, io.EOF }
func (c *matrixTCPConn) Write(_ context.Context, data []byte) (int, error) {
	return len(data), nil
}
func (c *matrixTCPConn) Close() error {
	c.closed = true
	return nil
}

type matrixTCPHandler struct{ calls int }

func (h *matrixTCPHandler) Connect(context.Context, capability.TCPPolicy, string, int, bool) (capability.TCPConn, error) {
	h.calls++
	return &matrixTCPConn{}, nil
}

// TestBrokerNegativeMatrix is the deny-by-default regression matrix for every
// capability surface v1 entry: undeclared imports fail instantiation,
// declared-but-ungranted and entry-capability-missing calls return -3 even when
// the other side grants, and a fully granted call reaches the host handler.
func TestBrokerNegativeMatrix(t *testing.T) {
	cases := []struct {
		name       string
		capability packmanifest.Capability
		fixture    string
		code       []byte
	}{
		{"fs_read", packmanifest.CapFSRead, "fs_read.wasm", nil},
		{"fs_write_scoped", packmanifest.CapFSWriteScoped, "fs_write.wasm", nil},
		{"tool_run", packmanifest.CapToolRun, "tool.wasm", nil},
		{"resolve_secret", packmanifest.CapResolveSecret, "secret.wasm", nil},
		{"emit_evidence", packmanifest.CapEmitEvidence, "", callImportModule("evidence_emit", 4)},
		{"store_exec", packmanifest.CapStoreExec, "store.wasm", nil},
		{"net_http", packmanifest.CapNetHTTP, "http.wasm", nil},
		{"net_tcp", packmanifest.CapNetTCP, "tcp.wasm", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code := tc.code
			if code == nil {
				code = fixture(t, tc.fixture)
			}
			capabilities := []packmanifest.Capability{tc.capability}

			t.Run("undeclared import fails instantiation", func(t *testing.T) {
				profile := &capability.Profile{Grant: []string{string(tc.capability)}}
				entry := capability.Entry{ID: "probe", Capabilities: capabilities}
				b := testBroker(t, profile, entry, nil)
				_, err := Invoke(context.Background(), Invocation{
					ExecID:  "exec.matrix.undeclared." + tc.name,
					ExecRev: 1,
					Code:    code,
					Params:  []byte(`{}`),
					Broker:  b,
				})
				if err == nil || !strings.Contains(err.Error(), "instantiate") {
					t.Fatalf("expected undeclared import to fail instantiation, got %v", err)
				}
			})

			t.Run("declared but ungranted returns -3", func(t *testing.T) {
				entry := capability.Entry{ID: "probe", Capabilities: capabilities}
				b := testBroker(t, &capability.Profile{}, entry, nil)
				out, err := Invoke(context.Background(), Invocation{
					ExecID:  "exec.matrix.ungranted." + tc.name,
					ExecRev: 1,
					Code:    code,
					Params:  []byte(`{}`),
					Imports: capabilities,
					Broker:  b,
				})
				if err == nil {
					t.Fatal("expected a nonzero status")
				}
				if out.Status != capability.StatusDenied {
					t.Fatalf("status = %d, want %d", out.Status, capability.StatusDenied)
				}
				if strings.Contains(err.Error(), "instantiate") {
					t.Fatalf("deny stub must not fail instantiation: %v", err)
				}
			})

			t.Run("entry capability missing returns -3 despite host grant", func(t *testing.T) {
				profile := &capability.Profile{Grant: []string{string(tc.capability)}}
				entry := capability.Entry{ID: "probe"} // no entry capability
				b := testBroker(t, profile, entry, nil)
				out, err := Invoke(context.Background(), Invocation{
					ExecID:  "exec.matrix.entry_missing." + tc.name,
					ExecRev: 1,
					Code:    code,
					Params:  []byte(`{}`),
					Imports: capabilities,
					Broker:  b,
				})
				if err == nil {
					t.Fatal("expected a nonzero status")
				}
				if out.Status != capability.StatusDenied {
					t.Fatalf("status = %d, want %d", out.Status, capability.StatusDenied)
				}
			})

			t.Run("granted import is provided", func(t *testing.T) {
				profile := &capability.Profile{Grant: []string{string(tc.capability)}}
				entry := capability.Entry{ID: "probe", Capabilities: capabilities}
				b := testBroker(t, profile, entry, nil)
				out, err := Invoke(context.Background(), Invocation{
					ExecID:  "exec.matrix.granted." + tc.name,
					ExecRev: 1,
					Code:    code,
					Params:  []byte(`{}`),
					Imports: capabilities,
					Broker:  b,
				})
				if err == nil {
					t.Fatal("zeroed arguments should fail in the handler, not succeed")
				}
				if out.Status >= 0 {
					t.Fatalf("status = %d, want negative", out.Status)
				}
				if strings.Contains(err.Error(), "instantiate") {
					t.Fatalf("granted import must instantiate: %v", err)
				}
			})
		})
	}
}

// TestBrokerGrantedPathsReachHandlers proves the positive half of the matrix:
// when both the entry and the host grant a capability, the call reaches the
// host implementation (fs/tool/secret/evidence directly, store/http/tcp via a
// fake handler).
func TestBrokerGrantedPathsReachHandlers(t *testing.T) {
	t.Run("fs_read", func(t *testing.T) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "file.txt"), []byte("hello"), 0o600); err != nil {
			t.Fatal(err)
		}
		profile := &capability.Profile{Grant: []string{"fs_read"}, FS: capability.FSConfig{Roots: map[string]string{"app": root}}}
		b := testBroker(t, profile, capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}, nil)
		data, err := b.FSRead("app", "file.txt")
		if err != nil || string(data) != "hello" {
			t.Fatalf("FSRead = %q, %v", data, err)
		}
	})

	t.Run("fs_write_scoped", func(t *testing.T) {
		root := t.TempDir()
		profile := &capability.Profile{Grant: []string{"fs_write_scoped"}, FS: capability.FSConfig{Roots: map[string]string{"app": root}}}
		b := testBroker(t, profile, capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSWriteScoped}}, nil)
		if err := b.FSWrite("app", "out.txt", []byte("written")); err != nil {
			t.Fatalf("FSWrite: %v", err)
		}
		if data, err := os.ReadFile(filepath.Join(root, "out.txt")); err != nil || string(data) != "written" {
			t.Fatalf("written file = %q, %v", data, err)
		}
	})

	t.Run("tool_run", func(t *testing.T) {
		root := t.TempDir()
		policy := capability.ToolPolicy{
			Path:           filepath.Join(root, "tool.exe"),
			FixedArgs:      []string{"-X"},
			AllowFlags:     []string{"-c"},
			Timeout:        "5s",
			MaxOutputBytes: 64,
		}
		profile := &capability.Profile{
			Grant: []string{"tool_run"},
			Tools: map[string]capability.ToolPolicy{"psql": policy},
		}
		runner := &matrixToolRunner{}
		b := capability.NewBroker(capability.BrokerOptions{
			Profile:    profile,
			Entry:      capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapToolRun}},
			ToolRunner: runner,
			Logf:       func(string, ...any) {},
		})
		out, err := b.RunTool(context.Background(), "psql", []string{"-c", "select 1"})
		if err != nil || string(out) != "ok" {
			t.Fatalf("RunTool = %q, %v", out, err)
		}
		if runner.calls != 1 {
			t.Fatalf("tool runner calls = %d, want 1", runner.calls)
		}
	})

	t.Run("resolve_secret", func(t *testing.T) {
		profile := &capability.Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
		entry := capability.Entry{
			ID:           "probe",
			Capabilities: []packmanifest.Capability{packmanifest.CapResolveSecret},
			Secrets:      []string{"dbCred"},
			Params:       map[string]any{"credentials": map[string]any{"secretRef": "dbCred"}},
		}
		b := testBroker(t, profile, entry, map[string]string{"dbCred": "TOP_SECRET_VALUE_999"})
		value, err := b.Secret("dbCred")
		if err != nil || value != "TOP_SECRET_VALUE_999" {
			t.Fatalf("Secret = %q, %v", value, err)
		}
	})

	t.Run("emit_evidence", func(t *testing.T) {
		profile := &capability.Profile{Grant: []string{"emit_evidence"}}
		b := testBroker(t, profile, capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapEmitEvidence}}, nil)
		ref, err := b.EmitEvidence("apply-log", []byte("evidence"))
		if err != nil || ref.Hash == "" {
			t.Fatalf("EmitEvidence = %+v, %v", ref, err)
		}
	})

	t.Run("store_exec", func(t *testing.T) {
		handler := &matrixStoreHandler{}
		profile := &capability.Profile{
			Grant:  []string{"store_exec"},
			Stores: map[string]capability.StorePolicy{"appdb": {Driver: "sqlite", DSNSecret: "dbDsn"}},
		}
		entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapStoreExec}}
		b := capability.NewBroker(capability.BrokerOptions{
			Profile:      profile,
			Entry:        entry,
			Secrets:      map[string]string{"dbDsn": "file:test.db"},
			StoreHandler: handler,
			Logf:         func(string, ...any) {},
		})
		out, err := Invoke(context.Background(), Invocation{
			ExecID:  "exec.matrix.store",
			ExecRev: 1,
			Code:    storeExecModule("appdb", `{"statements":[]}`),
			Params:  []byte(`{}`),
			Imports: []packmanifest.Capability{packmanifest.CapStoreExec},
			Broker:  b,
		})
		if handler.calls != 1 {
			t.Fatalf("store handler calls = %d, want 1 (err=%v)", handler.calls, err)
		}
		if err == nil || out.Status <= 0 {
			t.Fatalf("expected the two-call response size, status=%d err=%v", out.Status, err)
		}
	})

	t.Run("net_http", func(t *testing.T) {
		handler := &matrixHTTPHandler{}
		profile := &capability.Profile{Grant: []string{"net_http"}}
		entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapNetHTTP}}
		b := capability.NewBroker(capability.BrokerOptions{
			Profile:     profile,
			Entry:       entry,
			HTTPHandler: handler,
			Logf:        func(string, ...any) {},
		})
		_, err := Invoke(context.Background(), Invocation{
			ExecID:  "exec.matrix.http",
			ExecRev: 1,
			Code:    fixture(t, "demo_http_request.wasm"),
			Params:  []byte(`{}`),
			Imports: []packmanifest.Capability{packmanifest.CapNetHTTP},
			Broker:  b,
		})
		if err != nil {
			t.Fatalf("http handler invocation failed: %v", err)
		}
		if handler.calls != 1 {
			t.Fatalf("http handler calls = %d, want 1", handler.calls)
		}
		if handler.req.Method != "POST" || !strings.Contains(handler.req.URL, "127.0.0.1:19090") {
			t.Fatalf("http handler request = %+v", handler.req)
		}
	})

	t.Run("net_tcp", func(t *testing.T) {
		handler := &matrixTCPHandler{}
		profile := &capability.Profile{
			Grant: []string{"net_tcp"},
			Net: capability.NetConfig{TCP: capability.TCPPolicy{
				Allow:    []capability.TCPAllow{{Host: "device.local", Port: 9000}},
				MaxConns: 2,
				MaxBytes: 1024,
				Timeout:  "5s",
			}},
		}
		entry := capability.Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapNetTCP}}
		b := capability.NewBroker(capability.BrokerOptions{
			Profile:    profile,
			Entry:      entry,
			TCPHandler: handler,
			Logf:       func(string, ...any) {},
		})
		_, err := Invoke(context.Background(), Invocation{
			ExecID:  "exec.matrix.tcp",
			ExecRev: 1,
			Code:    tcpConnectModule("device.local", 9000, 0),
			Params:  []byte(`{}`),
			Imports: []packmanifest.Capability{packmanifest.CapNetTCP},
			Broker:  b,
		})
		if err != nil {
			t.Fatalf("tcp handler invocation failed: %v", err)
		}
		if handler.calls != 1 {
			t.Fatalf("tcp handler calls = %d, want 1", handler.calls)
		}
	})
}

// TestBrokerHybridModulePerCallCheck proves the hybrid-module rule: a module
// may import the union of capabilities, but each call is checked against the
// current entry's declared subset.
func TestBrokerHybridModulePerCallCheck(t *testing.T) {
	profile := &capability.Profile{Grant: []string{"fs_read", "fs_write_scoped"}}
	entry := capability.Entry{
		ID:           "hybrid",
		Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}, // fs_write not declared
	}
	b := testBroker(t, profile, entry, nil)
	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.hybrid",
		ExecRev: 1,
		Code:    hybridWriteModule(),
		Params:  []byte(`{}`),
		Imports: []packmanifest.Capability{packmanifest.CapFSRead, packmanifest.CapFSWriteScoped},
		Broker:  b,
	})
	if err == nil {
		t.Fatal("expected the undeclared per-entry capability to be denied")
	}
	if out.Status != capability.StatusDenied {
		t.Fatalf("status = %d, want %d", out.Status, capability.StatusDenied)
	}
	if strings.Contains(err.Error(), "instantiate") {
		t.Fatalf("hybrid union imports must instantiate: %v", err)
	}
}

// TestBrokerLogAndFailCaps verifies captured log/fail payloads are truncated to
// the 4 KiB cap (the result cap is covered by TestBrokerResultCap).
func TestBrokerLogAndFailCaps(t *testing.T) {
	const size = capability.MaxLogBytes + 1024
	b := testBroker(t, &capability.Profile{}, capability.Entry{}, nil)
	out, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.log_cap",
		ExecRev: 1,
		Code:    payloadModule(false, size),
		Params:  []byte(`{}`),
		Broker:  b,
	})
	if err != nil {
		t.Fatalf("log invocation: %v", err)
	}
	if len(out.Logs) != 1 {
		t.Fatalf("logs = %d, want 1", len(out.Logs))
	}
	if len(out.Logs[0]) != capability.MaxLogBytes {
		t.Fatalf("log length = %d, want %d", len(out.Logs[0]), capability.MaxLogBytes)
	}

	b2 := testBroker(t, &capability.Profile{}, capability.Entry{}, nil)
	out2, err := Invoke(context.Background(), Invocation{
		ExecID:  "exec.fail_cap",
		ExecRev: 1,
		Code:    payloadModule(true, size),
		Params:  []byte(`{}`),
		Broker:  b2,
	})
	if err != nil {
		t.Fatalf("fail invocation: %v", err)
	}
	if len(out2.Fail) != capability.MaxFailBytes {
		t.Fatalf("fail length = %d, want %d", len(out2.Fail), capability.MaxFailBytes)
	}
}
