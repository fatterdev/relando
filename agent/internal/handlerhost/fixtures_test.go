package handlerhost

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	wf "github.com/fatterdev/relando/agent/internal/wasmfixture"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// --- test child re-exec ---

const envTestChild = "RELANDO_HANDLER_HOST_TEST_CHILD"

func TestMain(m *testing.M) {
	if mode := os.Getenv(envTestChild); mode != "" {
		os.Exit(runTestChild(mode))
	}
	os.Exit(m.Run())
}

// runTestChild drives the fake/real child modes of the test binary.
func runTestChild(mode string) int {
	switch mode {
	case "real":
		Main() // runs the full child loop and exits
		return 0
	case "crash":
		fmt.Fprintln(os.Stderr, "handler-host test child: crash before handshake")
		return 9
	case "badframe":
		_, _ = os.Stdout.Write([]byte{0xff, 0xff, 0xff, 0xff, 0x01})
		time.Sleep(20 * time.Second)
		return 0
	case "handshake-mismatch":
		fw := newFrameWriter(os.Stdout)
		_ = fw.writeJSON(FrameHello, HelloMsg{Type: "hello", Protocol: 999, AgentAPI: AgentAPI, GuestABI: GuestABI, Build: BuildID()})
		time.Sleep(5 * time.Second)
		return 0
	case "cancelaware":
		fr := newFrameReader(os.Stdin)
		fw := newFrameWriter(os.Stdout)
		if err := fw.writeJSON(FrameHello, HelloMsg{Type: "hello", Protocol: ProtocolVersion, AgentAPI: AgentAPI, GuestABI: GuestABI, Build: BuildID()}); err != nil {
			return 1
		}
		if _, _, err := fr.readWithTimeout(handshakeTimeout); err != nil {
			return 1
		}
		for {
			t, _, err := fr.read()
			if err != nil {
				return 0 // EOF is the parent cancel
			}
			if t == FrameCancel {
				return 0
			}
		}
	case "ignoreall":
		fr := newFrameReader(os.Stdin)
		fw := newFrameWriter(os.Stdout)
		if err := fw.writeJSON(FrameHello, HelloMsg{Type: "hello", Protocol: ProtocolVersion, AgentAPI: AgentAPI, GuestABI: GuestABI, Build: BuildID()}); err != nil {
			return 1
		}
		if _, _, err := fr.readWithTimeout(handshakeTimeout); err != nil {
			return 1
		}
		time.Sleep(30 * time.Second)
		return 0
	default:
		if code, ok := runCanaryChild(mode); ok {
			return code
		}
		if code, ok := runSandboxProbeChild(mode); ok {
			return code
		}
		fmt.Fprintf(os.Stderr, "handler-host test child: unknown mode %q\n", mode)
		return 1
	}
}

// testHost returns a Host that re-executes the test binary as the real child.
// RELANDO_HANDLER_HOST_TEST_BINARY points the host at the shipped
// relando-handler-host binary instead (used for packaging checks).
func testHost(t *testing.T) *Host {
	t.Helper()
	requireFullSandbox(t)
	mb := DefaultMemoryLimitMB
	if raw := os.Getenv("RELANDO_TEST_HANDLER_MEMORY_MB"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			mb = n
		}
	}
	host := &Host{
		Path:          os.Args[0],
		Env:           []string{envTestChild + "=real"},
		MemoryLimitMB: mb,
		Logf:          func(string, ...any) {},
	}
	if path := os.Getenv("RELANDO_HANDLER_HOST_TEST_BINARY"); path != "" {
		host.Path = path
		host.Env = nil
	}
	if path := os.Getenv("RELANDO_TEST_HANDLER_STDERR"); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		host.Stderr = f
	}
	return host
}

// fakeHost runs one of the fake child modes through a Host.
func fakeHost(t *testing.T, mode string) *Host {
	t.Helper()
	requireFullSandbox(t)
	return &Host{
		Path:          os.Args[0],
		Env:           []string{envTestChild + "=" + mode},
		MemoryLimitMB: DefaultMemoryLimitMB,
		Logf:          func(string, ...any) {},
	}
}

// --- wasm fixture builders (guest ABI v1) ---

func typeAlloc() []byte { return wf.FuncType([]byte{wf.I32}, []byte{wf.I32}) }
func typeApply() []byte { return wf.FuncType([]byte{wf.I32, wf.I32}, []byte{wf.I32}) }
func typeVoid2() []byte { return wf.FuncType([]byte{wf.I32, wf.I32}, nil) }

// okModule logs logLine (when non-empty) and returns status 0.
func okModule(logLine string) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2()}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 2), wf.Export("apply", 0x00, 3)}
	body := &wf.Builder{}
	var data []wf.Data
	if logLine != "" {
		body.Raw(wf.I32Const)
		body.S(1024)
		body.Raw(wf.I32Const)
		body.S(int32(len(logLine)))
		body.Raw(wf.Call, 0x00)
		data = []wf.Data{{Offset: 1024, Data: []byte(logLine)}}
	}
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, data)
}

// failModule calls env.fail(msg) and returns status.
func failModule(msg string, status int32) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2()}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 2), wf.Export("apply", 0x00, 3)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(msg)))
	body.Raw(wf.Call, 0x01)
	body.Raw(wf.I32Const)
	body.S(status)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B},
		[]wf.Data{{Offset: 1024, Data: []byte(msg)}})
}

// resultModule calls env.result(payload) and returns its status.
func resultModule(payload string) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2()}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", "result", 1)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(payload)))
	body.Raw(wf.Call, 0x02)
	body.Raw(wf.End)
	// memMin covers the data segment (payload sits at offset 1024).
	return wf.Build(types, imports, []uint32{0, 1}, 4, exports, [][]byte{wf.AllocBody(), body.B},
		[]wf.Data{{Offset: 1024, Data: []byte(payload)}})
}

// secretCallModule calls secret_get(name, bufPtr, bufLen); with log=true it
// then logs 256 bytes from 2048 (redaction probe).
func secretCallModule(name string, bufPtr, bufLen uint32, log bool) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(4), []byte{wf.I32})}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", "secret_get", 3)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(name)))
	body.Raw(wf.I32Const)
	body.S(int32(bufPtr))
	body.Raw(wf.I32Const)
	body.S(int32(bufLen))
	body.Raw(wf.Call, 0x02)
	if log {
		body.Raw(wf.I32Const)
		body.S(2048)
		body.Raw(wf.I32Const)
		body.S(256)
		body.Raw(wf.Call, 0x00)
	}
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B},
		[]wf.Data{{Offset: 1024, Data: []byte(name)}})
}

// callImportModule calls one capability entrypoint with zeroed arguments and
// returns its status from apply.
func callImportModule(field string, argc int) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(argc), []byte{wf.I32})}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", field, 3)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	for i := 0; i < argc; i++ {
		body.Raw(wf.I32Const)
		body.S(0)
	}
	body.Raw(wf.Call, 0x02)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, nil)
}

// fsReadModule calls fs_read(root, path, 2048, bufLen) and returns its status.
func fsReadModule(root, path string, bufLen uint32) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(6), []byte{wf.I32})}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", "fs_read", 3)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(root)))
	body.Raw(wf.I32Const)
	body.S(2048)
	body.Raw(wf.I32Const)
	body.S(int32(len(path)))
	body.Raw(wf.I32Const)
	body.S(4096)
	body.Raw(wf.I32Const)
	body.S(int32(bufLen))
	body.Raw(wf.Call, 0x02)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, []wf.Data{
		{Offset: 1024, Data: []byte(root)},
		{Offset: 2048, Data: []byte(path)},
	})
}

// fsWriteModule calls fs_write(root, path, data) and returns its status.
func fsWriteModule(root, path, payload string) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(6), []byte{wf.I32})}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", "fs_write", 3)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(root)))
	body.Raw(wf.I32Const)
	body.S(2048)
	body.Raw(wf.I32Const)
	body.S(int32(len(path)))
	body.Raw(wf.I32Const)
	body.S(8192)
	body.Raw(wf.I32Const)
	body.S(int32(len(payload)))
	body.Raw(wf.Call, 0x02)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, []wf.Data{
		{Offset: 1024, Data: []byte(root)},
		{Offset: 2048, Data: []byte(path)},
		{Offset: 8192, Data: []byte(payload)},
	})
}

// toolRunModule calls tool_run(tool, args, 0, 0) and returns the size probe.
func toolRunModule(tool, args string) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(6), []byte{wf.I32})}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", "tool_run", 3)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(tool)))
	body.Raw(wf.I32Const)
	body.S(2048)
	body.Raw(wf.I32Const)
	body.S(int32(len(args)))
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.Call, 0x02)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, []wf.Data{
		{Offset: 1024, Data: []byte(tool)},
		{Offset: 2048, Data: []byte(args)},
	})
}

// storeExecModule calls store_exec(profile, request, 0, 0) and returns the
// size probe.
func storeExecModule(profile, request string) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(6), []byte{wf.I32})}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", "store_exec", 3)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(profile)))
	body.Raw(wf.I32Const)
	body.S(2048)
	body.Raw(wf.I32Const)
	body.S(int32(len(request)))
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.Call, 0x02)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, []wf.Data{
		{Offset: 1024, Data: []byte(profile)},
		{Offset: 2048, Data: []byte(request)},
	})
}

// httpRequestModule calls http_request(request, 0, 0) and returns the size
// probe.
func httpRequestModule(request string) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(4), []byte{wf.I32})}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", "http_request", 3)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(request)))
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.Call, 0x02)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B},
		[]wf.Data{{Offset: 1024, Data: []byte(request)}})
}

// tcpConnectReadModule connects, then calls tcp_read(handle, 4096, 16) and
// returns the read byte count (or negative status).
func tcpConnectReadModule(host string, port, tls uint32) []byte {
	types := [][]byte{
		typeAlloc(), typeApply(), typeVoid2(),
		wf.FuncType(wf.I32Params(5), []byte{wf.I32}), // tcp_connect
		wf.FuncType(wf.I32Params(3), []byte{wf.I32}), // tcp_read
	}
	imports := [][]byte{
		wf.Import("env", "log", 2),
		wf.Import("env", "fail", 2),
		wf.Import("env", "tcp_connect", 3),
		wf.Import("env", "tcp_read", 4),
	}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 4), wf.Export("apply", 0x00, 5)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(host)))
	body.Raw(wf.I32Const)
	body.S(int32(port))
	body.Raw(wf.I32Const)
	body.S(int32(tls))
	body.Raw(wf.I32Const)
	body.S(2048)
	body.Raw(wf.Call, 0x02)
	body.Raw(0x1a) // drop connect status
	body.Raw(wf.I32Const)
	body.S(2048)
	body.Raw(0x28, 0x02, 0x00) // i32.load handle
	body.Raw(wf.I32Const)
	body.S(4096)
	body.Raw(wf.I32Const)
	body.S(16)
	body.Raw(wf.Call, 0x03)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B},
		[]wf.Data{{Offset: 1024, Data: []byte(host)}})
}

// payloadLogModule logs (or fails with) a data segment of size bytes.
func payloadLogModule(size int, toFail bool) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2()}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 2), wf.Export("apply", 0x00, 3)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(size))
	idx := byte(0x00)
	if toFail {
		idx = 0x01
	}
	body.Raw(wf.Call, idx)
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.End)
	pad := make([]byte, size)
	for i := range pad {
		pad[i] = 'A'
	}
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B},
		[]wf.Data{{Offset: 1024, Data: pad}})
}

// trapModule runs `unreachable`.
func trapModule() []byte {
	types := [][]byte{typeAlloc(), typeApply()}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 0), wf.Export("apply", 0x00, 1)}
	body := &wf.Builder{}
	body.Raw(0x00) // unreachable
	body.Raw(wf.End)
	return wf.Build(types, nil, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, nil)
}

// spinModule loops forever.
func spinModule() []byte {
	types := [][]byte{typeAlloc(), typeApply()}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 0), wf.Export("apply", 0x00, 1)}
	body := &wf.Builder{}
	body.Raw(0x03, 0x40) // loop (void)
	body.Raw(0x0c, 0x00) // br 0
	body.Raw(wf.End)     // end loop
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.End)
	return wf.Build(types, nil, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, nil)
}

// paddedModule is okModule with a large data segment to force multi-chunk
// module transfer.
func paddedModule(pad int) []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2()}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 2), wf.Export("apply", 0x00, 3)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.End)
	memMin := uint32(pad/(64*1024)) + 2
	return wf.Build(types, imports, []uint32{0, 1}, memMin, exports, [][]byte{wf.AllocBody(), body.B},
		[]wf.Data{{Offset: 65536, Data: make([]byte, pad)}})
}

// namedModule exports alloc plus a custom entrypoint name.
func namedModule(export string) []byte {
	types := [][]byte{typeAlloc(), typeApply()}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 0), wf.Export(export, 0x00, 1)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.End)
	return wf.Build(types, nil, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, nil)
}

// badImportModule imports env.bogus (never declared), so instantiation must
// fail closed.
func badImportModule() []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2()}
	imports := [][]byte{wf.Import("env", "log", 2), wf.Import("env", "fail", 2), wf.Import("env", "bogus", 2)}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 3), wf.Export("apply", 0x00, 4)}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, nil)
}

// hybridFSModule imports the fs_read+fs_write union but calls fs_write.
func hybridFSModule() []byte {
	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(6), []byte{wf.I32})}
	imports := [][]byte{
		wf.Import("env", "log", 2),
		wf.Import("env", "fail", 2),
		wf.Import("env", "fs_read", 3),
		wf.Import("env", "fs_write", 3),
	}
	exports := [][]byte{wf.Export("memory", 0x02, 0), wf.Export("alloc", 0x00, 4), wf.Export("apply", 0x00, 5)}
	body := &wf.Builder{}
	for i := 0; i < 6; i++ {
		body.Raw(wf.I32Const)
		body.S(0)
	}
	body.Raw(wf.Call, 0x03) // env.fs_write
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports, [][]byte{wf.AllocBody(), body.B}, nil)
}

// --- fake handler implementations ---

type fakeToolRunner struct {
	calls int
}

func (f *fakeToolRunner) Run(context.Context, capability.ToolSpec) (capability.ToolOutput, error) {
	f.calls++
	return capability.ToolOutput{Stdout: []byte("ok")}, nil
}

type fakeStoreHandler struct{ calls int }

func (f *fakeStoreHandler) Exec(context.Context, string, capability.StorePolicy, string, capability.StoreRequest) (capability.StoreResult, error) {
	f.calls++
	return capability.StoreResult{RowsAffected: 1}, nil
}

type fakeHTTPHandler struct {
	calls int
	req   capability.HTTPRequest
}

func (f *fakeHTTPHandler) Do(_ context.Context, _ capability.HTTPPolicy, req capability.HTTPRequest) (capability.HTTPResponse, error) {
	f.calls++
	f.req = req
	return capability.HTTPResponse{Status: 200}, nil
}

type fakeTCPConn struct{ reads int }

func (c *fakeTCPConn) Read(_ context.Context, buf []byte) (int, error) {
	c.reads++
	if c.reads > 1 {
		return 0, io.EOF
	}
	return copy(buf, "hello"), nil
}

func (c *fakeTCPConn) Write(_ context.Context, data []byte) (int, error) { return len(data), nil }
func (c *fakeTCPConn) Close() error                                      { return nil }

type fakeTCPHandler struct {
	calls int
	conn  *fakeTCPConn
}

func (f *fakeTCPHandler) Connect(context.Context, capability.TCPPolicy, string, int, bool) (capability.TCPConn, error) {
	f.calls++
	f.conn = &fakeTCPConn{}
	return f.conn, nil
}

// testBroker builds a broker with a silent logger and a temp evidence store.
func testBroker(t *testing.T, profile *capability.Profile, entry capability.Entry, secrets map[string]string, opts ...func(*capability.BrokerOptions)) *capability.Broker {
	t.Helper()
	brokerOpts := capability.BrokerOptions{
		Profile:  profile,
		Entry:    entry,
		Secrets:  secrets,
		Evidence: capability.NewEvidenceStore(t.TempDir()),
		Logf:     func(string, ...any) {},
	}
	for _, opt := range opts {
		opt(&brokerOpts)
	}
	return capability.NewBroker(brokerOpts)
}

// secretEntry is the three-way allowlist entry for redaction tests.
func secretEntry() capability.Entry {
	return capability.Entry{
		ID:           "handler",
		Op:           "store_publish",
		Capabilities: []packmanifest.Capability{packmanifest.CapResolveSecret},
		Secrets:      []string{"dbCred"},
		Params:       map[string]any{"credentials": map[string]any{"secretRef": "dbCred"}},
	}
}
