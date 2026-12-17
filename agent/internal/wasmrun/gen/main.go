// Command gen emits deterministic WASM guest binaries for the Relando ABI v1
// (ADR-0007 Runtime v1, ADR-0010 pack handlers) without any external
// toolchain. Fixtures land in agent/internal/wasmrun/testdata; the lab demo
// whole-executor guest lands in agent/internal/execasset/embed (same bytes as
// apply_ok.wasm). The demo_* fixtures back the ext.demo.* pack bundles used by
// scripts/smoke-pack-handlers.ps1.
//
// Capability fixtures import one broker entrypoint and call it with zeroed
// arguments so the host broker can prove grant/deny behavior without a guest
// toolchain. Import signatures follow ADR-0010 §4:
//
//	env.log(ptr,len) / env.fail(ptr,len)
//	env.result(ptr,len) -> i32
//	env.fs_read(root,path,buf) -> i32
//	env.fs_write(root,path,data) -> i32
//	env.tool_run(tool,args,out) -> i32
//	env.secret_get(name,buf) -> i32
//	env.evidence_emit(kind,data) -> i32
//	env.store_exec(profile,req,resp) -> i32
//	env.http_request(req,resp) -> i32
//	env.tcp_connect(host,port,tls,handle) -> i32
//	env.tcp_read(handle,buf) -> i32
//	env.tcp_write(handle,data) -> i32
//	env.tcp_close(handle) -> i32
//
// Usage: go run ./agent/internal/wasmrun/gen -out <dir>
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

const (
	i32  = 0x7f
	end  = 0x0b
	call = 0x10
	isto = 0x36
	icot = 0x41
	loop = 0x03
	brif = 0x0c
	// iif/iels/ilt/ilset/ilget support the demo fixtures that must translate
	// a positive import return (bytes written) into the ABI apply status 0.
	iif   = 0x04
	iels  = 0x05
	ilt   = 0x48 // i32.lt_s
	ilset = 0x21
	ilget = 0x20
)

func main() {
	out := flag.String("out", ".", "output directory")
	demo := flag.Bool("demo", false, "write only demo_wasm_v1.wasm (lab embed guest)")
	flag.Parse()
	all := fixtures()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fatal(err)
	}
	if *demo {
		if err := os.WriteFile(filepath.Join(*out, "demo_wasm_v1.wasm"), all["demo_wasm_v1.wasm"], 0o644); err != nil {
			fatal(err)
		}
		return
	}
	for name, code := range all {
		if err := os.WriteFile(filepath.Join(*out, name), code, 0o644); err != nil {
			fatal(err)
		}
	}
}

// fixtures returns every deterministic guest binary.
func fixtures() map[string][]byte {
	return map[string][]byte{
		"apply_ok.wasm":          okModule(),
		"apply_fail.wasm":        failModule(),
		"alloc_null.wasm":        allocNullModule(),
		"missing_apply.wasm":     missingApplyModule(),
		"foreign_import.wasm":    foreignImportModule(),
		"spin.wasm":              spinModule(),
		"demo_wasm_v1.wasm":      okModule(),
		"log_only.wasm":          okModule(),
		"fs_read.wasm":           capCallModule("fs_read", 6),
		"fs_write.wasm":          capCallModule("fs_write", 6),
		"secret.wasm":            capCallModule("secret_get", 4),
		"tool.wasm":              capCallModule("tool_run", 6),
		"store.wasm":             capCallModule("store_exec", 6),
		"http.wasm":              capCallModule("http_request", 4),
		"tcp.wasm":               capCallModule("tcp_connect", 5),
		"deny_probe.wasm":        capCallModule("fs_read", 6),
		"result_writer.wasm":     resultWriterModule(),
		"trap.wasm":              trapModule(),
		"bad_import.wasm":        foreignImportModule(),
		"demo_fs_write.wasm":     demoFSWriteModule(),
		"demo_store_exec.wasm":   demoStoreExecModule(),
		"demo_http_request.wasm": demoHTTPRequestModule(),
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "gen:", err)
	os.Exit(1)
}

type mod struct{ b []byte }

func (m *mod) raw(bs ...byte) { m.b = append(m.b, bs...) }

func (m *mod) u(v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		m.raw(b)
		if v == 0 {
			return
		}
	}
}

func (m *mod) s(v int32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			m.raw(b)
			return
		}
		m.raw(b | 0x80)
	}
}

func (m *mod) name(s string) {
	m.u(uint32(len(s)))
	m.b = append(m.b, s...)
}

func sect(id byte, payload []byte) []byte {
	h := &mod{}
	h.u(uint32(len(payload)))
	out := []byte{id}
	out = append(out, h.b...)
	return append(out, payload...)
}

func vec(items ...[]byte) []byte {
	h := &mod{}
	h.u(uint32(len(items)))
	out := h.b
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func vecb(items []byte) []byte {
	h := &mod{}
	h.u(uint32(len(items)))
	return append(h.b, items...)
}

func ftype(params, results []byte) []byte {
	out := []byte{0x60}
	out = append(out, vecb(params)...)
	return append(out, vecb(results)...)
}

func impEntry(module, field string, typeIdx uint32) []byte {
	m := &mod{}
	m.name(module)
	m.name(field)
	m.raw(0x00)
	m.u(typeIdx)
	return m.b
}

func expEntry(name string, kind byte, idx uint32) []byte {
	m := &mod{}
	m.name(name)
	m.raw(kind)
	m.u(idx)
	return m.b
}

func codeEntry(body []byte) []byte {
	return codeEntryDecl([]byte{0x00}, body)
}

// codeEntryDecl builds a function body with an explicit local declaration
// vector (for demo guests that need a scratch i32).
func codeEntryDecl(locals, body []byte) []byte {
	full := append(append([]byte{}, locals...), body...)
	m := &mod{}
	m.u(uint32(len(full)))
	return append(m.b, full...)
}

func memEntry() []byte { return []byte{0x00, 0x01} }

const (
	tAlloc = 0
	tApply = 1
	tVoid2 = 2
)

var (
	typeSec  = vec(ftype([]byte{i32}, []byte{i32}), ftype([]byte{i32, i32}, []byte{i32}), ftype([]byte{i32, i32}, nil))
	imports  = vec(impEntry("env", "log", tVoid2), impEntry("env", "fail", tVoid2))
	funcsSec = vec(u32b(tAlloc), u32b(tApply))
	memsSec  = vec(memEntry())
)

func u32b(v uint32) []byte {
	m := &mod{}
	m.u(v)
	return m.b
}

func allocBody() []byte {
	b := &mod{}
	b.raw(icot)
	b.s(4096)
	b.raw(end)
	return b.b
}

func buildModules(importsSec []byte, funcIdxs, exports []byte, applyBody []byte) []byte {
	out := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	out = append(out, sect(1, typeSec)...)
	out = append(out, sect(2, importsSec)...)
	out = append(out, sect(3, funcsSec)...)
	out = append(out, sect(5, memsSec)...)
	out = append(out, sect(7, exports)...)
	out = append(out, sect(10, vec(codeEntry(allocBody()), codeEntry(applyBody)))...)
	return out
}

func okModule() []byte {
	exports := vec(
		expEntry("memory", 0x02, 0),
		expEntry("alloc", 0x00, 2),
		expEntry("apply", 0x00, 3),
	)
	// Write constant "ok" to scratch memory 8192 and call env.log(8192, 2);
	// never echo resolved params JSON (which may contain Agent-resolved secrets).
	apply := &mod{}
	apply.raw(icot)
	apply.s(8192)
	apply.raw(icot)
	apply.s(int32(uint32('o') | uint32('k')<<8))
	apply.raw(isto, 0x02, 0x00, icot)
	apply.s(8192)
	apply.raw(icot)
	apply.s(2)
	apply.raw(call, 0x00, icot, 0x00, end)
	return buildModules(imports, funcsSec, exports, apply.b)
}

func failModule() []byte {
	exports := vec(
		expEntry("memory", 0x02, 0),
		expEntry("alloc", 0x00, 2),
		expEntry("apply", 0x00, 3),
	)
	apply := &mod{}
	apply.raw(icot)
	apply.s(8192)
	apply.raw(icot)
	apply.s(int32(uint32('f') | uint32('a')<<8 | uint32('i')<<16 | uint32('l')<<24))
	apply.raw(isto, 0x02, 0x00, icot)
	apply.s(8192)
	apply.raw(icot)
	apply.s(4)
	apply.raw(call, 0x01, icot, 0x01, end)
	return buildModules(imports, funcsSec, exports, apply.b)
}

func allocNullModule() []byte {
	exports := vec(
		expEntry("memory", 0x02, 0),
		expEntry("alloc", 0x00, 2),
		expEntry("apply", 0x00, 3),
	)
	alloc := &mod{}
	alloc.raw(icot, 0x00, end)
	apply := &mod{}
	apply.raw(icot, 0x00, end)
	out := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	out = append(out, sect(1, typeSec)...)
	out = append(out, sect(2, imports)...)
	out = append(out, sect(3, funcsSec)...)
	out = append(out, sect(5, memsSec)...)
	out = append(out, sect(7, exports)...)
	out = append(out, sect(10, vec(codeEntry(alloc.b), codeEntry(apply.b)))...)
	return out
}

func missingApplyModule() []byte {
	fn := vec(u32b(tAlloc))
	exports := vec(
		expEntry("memory", 0x02, 0),
		expEntry("alloc", 0x00, 2),
	)
	out := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	out = append(out, sect(1, typeSec)...)
	out = append(out, sect(2, imports)...)
	out = append(out, sect(3, fn)...)
	out = append(out, sect(5, memsSec)...)
	out = append(out, sect(7, exports)...)
	out = append(out, sect(10, vec(codeEntry(allocBody())))...)
	return out
}

func foreignImportModule() []byte {
	imp := vec(
		impEntry("env", "log", tVoid2),
		impEntry("env", "fail", tVoid2),
		impEntry("env", "now", tVoid2),
	)
	fn := vec(u32b(tAlloc), u32b(tApply))
	exports := vec(
		expEntry("memory", 0x02, 0),
		expEntry("alloc", 0x00, 3),
		expEntry("apply", 0x00, 4),
	)
	apply := &mod{}
	apply.raw(icot, 0x00, end)
	out := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	out = append(out, sect(1, typeSec)...)
	out = append(out, sect(2, imp)...)
	out = append(out, sect(3, fn)...)
	out = append(out, sect(5, memsSec)...)
	out = append(out, sect(7, exports)...)
	out = append(out, sect(10, vec(codeEntry(allocBody()), codeEntry(apply.b)))...)
	return out
}

func spinModule() []byte {
	exports := vec(
		expEntry("memory", 0x02, 0),
		expEntry("alloc", 0x00, 2),
		expEntry("apply", 0x00, 3),
	)
	apply := &mod{}
	apply.raw(loop, 0x40, brif, 0x00, end, icot, 0x00, end)
	return buildModules(imports, funcsSec, exports, apply.b)
}

// wasmSig is one unique function signature in a capability fixture.
type wasmSig struct {
	params  []byte
	results []byte
}

type capImport struct {
	module  string
	field   string
	params  []byte
	results []byte
}

func i32Params(n int) []byte { return bytes.Repeat([]byte{i32}, n) }

func typeIndex(sigs *[]wasmSig, params, results []byte) uint32 {
	for i, sig := range *sigs {
		if bytes.Equal(sig.params, params) && bytes.Equal(sig.results, results) {
			return uint32(i)
		}
	}
	*sigs = append(*sigs, wasmSig{params: params, results: results})
	return uint32(len(*sigs) - 1)
}

// buildCapModule builds a module that imports env.log/env.fail plus the given
// capability imports and runs applyBody. Defined function indices follow the
// imports: alloc = 2+len(imports), apply = 3+len(imports).
func buildCapModule(capImports []capImport, applyBody []byte) []byte {
	return buildCapModuleData(capImports, []byte{0x00}, applyBody, nil)
}

// dataSeg is one active data segment (memory 0) for deterministic constants.
type dataSeg struct {
	offset uint32
	data   []byte
}

// buildCapModuleData is buildCapModule with an explicit apply local declaration
// vector and optional data segments (demo fixtures store fixed strings there).
func buildCapModuleData(capImports []capImport, applyLocals, applyBody []byte, data []dataSeg) []byte {
	sigs := []wasmSig{
		{params: []byte{i32}, results: []byte{i32}},      // alloc
		{params: []byte{i32, i32}, results: []byte{i32}}, // apply
		{params: []byte{i32, i32}, results: nil},         // log/fail
	}
	impTypeIdxs := make([]uint32, len(capImports))
	for i, im := range capImports {
		impTypeIdxs[i] = typeIndex(&sigs, im.params, im.results)
	}
	typeEntries := make([][]byte, len(sigs))
	for i, sig := range sigs {
		typeEntries[i] = ftype(sig.params, sig.results)
	}
	impEntries := [][]byte{
		impEntry("env", "log", 2),
		impEntry("env", "fail", 2),
	}
	for i, im := range capImports {
		impEntries = append(impEntries, impEntry(im.module, im.field, impTypeIdxs[i]))
	}
	funcIdx := uint32(2 + len(capImports))
	exports := vec(
		expEntry("memory", 0x02, 0),
		expEntry("alloc", 0x00, funcIdx),
		expEntry("apply", 0x00, funcIdx+1),
	)
	out := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	out = append(out, sect(1, vec(typeEntries...))...)
	out = append(out, sect(2, vec(impEntries...))...)
	out = append(out, sect(3, vec(u32b(0), u32b(1)))...)
	out = append(out, sect(5, memsSec)...)
	out = append(out, sect(7, exports)...)
	out = append(out, sect(10, vec(codeEntry(allocBody()), codeEntryDecl(applyLocals, applyBody)))...)
	if len(data) > 0 {
		out = append(out, sect(11, dataSection(data))...)
	}
	return out
}

// dataSection emits active data segments for memory 0 (MVP flag 0).
func dataSection(segs []dataSeg) []byte {
	items := make([][]byte, len(segs))
	for i, seg := range segs {
		m := &mod{}
		m.raw(0x00, icot)
		m.s(int32(seg.offset))
		m.raw(end)
		m.u(uint32(len(seg.data)))
		m.b = append(m.b, seg.data...)
		items[i] = m.b
	}
	return vec(items...)
}

// capCallModule imports one capability entrypoint and returns its status from
// apply, using zeroed arguments (the two-call size probe for buffer APIs).
func capCallModule(field string, argc int) []byte {
	imp := capImport{module: "env", field: field, params: i32Params(argc), results: []byte{i32}}
	apply := &mod{}
	for i := 0; i < argc; i++ {
		apply.raw(icot)
		apply.s(0)
	}
	apply.raw(call, 0x02, end)
	return buildCapModule([]capImport{imp}, apply.b)
}

// resultWriterModule writes {"ok":1} to env.result and returns its status.
func resultWriterModule() []byte {
	imp := capImport{module: "env", field: "result", params: i32Params(2), results: []byte{i32}}
	apply := &mod{}
	// i32.const 8192; i32.const '{"ok'; i32.store
	apply.raw(icot)
	apply.s(8192)
	apply.raw(icot)
	apply.s(int32(uint32(0x6b6f227b)))
	apply.raw(isto, 0x02, 0x00)
	// i32.const 8196; i32.const '":1}'; i32.store
	apply.raw(icot)
	apply.s(8196)
	apply.raw(icot)
	apply.s(int32(uint32(0x7d313a22)))
	apply.raw(isto, 0x02, 0x00)
	// env.result(8192, 8)
	apply.raw(icot)
	apply.s(8192)
	apply.raw(icot)
	apply.s(8)
	apply.raw(call, 0x02, end)
	return buildCapModule([]capImport{imp}, apply.b)
}

// trapModule executes unreachable, proving trap handling.
func trapModule() []byte {
	apply := &mod{}
	apply.raw(0x00, end)
	return buildCapModule(nil, apply.b)
}

// --- demo pack handler fixtures (ADR-0010 lab demo) ---

// demoFSWriteModule imports env.fs_write and writes "ok\n" to
// staging/demo-fs-marker.txt with fixed constants (the sync_tree demo handler).
func demoFSWriteModule() []byte {
	imp := capImport{module: "env", field: "fs_write", params: i32Params(6), results: []byte{i32}}
	apply := &mod{}
	// fs_write(root="staging", path="demo-fs-marker.txt", data="ok\n")
	apply.raw(icot)
	apply.s(1024)
	apply.raw(icot)
	apply.s(7)
	apply.raw(icot)
	apply.s(2048)
	apply.raw(icot)
	apply.s(18)
	apply.raw(icot)
	apply.s(3072)
	apply.raw(icot)
	apply.s(3)
	apply.raw(call, 0x02, end)
	return buildCapModuleData([]capImport{imp}, []byte{0x00}, apply.b, []dataSeg{
		{offset: 1024, data: []byte("staging")},
		{offset: 2048, data: []byte("demo-fs-marker.txt")},
		{offset: 3072, data: []byte("ok\n")},
	})
}

// demoStoreExecModule imports env.store_exec and runs the fixed demo store
// request against profile "demo". store_exec returns the response length on
// success (positive) and a negative ABI code on failure, so apply maps any
// positive result to 0 and propagates negative codes.
func demoStoreExecModule() []byte {
	const request = `{"statements":[{"sql":"CREATE TABLE IF NOT EXISTS demo_publish (id text primary key, at text)"},{"sql":"INSERT OR REPLACE INTO demo_publish (id, at) VALUES ('demo','ok')"}]}`
	imp := capImport{module: "env", field: "store_exec", params: i32Params(6), results: []byte{i32}}
	apply := &mod{}
	apply.raw(icot)
	apply.s(1024)
	apply.raw(icot)
	apply.s(4)
	apply.raw(icot)
	apply.s(2048)
	apply.raw(icot)
	apply.s(int32(len(request)))
	apply.raw(icot)
	apply.s(0)
	apply.raw(icot)
	apply.s(0)
	apply.raw(call, 0x02)
	apply.raw(ilset, 0x02)
	apply.raw(ilget, 0x02)
	apply.raw(icot)
	apply.s(0)
	apply.raw(ilt)
	apply.raw(iif, i32)
	apply.raw(ilget, 0x02)
	apply.raw(iels)
	apply.raw(icot)
	apply.s(0)
	apply.raw(end)
	apply.raw(end)
	return buildCapModuleData([]capImport{imp}, []byte{0x01, 0x01, i32}, apply.b, []dataSeg{
		{offset: 1024, data: []byte("demo")},
		{offset: 2048, data: []byte(request)},
	})
}

// demoHTTPRequestModule imports env.http_request and POSTs the fixed demo
// payload to the local mock. Like store_exec, a positive response length maps
// to apply status 0.
func demoHTTPRequestModule() []byte {
	const request = `{"method":"POST","url":"http://127.0.0.1:19090/notify","headers":{"Content-Type":"application/json"},"bodyBase64":"eyJkZW1vIjp0cnVlfQ=="}`
	imp := capImport{module: "env", field: "http_request", params: i32Params(4), results: []byte{i32}}
	apply := &mod{}
	apply.raw(icot)
	apply.s(1024)
	apply.raw(icot)
	apply.s(int32(len(request)))
	apply.raw(icot)
	apply.s(0)
	apply.raw(icot)
	apply.s(0)
	apply.raw(call, 0x02)
	apply.raw(ilset, 0x02)
	apply.raw(ilget, 0x02)
	apply.raw(icot)
	apply.s(0)
	apply.raw(ilt)
	apply.raw(iif, i32)
	apply.raw(ilget, 0x02)
	apply.raw(iels)
	apply.raw(icot)
	apply.s(0)
	apply.raw(end)
	apply.raw(end)
	return buildCapModuleData([]capImport{imp}, []byte{0x01, 0x01, i32}, apply.b, []dataSeg{
		{offset: 1024, data: []byte(request)},
	})
}
