// Package wasmfixture builds minimal WASM modules for guest ABI v1 tests
// (alloc + entrypoint signature, mandatory env imports, capability imports).
// It is test-support code shared by the wasmrun, handlerhost, and dual-path
// test suites so the same fixtures exercise the in-process and subprocess
// runners.
package wasmfixture

// Builder accumulates raw wasm module bytes (LEB128 helpers included).
type Builder struct{ B []byte }

// Raw appends raw bytes.
func (m *Builder) Raw(bs ...byte) { m.B = append(m.B, bs...) }

// U appends an unsigned LEB128 value.
func (m *Builder) U(v uint32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		m.Raw(b)
		if v == 0 {
			return
		}
	}
}

// S appends a signed LEB128 value.
func (m *Builder) S(v int32) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			m.Raw(b)
			return
		}
		m.Raw(b | 0x80)
	}
}

// Name appends a LEB128-length-prefixed name.
func (m *Builder) Name(s string) {
	m.U(uint32(len(s)))
	m.B = append(m.B, s...)
}

// VecBytes encodes a vector of raw bytes (length prefix + payload).
func VecBytes(items []byte) []byte {
	h := &Builder{}
	h.U(uint32(len(items)))
	return append(h.B, items...)
}

// Vec encodes a vector of items.
func Vec(items ...[]byte) []byte {
	h := &Builder{}
	h.U(uint32(len(items)))
	for _, item := range items {
		h.B = append(h.B, item...)
	}
	return h.B
}

// Section wraps a payload in a wasm section.
func Section(id byte, payload []byte) []byte {
	h := &Builder{}
	h.U(uint32(len(payload)))
	out := []byte{id}
	out = append(out, h.B...)
	return append(out, payload...)
}

// FuncType encodes a function type.
func FuncType(params, results []byte) []byte {
	out := []byte{0x60}
	out = append(out, VecBytes(params)...)
	return append(out, VecBytes(results)...)
}

// Import encodes a function import.
func Import(module, field string, typeIdx uint32) []byte {
	m := &Builder{}
	m.Name(module)
	m.Name(field)
	m.Raw(0x00)
	m.U(typeIdx)
	return m.B
}

// Export encodes an export.
func Export(name string, kind byte, idx uint32) []byte {
	m := &Builder{}
	m.Name(name)
	m.Raw(kind)
	m.U(idx)
	return m.B
}

// Code wraps a function body with its local declaration.
func Code(body []byte) []byte {
	full := append([]byte{0x00}, body...)
	m := &Builder{}
	m.U(uint32(len(full)))
	return append(m.B, full...)
}

// Index encodes a function index.
func Index(v uint32) []byte {
	m := &Builder{}
	m.U(v)
	return m.B
}

// Data is one active data segment.
type Data struct {
	Offset uint32
	Data   []byte
}

// DataSegments encodes active data segments for memory 0.
func DataSegments(segments []Data) []byte {
	items := make([][]byte, len(segments))
	for i, seg := range segments {
		m := &Builder{}
		m.Raw(0x00) // active, memory 0
		m.Raw(0x41) // i32.const
		m.S(int32(seg.Offset))
		m.Raw(0x0b) // end
		m.U(uint32(len(seg.Data)))
		m.B = append(m.B, seg.Data...)
		items[i] = m.B
	}
	return Vec(items...)
}

// Build assembles a wasm module from its sections.
func Build(types [][]byte, imports [][]byte, funcs []uint32, memMin uint32, exports [][]byte, codes [][]byte, data []Data) []byte {
	locals := make([][]uint32, len(codes))
	return BuildWithLocals(types, imports, funcs, memMin, exports, codes, locals, data)
}

// BuildWithLocals is Build with per-function local declarations. locals[i] is
// the list of local counts (each entry declares that many locals of one type);
// nil or a missing entry means no locals. It lets fixtures keep a value across
// a host call without a global.
func BuildWithLocals(types [][]byte, imports [][]byte, funcs []uint32, memMin uint32, exports [][]byte, codes [][]byte, locals [][]uint32, data []Data) []byte {
	out := []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}
	out = append(out, Section(1, Vec(types...))...)
	if len(imports) > 0 {
		out = append(out, Section(2, Vec(imports...))...)
	}
	fn := make([][]byte, len(funcs))
	for i, typeIdx := range funcs {
		fn[i] = Index(typeIdx)
	}
	out = append(out, Section(3, Vec(fn...))...)
	mem := &Builder{}
	mem.Raw(0x00)
	mem.U(memMin)
	out = append(out, Section(5, Vec(mem.B))...)
	out = append(out, Section(7, Vec(exports...))...)
	codeEntries := make([][]byte, len(codes))
	for i, body := range codes {
		decl := &Builder{}
		if i < len(locals) && len(locals[i]) > 0 {
			decl.U(uint32(len(locals[i])))
			for _, n := range locals[i] {
				decl.U(n)
				decl.Raw(I32)
			}
		} else {
			decl.Raw(0x00)
		}
		full := append(decl.B, body...)
		entry := &Builder{}
		entry.U(uint32(len(full)))
		entry.B = append(entry.B, full...)
		codeEntries[i] = entry.B
	}
	out = append(out, Section(10, Vec(codeEntries...))...)
	if len(data) > 0 {
		out = append(out, Section(11, DataSegments(data))...)
	}
	return out
}

// Wasm opcode and value-type constants used by fixture builders.
const (
	I32      = 0x7f
	End      = 0x0b
	Call     = 0x10
	I32Const = 0x41
	LocalSet = 0x21
	LocalGet = 0x20
)

// I32Params returns n i32 value types.
func I32Params(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = I32
	}
	return out
}

// AllocBody is the minimal alloc(size) -> ptr body used by every fixture.
func AllocBody() []byte {
	m := &Builder{}
	m.Raw(I32Const)
	m.S(4096)
	m.Raw(End)
	return m.B
}
