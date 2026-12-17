package handlerhost

import (
	wf "github.com/fatterdev/relando/agent/internal/wasmfixture"
)

// secretSinkModule calls env.secret_get(name) into a sink buffer and forwards
// the value to env.log, env.fail, or env.result. The apply status is the
// secret_get status, so a denied call surfaces as -3 even though the sink call
// still runs on the zeroed buffer.
func secretSinkModule(name, value, sink string) []byte {
	prefix := "secret="
	extra := 0
	if sink == "result" {
		prefix = `{"secret":"`
		extra = len(`"}`)
	}
	const sinkPtr = 8192
	secretPtr := sinkPtr + len(prefix)
	total := len(prefix) + len(value) + extra

	types := [][]byte{typeAlloc(), typeApply(), typeVoid2(), wf.FuncType(wf.I32Params(4), []byte{wf.I32})}
	imports := [][]byte{
		wf.Import("env", "log", 2),
		wf.Import("env", "fail", 2),
		wf.Import("env", "result", 1),
		wf.Import("env", "secret_get", 3),
	}
	exports := [][]byte{
		wf.Export("memory", 0x02, 0),
		wf.Export("alloc", 0x00, 4),
		wf.Export("apply", 0x00, 5),
	}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(1024)
	body.Raw(wf.I32Const)
	body.S(int32(len(name)))
	body.Raw(wf.I32Const)
	body.S(int32(secretPtr))
	body.Raw(wf.I32Const)
	body.S(int32(len(value)))
	body.Raw(wf.Call, 0x03)
	body.Raw(wf.LocalSet, 0x02)
	body.Raw(wf.I32Const)
	body.S(sinkPtr)
	body.Raw(wf.I32Const)
	body.S(int32(total))
	switch sink {
	case "log":
		body.Raw(wf.Call, 0x00)
	case "fail":
		body.Raw(wf.Call, 0x01)
	case "result":
		body.Raw(wf.Call, 0x02)
		body.Raw(0x1a) // drop env.result status
	}
	if sink == "result" {
		// The child only forwards a result payload when the guest status is
		// zero; the negative allowlist cases use the log sink instead.
		body.Raw(wf.I32Const)
		body.S(0)
	} else {
		body.Raw(wf.LocalGet, 0x02)
	}
	body.Raw(wf.End)

	data := []wf.Data{
		{Offset: 1024, Data: []byte(name)},
		{Offset: sinkPtr, Data: []byte(prefix)},
	}
	if sink == "result" {
		data = append(data, wf.Data{Offset: uint32(secretPtr + len(value)), Data: []byte(`"}`)})
	}
	return wf.BuildWithLocals(types, imports, []uint32{0, 1}, 2, exports,
		[][]byte{wf.AllocBody(), body.B}, [][]uint32{nil, {1}}, data)
}

// wasiImportModule imports a WASI function. The handler host provides only the
// declared env surface, so instantiation must fail closed.
func wasiImportModule() []byte {
	types := [][]byte{typeAlloc(), typeApply()}
	imports := [][]byte{wf.Import("wasi_snapshot_preview1", "fd_read", 0)}
	exports := [][]byte{
		wf.Export("memory", 0x02, 0),
		wf.Export("alloc", 0x00, 1),
		wf.Export("apply", 0x00, 2),
	}
	body := &wf.Builder{}
	body.Raw(wf.I32Const)
	body.S(0)
	body.Raw(wf.End)
	return wf.Build(types, imports, []uint32{0, 1}, 1, exports,
		[][]byte{wf.AllocBody(), body.B}, nil)
}
