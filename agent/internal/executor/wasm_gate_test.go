package executor

import (
	"strings"
	"testing"
)

func TestValidateWasmAsset(t *testing.T) {
	execID, execRev := "ext.acme.pack:engine", 3
	good := []byte("\x00asm\x01\x00\x00\x00" + strings.Repeat("x", 32))

	t.Setenv("AGENT_EXECUTOR_WASM", "")
	if err := validateWasmAsset(execID, execRev, good); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("gate off: %v", err)
	}

	t.Setenv("AGENT_EXECUTOR_WASM", "1")
	if err := validateWasmAsset(execID, execRev, good); err != nil {
		t.Fatalf("gate on, valid asset: %v", err)
	}

	if err := validateWasmAsset(execID, execRev, []byte("ELF\x7fbinary")); err == nil || !strings.Contains(err.Error(), "magic") {
		t.Fatalf("bad magic: %v", err)
	}
	if err := validateWasmAsset(execID, execRev, []byte("\x00a")); err == nil {
		t.Fatal("truncated header must fail")
	}
	huge := make([]byte, maxWasmAssetBytes+1)
	copy(huge, "\x00asm\x01\x00\x00\x00")
	if err := validateWasmAsset(execID, execRev, huge); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("size cap: %v", err)
	}
}
