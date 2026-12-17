package handlerhost

import (
	"context"
	"encoding/binary"
	"io"
	"strings"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/agent/internal/wasmrun"
)

// runHardeningHost runs one fake child mode with a valid invocation.
func runHardeningHost(t *testing.T, mode string) (wasmrun.Outcome, error) {
	t.Helper()
	return fakeHost(t, mode).Run(context.Background(), wasmrun.Invocation{
		ExecID:  "ext.test.pack@1#" + mode,
		ExecRev: 1,
		Code:    okModule(""),
		Params:  []byte(`{}`),
		Broker:  testBroker(t, &capability.Profile{}, capability.Entry{}, nil),
	})
}

// TestOversizedFrameFailsClosed pins the length-prefix bounds before any
// allocation: zero and MaxFrameBytes+1 are both rejected.
func TestOversizedFrameFailsClosed(t *testing.T) {
	for _, mode := range []string{"badframe-zero", "badframe-over"} {
		t.Run(mode, func(t *testing.T) {
			_, err := runHardeningHost(t, mode)
			if err == nil || !strings.Contains(err.Error(), "frame size") || !strings.Contains(err.Error(), "out of range") {
				t.Fatalf("expected an out-of-range frame failure, got %v", err)
			}
		})
	}
}

// TestTruncatedFrameFailsClosed pins the partial-frame path: a length prefix
// followed by fewer bytes and EOF fails the invocation.
func TestTruncatedFrameFailsClosed(t *testing.T) {
	_, err := runHardeningHost(t, "truncated")
	if err == nil || !strings.Contains(err.Error(), "protocol error") {
		t.Fatalf("expected a protocol failure for a truncated frame, got %v", err)
	}
}

// TestStreamBeyondDeclaredFailsClosed pins the stream bound: a chunk that
// exceeds the declared size is rejected.
func TestStreamBeyondDeclaredFailsClosed(t *testing.T) {
	_, err := runHardeningHost(t, "streambeyond")
	if err == nil || !strings.Contains(err.Error(), "exceeds its declared") {
		t.Fatalf("expected a stream-overflow failure, got %v", err)
	}
}

// TestEmptyChunkFailsClosed pins the empty-chunk guard: without it the
// assembler would spin forever on zero-progress frames.
func TestEmptyChunkFailsClosed(t *testing.T) {
	_, err := runHardeningHost(t, "emptychunk")
	if err == nil || !strings.Contains(err.Error(), "empty chunk") {
		t.Fatalf("expected an empty-chunk failure, got %v", err)
	}
}

// TestUnexpectedFrameFailsClosed pins the dispatch frame set.
func TestUnexpectedFrameFailsClosed(t *testing.T) {
	_, err := runHardeningHost(t, "unexpected")
	if err == nil || !strings.Contains(err.Error(), "unexpected frame") {
		t.Fatalf("expected an unexpected-frame failure, got %v", err)
	}
}

// TestResultDeclaredCapFailsClosed rejects an oversized result declaration
// before the parent allocates the payload.
func TestResultDeclaredCapFailsClosed(t *testing.T) {
	_, err := runHardeningHost(t, "result-over")
	if err == nil || !strings.Contains(err.Error(), "result payload declares") {
		t.Fatalf("expected a result-cap failure, got %v", err)
	}
}

// TestResultIDMismatchFailsClosed pins the result correlation check.
func TestResultIDMismatchFailsClosed(t *testing.T) {
	_, err := runHardeningHost(t, "result-bad-id")
	if err == nil || !strings.Contains(err.Error(), "does not match invocation") {
		t.Fatalf("expected a result-id mismatch, got %v", err)
	}
}

// TestErrorFrameMessageCapped proves a child cannot bloat the Agent error
// surface with a huge error frame.
func TestErrorFrameMessageCapped(t *testing.T) {
	_, err := runHardeningHost(t, "error-huge")
	if err == nil {
		t.Fatal("expected the huge error frame to fail")
	}
	if len(err.Error()) > maxErrorBytes+256 {
		t.Fatalf("error message not capped: %d bytes", len(err.Error()))
	}
	if !strings.Contains(err.Error(), "EEEE") {
		t.Fatalf("expected the capped error message, got %q", err.Error())
	}
}

// --- child-side cap_result handling ---

// childPipePair wires a child to a fake parent over two synchronous pipes.
func childPipePair(t *testing.T) (*child, *frameReader, *frameWriter) {
	t.Helper()
	parentToChildR, parentToChildW := io.Pipe()
	childToParentR, childToParentW := io.Pipe()
	t.Cleanup(func() {
		_ = parentToChildW.Close()
		_ = parentToChildR.Close()
		_ = childToParentW.Close()
		_ = childToParentR.Close()
	})
	c := &child{
		reader: newFrameReader(parentToChildR),
		writer: newFrameWriter(childToParentW),
	}
	return c, newFrameReader(childToParentR), newFrameWriter(parentToChildW)
}

// runChildRPC sends one cap and lets respond write the parent answer.
func runChildRPC(t *testing.T, respond func(msg CapMsg, w *frameWriter)) (capability.RPCResult, error) {
	t.Helper()
	c, childToParent, parentToChild := childPipePair(t)
	go func() {
		t, body, err := childToParent.read()
		if err != nil {
			return
		}
		if t != FrameCap {
			return
		}
		var msg CapMsg
		if err := decodeStrict(body, &msg); err != nil {
			return
		}
		respond(msg, parentToChild)
	}()
	res := c.rpc(capability.RPCCall{Call: capability.RPCCallFSRead}, nil)
	return res, c.fatal
}

// TestCapResultValidChildSide pins the happy path.
func TestCapResultValidChildSide(t *testing.T) {
	res, fatal := runChildRPC(t, func(msg CapMsg, w *frameWriter) {
		_ = w.writeJSON(FrameCapResult, CapResultMsg{Type: "cap_result", ID: msg.ID, Status: 0, DataBytes: 4, DataStream: StreamChildData})
		_ = w.writeData(StreamChildData, []byte("abcd"))
	})
	if fatal != nil {
		t.Fatalf("valid cap_result aborted the child: %v", fatal)
	}
	if res.Status != 0 || string(res.Data) != "abcd" {
		t.Fatalf("result = %+v", res)
	}
}

// TestCapResultIDMismatchChildSide pins the child-side correlation check.
func TestCapResultIDMismatchChildSide(t *testing.T) {
	res, fatal := runChildRPC(t, func(msg CapMsg, w *frameWriter) {
		_ = w.writeJSON(FrameCapResult, CapResultMsg{Type: "cap_result", ID: msg.ID + 1, Status: 0})
	})
	if res.Status != capability.StatusUnavailable {
		t.Fatalf("status = %d, want %d", res.Status, capability.StatusUnavailable)
	}
	if fatal == nil || !strings.Contains(fatal.Error(), "does not match call") {
		t.Fatalf("expected an id-mismatch abort, got %v", fatal)
	}
}

// TestCapResultCancelChildSide pins cooperative cancel: FrameCancel instead of
// cap_result aborts the call with the unavailable status.
func TestCapResultCancelChildSide(t *testing.T) {
	res, fatal := runChildRPC(t, func(_ CapMsg, w *frameWriter) {
		_ = w.write(FrameCancel, nil)
	})
	if res.Status != capability.StatusUnavailable {
		t.Fatalf("status = %d, want %d", res.Status, capability.StatusUnavailable)
	}
	if fatal == nil || !strings.Contains(fatal.Error(), "canceled by parent") {
		t.Fatalf("expected a cancel abort, got %v", fatal)
	}
}

// TestCapResultStreamBeyondDeclaredChildSide pins the child-side stream bound.
func TestCapResultStreamBeyondDeclaredChildSide(t *testing.T) {
	_, fatal := runChildRPC(t, func(msg CapMsg, w *frameWriter) {
		_ = w.writeJSON(FrameCapResult, CapResultMsg{Type: "cap_result", ID: msg.ID, Status: 0, DataBytes: 4, DataStream: StreamChildData})
		_ = w.writeData(StreamChildData, []byte("abcdefgh"))
	})
	if fatal == nil || !strings.Contains(fatal.Error(), "exceeds its declared") {
		t.Fatalf("expected a stream-overflow abort, got %v", fatal)
	}
}

// TestCapResultWrongStreamChildSide pins the stream-id check.
func TestCapResultWrongStreamChildSide(t *testing.T) {
	_, fatal := runChildRPC(t, func(msg CapMsg, w *frameWriter) {
		_ = w.writeJSON(FrameCapResult, CapResultMsg{Type: "cap_result", ID: msg.ID, Status: 0, DataBytes: 4, DataStream: StreamChildData})
		_ = w.writeData(99, []byte("abcd"))
	})
	if fatal == nil || !strings.Contains(fatal.Error(), "chunk for stream 99") {
		t.Fatalf("expected a wrong-stream abort, got %v", fatal)
	}
}

// TestCapResultOversizedChildSide pins the child-side payload cap before the
// child allocates the declared buffer.
func TestCapResultOversizedChildSide(t *testing.T) {
	_, fatal := runChildRPC(t, func(msg CapMsg, w *frameWriter) {
		_ = w.writeJSON(FrameCapResult, CapResultMsg{
			Type:       "cap_result",
			ID:         msg.ID,
			Status:     0,
			DataBytes:  capability.MaxCapDataBytes + 1,
			DataStream: StreamChildData,
		})
	})
	if fatal == nil || !strings.Contains(fatal.Error(), "exceeds cap") {
		t.Fatalf("expected an oversized cap_result abort, got %v", fatal)
	}
}

// TestCapResultUnexpectedFrameChildSide pins the child-side frame set.
func TestCapResultUnexpectedFrameChildSide(t *testing.T) {
	_, fatal := runChildRPC(t, func(_ CapMsg, w *frameWriter) {
		_ = w.writeJSON(FrameLog, LogMsg{Type: "log", Line: "unexpected"})
	})
	if fatal == nil || !strings.Contains(fatal.Error(), "expected cap_result") {
		t.Fatalf("expected an unexpected-frame abort, got %v", fatal)
	}
}

// TestCapResultMalformedChildSide pins strict decoding of cap_result.
func TestCapResultMalformedChildSide(t *testing.T) {
	_, fatal := runChildRPC(t, func(_ CapMsg, w *frameWriter) {
		_ = w.write(FrameCapResult, []byte("not-json"))
	})
	if fatal == nil || !strings.Contains(fatal.Error(), "cap_result") {
		t.Fatalf("expected a malformed cap_result abort, got %v", fatal)
	}
}

// TestStreamAssemblerRejectsZeroProgress is a direct regression for the
// empty-chunk spin: a frame source that keeps returning empty chunks must be
// rejected on the first one.
func TestStreamAssemblerRejectsZeroProgress(t *testing.T) {
	calls := 0
	_, err := readStreamFrom(func() (FrameType, []byte, error) {
		calls++
		body := make([]byte, 4)
		binary.BigEndian.PutUint32(body, StreamChildData)
		return FrameData, body, nil
	}, StreamChildData, 4, capability.MaxCapDataBytes)
	if err == nil || !strings.Contains(err.Error(), "empty chunk") {
		t.Fatalf("expected an empty-chunk error, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("assembler made %d calls, want 1", calls)
	}
}
