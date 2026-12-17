package handlerhost

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"testing"

	"github.com/fatterdev/relando/agent/internal/capability"
)

// fuzzFrame encodes one frame exactly as the wire format defines it.
func fuzzFrame(t FrameType, body []byte) []byte {
	out := make([]byte, 5+len(body))
	binary.BigEndian.PutUint32(out[:4], uint32(len(body)+1))
	out[4] = byte(t)
	copy(out[5:], body)
	return out
}

// FuzzFrameReader drives the length-prefixed frame reader with arbitrary
// bytes: out-of-range length prefixes, truncated frames, and unknown frame
// types. The reader must never panic, must reject a length outside
// [1, MaxFrameBytes] before allocating, and must never return a frame larger
// than the cap.
func FuzzFrameReader(f *testing.F) {
	seeds := [][]byte{
		fuzzFrame(FrameHello, []byte(`{"type":"hello","protocol":1,"agentApi":1,"guestAbi":1,"build":"dev"}`)),
		fuzzFrame(FrameData, []byte{0, 0, 0, 1, 'x'}),
		fuzzFrame(FrameType(0x7f), []byte("unknown-frame-type")),
		fuzzFrame(FrameResult, []byte(`{"type":"result","id":"inv-1","status":0}`)),
		{0, 0, 0, 0},                   // zero length
		{0, 0, 0, 1},                   // length one, body missing
		{0, 0, 0, 2, 0x01},             // truncated body
		{0xff, 0xff, 0xff, 0xff, 0x01}, // huge length
		{0x00, 0x10, 0x00, 0x01},       // MaxFrameBytes + 1
		{},
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fr := newFrameReader(bytes.NewReader(data))
		for i := 0; i < 256; i++ {
			_, body, err := fr.read()
			if err != nil {
				return
			}
			if len(body)+1 > MaxFrameBytes {
				t.Fatalf("reader returned a frame of %d bytes (cap %d)", len(body)+1, MaxFrameBytes)
			}
		}
	})
}

// FuzzDecodeStrict drives every strict protocol decoder with arbitrary bytes.
// It must never panic, and a successful decode must be valid JSON (strict
// decoding rejects unknown fields and trailing content).
func FuzzDecodeStrict(f *testing.F) {
	seeds := []string{
		`{"type":"hello","protocol":1,"agentApi":1,"guestAbi":1,"build":"dev","pid":1}`,
		`{"type":"invoke","id":"inv-1","execId":"ext.test@1#h","moduleBytes":1,"moduleHash":"h","moduleStream":1,"paramsBytes":0,"paramsStream":2}`,
		`{"type":"preflight","id":"pf-1","moduleBytes":1,"moduleHash":"h","moduleStream":1}`,
		`{"type":"preflight_result","id":"pf-1","status":0}`,
		`{"type":"cap","id":1,"call":"fs_read","args":{"root":"a","path":"b"},"dataBytes":0}`,
		`{"type":"cap_result","id":1,"status":0,"dataBytes":0}`,
		`{"type":"log","line":"hello"}`,
		`{"type":"result","id":"inv-1","status":0,"fail":"","resultBytes":0}`,
		`{"type":"error","id":"inv-1","class":"trap","message":"boom"}`,
		`null`,
		`{}`,
		`[]`,
		`{"type":"cap","id":1,"call":"fs_read","args":{},"extra":1}`,
		`{"type":"cap","id":1,"call":"fs_read"}{}`,
		``,
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		targets := []any{
			&HelloMsg{},
			&InvokeMsg{},
			&PreflightMsg{},
			&PreflightResultMsg{},
			&CapMsg{},
			&CapResultMsg{},
			&LogMsg{},
			&ResultMsg{},
			&ErrorMsg{},
		}
		for _, target := range targets {
			if err := decodeStrict(data, target); err == nil && !json.Valid(data) {
				t.Fatalf("decodeStrict accepted invalid JSON: %q", data)
			}
		}
	})
}

// fuzzDataFrames splits chunk into data frames on stream, using split as the
// chunk size. It mirrors the writer's chunking so the assembler sees realistic
// frames, including a wrong stream id and chunks larger than the declared size.
func fuzzDataFrames(stream uint32, chunk []byte, split int) []frame {
	if len(chunk) == 0 {
		return nil
	}
	if split <= 0 {
		split = 1
	}
	var out []frame
	for len(chunk) > 0 {
		n := split
		if n > len(chunk) {
			n = len(chunk)
		}
		body := make([]byte, 4+n)
		binary.BigEndian.PutUint32(body[:4], stream)
		copy(body[4:], chunk[:n])
		out = append(out, frame{t: FrameData, body: body})
		chunk = chunk[n:]
	}
	return out
}

// FuzzCapMsgStream drives a decoded CapMsg plus its stream assembly. Input is
// a strict CapMsg JSON line, a 4-byte chunk stream id, a 1-byte split hint,
// and chunk bytes. The shared assembler must reject wrong stream ids, chunks
// beyond the declared size, short streams, and declared sizes above the cap,
// and must return exactly the declared bytes for a well-formed stream.
func FuzzCapMsgStream(f *testing.F) {
	capLine := `{"type":"cap","id":1,"call":"fs_read","args":{"root":"a","path":"b"},"dataBytes":4,"dataStream":3}`
	seeds := [][]byte{
		append(append([]byte(capLine+"\n"), []byte{0, 0, 0, 3, 2}...), []byte("abcd")...),
		append(append([]byte(capLine+"\n"), []byte{0, 0, 0, 9, 2}...), []byte("abcd")...),
		append(append([]byte(capLine+"\n"), []byte{0, 0, 0, 3, 2}...), []byte("abcdef")...),
		append(append([]byte(capLine+"\n"), []byte{0, 0, 0, 3, 6}...), []byte("abcdef")...),
		append(append([]byte(capLine+"\n"), []byte{0, 0, 0, 3, 2}...), []byte("ab")...),
		[]byte(`{"type":"cap","id":1,"call":"fs_read","dataBytes":0,"dataStream":3}` + "\n" + "\x00\x00\x00\x03\x01x"),
		[]byte(`{"type":"cap","id":1,"call":"fs_read","dataBytes":-1,"dataStream":3}` + "\n" + "\x00\x00\x00\x03\x01x"),
		[]byte(`{"type":"cap","id":1,"call":"fs_read","dataBytes":999999999,"dataStream":3}` + "\n" + "\x00\x00\x00\x03\x01x"),
		[]byte("not-json\n\x00\x00\x00\x03\x01x"),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		parts := bytes.SplitN(data, []byte{'\n'}, 2)
		if len(parts) != 2 || len(parts[1]) < 5 {
			return
		}
		var msg CapMsg
		if err := decodeStrict(parts[0], &msg); err != nil {
			return
		}
		if msg.DataBytes > 1<<20 {
			// Keep fuzz iterations fast; the cap boundary has a dedicated
			// unit test.
			return
		}
		chunkStream := binary.BigEndian.Uint32(parts[1][:4])
		split := int(parts[1][4])
		chunk := parts[1][5:]
		frames := fuzzDataFrames(chunkStream, chunk, split)
		next := func() (FrameType, []byte, error) {
			if len(frames) == 0 {
				return 0, nil, io.EOF
			}
			f := frames[0]
			frames = frames[1:]
			return f.t, f.body, nil
		}
		got, err := readStreamFrom(next, msg.DataStream, msg.DataBytes, capability.MaxCapDataBytes)
		switch {
		case msg.DataBytes < 0 || msg.DataBytes > capability.MaxCapDataBytes:
			if err == nil {
				t.Fatalf("declared size %d accepted (cap %d)", msg.DataBytes, capability.MaxCapDataBytes)
			}
		case msg.DataBytes == 0:
			if err != nil {
				t.Fatalf("zero declared size rejected: %v", err)
			}
		case chunkStream != msg.DataStream:
			if err == nil {
				t.Fatalf("chunk stream %d accepted while expecting %d", chunkStream, msg.DataStream)
			}
		case len(chunk) > msg.DataBytes:
			if err == nil {
				// The declared stream completed exactly at a frame boundary.
				// The remaining frames are outside the stream and the parent
				// dispatch loop rejects them as unexpected frames (pinned by
				// TestStreamBeyondDeclaredFailsClosed).
				if !bytes.Equal(got, chunk[:msg.DataBytes]) {
					t.Fatalf("assembled %q, want %q", got, chunk[:msg.DataBytes])
				}
				if len(frames) == 0 {
					t.Fatalf("oversized chunk of %d bytes accepted for declared %d without a leftover frame", len(chunk), msg.DataBytes)
				}
			}
		case len(chunk) == msg.DataBytes:
			if err != nil {
				t.Fatalf("well-formed stream rejected: %v", err)
			}
			if !bytes.Equal(got, chunk) {
				t.Fatalf("assembled %q, want %q", got, chunk)
			}
		default: // len(chunk) < msg.DataBytes
			if err == nil {
				t.Fatalf("short stream of %d bytes accepted for declared %d", len(chunk), msg.DataBytes)
			}
		}
	})
}

// TestStreamDeclaredCapRejected pins the pre-allocation bound: a declared size
// above the session cap fails closed before any buffer is allocated.
func TestStreamDeclaredCapRejected(t *testing.T) {
	for _, total := range []int{-1, capability.MaxCapDataBytes + 1} {
		_, err := readStreamFrom(func() (FrameType, []byte, error) {
			t.Fatal("frame source must not be called for an out-of-range declaration")
			return 0, nil, io.EOF
		}, StreamChildData, total, capability.MaxCapDataBytes)
		if err == nil {
			t.Fatalf("declared size %d accepted (cap %d)", total, capability.MaxCapDataBytes)
		}
	}
}
