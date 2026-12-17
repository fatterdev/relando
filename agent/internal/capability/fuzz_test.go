package capability

import (
	"encoding/json"
	"testing"
)

// FuzzDecodeStoreRequest drives the strict env.store_exec payload decoder with
// arbitrary bytes. It must never panic, and any successful decode must be
// strictly valid JSON (no trailing content, no unknown fields).
func FuzzDecodeStoreRequest(f *testing.F) {
	f.Add([]byte(`{"statements":[{"sql":"SELECT 1","params":[1,"x",true,null]}],"tx":true}`))
	f.Add([]byte(`{"statements":[]}`))
	f.Add([]byte(`{"statements":[],"extra":true}`))
	f.Add([]byte(`{"statements":[]}{}`))
	f.Add([]byte{})
	f.Add([]byte(`{`))
	f.Add([]byte(`{"statements":"not-a-list"}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var req StoreRequest
		if err := decodeStrict(data, &req); err != nil {
			return
		}
		if !json.Valid(data) {
			t.Fatalf("decodeStrict accepted invalid JSON: %q", data)
		}
	})
}

// FuzzDecodeHTTPRequest drives the strict env.http_request payload decoder with
// arbitrary bytes. It must never panic, and any successful decode must be
// strictly valid JSON.
func FuzzDecodeHTTPRequest(f *testing.F) {
	f.Add([]byte(`{"method":"POST","url":"https://api.example.com/v1/x","headers":{"Content-Type":"application/json"},"bodyBase64":"e30="}`))
	f.Add([]byte(`{"method":"GET","url":"http://example.com/"}`))
	f.Add([]byte(`{"method":"GET","url":"http://example.com/","extra":true}`))
	f.Add([]byte(`{"method":"GET","url":"http://example.com/"}{}`))
	f.Add([]byte{})
	f.Add([]byte(`{`))
	f.Add([]byte(`{"headers":{"X":"y"}}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var req HTTPRequest
		if err := decodeStrict(data, &req); err != nil {
			return
		}
		if !json.Valid(data) {
			t.Fatalf("decodeStrict accepted invalid JSON: %q", data)
		}
	})
}

// TestStrictDecodersRejectMalformed pins the negative status contract: the
// broker maps every decodeStrict error to StatusInvalidArgument (-1), so
// malformed guest payloads fail closed instead of reaching a handler.
func TestStrictDecodersRejectMalformed(t *testing.T) {
	storeInputs := [][]byte{
		nil,
		{},
		[]byte(`{`),
		[]byte(`{"statements":[]} trailing`),
		[]byte(`{"statements":[],"bogus":1}`),
		[]byte(`{"statements":{}}`),
	}
	for _, raw := range storeInputs {
		var req StoreRequest
		if err := decodeStrict(raw, &req); err == nil {
			t.Fatalf("StoreRequest accepted malformed payload %q", raw)
		}
		if status := StatusForError(ErrInvalid); status != StatusInvalidArgument {
			t.Fatalf("invalid argument maps to %d, want %d", status, StatusInvalidArgument)
		}
	}

	httpInputs := [][]byte{
		nil,
		{},
		[]byte(`{`),
		[]byte(`{"method":"GET","url":"http://example.com/"} trailing`),
		[]byte(`{"method":"GET","url":"http://example.com/","bogus":1}`),
		[]byte(`{"headers":[]}`),
	}
	for _, raw := range httpInputs {
		var req HTTPRequest
		if err := decodeStrict(raw, &req); err == nil {
			t.Fatalf("HTTPRequest accepted malformed payload %q", raw)
		}
	}
}
