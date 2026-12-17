package capability

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
)

func rpcTestBroker(t *testing.T, profile *Profile, entry Entry, secrets map[string]string, opts ...func(*BrokerOptions)) *Broker {
	t.Helper()
	brokerOpts := BrokerOptions{
		Profile:  profile,
		Entry:    entry,
		Secrets:  secrets,
		Evidence: NewEvidenceStore(t.TempDir()),
		Logf:     func(string, ...any) {},
	}
	for _, opt := range opts {
		opt(&brokerOpts)
	}
	return NewBroker(brokerOpts)
}

func TestDispatchRPCFSRead(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "x.txt"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := &Profile{Grant: []string{"fs_read"}, FS: FSConfig{Roots: map[string]string{"app": root}}}
	entry := Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	b := rpcTestBroker(t, profile, entry, nil)
	ctx := context.Background()

	res := b.DispatchRPC(ctx, RPCCall{Call: RPCCallFSRead, Args: json.RawMessage(`{"root":"app","path":"x.txt"}`)}, nil)
	if res.Status != StatusOK || string(res.Data) != "data" {
		t.Fatalf("granted fs_read = %+v", res)
	}

	denied := rpcTestBroker(t, &Profile{}, entry, nil)
	if res := denied.DispatchRPC(ctx, RPCCall{Call: RPCCallFSRead, Args: json.RawMessage(`{"root":"app","path":"x.txt"}`)}, nil); res.Status != StatusDenied {
		t.Fatalf("denied fs_read status = %d, want %d", res.Status, StatusDenied)
	}

	if res := b.DispatchRPC(ctx, RPCCall{Call: RPCCallFSRead, InvalidArgs: true}, nil); res.Status != StatusInvalidArgument {
		t.Fatalf("invalid args status = %d, want %d", res.Status, StatusInvalidArgument)
	}
	if res := b.DispatchRPC(ctx, RPCCall{Call: RPCCallFSRead, Oversized: true}, nil); res.Status != StatusLimitExceeded {
		t.Fatalf("oversized status = %d, want %d", res.Status, StatusLimitExceeded)
	}
	if res := b.DispatchRPC(ctx, RPCCall{Call: "env.bogus"}, nil); res.Status != StatusDenied {
		t.Fatalf("unknown call status = %d, want %d (no dynamic dispatch)", res.Status, StatusDenied)
	}
}

// TestDispatchRPCGrantCheckFirst keeps the in-process ordering: the grant
// check decides before argument flags, so a denied call returns -3 even with
// malformed arguments.
func TestDispatchRPCGrantCheckFirst(t *testing.T) {
	entry := Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSRead}}
	denied := rpcTestBroker(t, &Profile{}, entry, nil)
	res := denied.DispatchRPC(context.Background(), RPCCall{Call: RPCCallFSRead, InvalidArgs: true, Oversized: true}, nil)
	if res.Status != StatusDenied {
		t.Fatalf("status = %d, want %d (grant check first)", res.Status, StatusDenied)
	}
}

func TestDispatchRPCPayloadCaps(t *testing.T) {
	profile := &Profile{Grant: []string{"fs_write_scoped"}, FS: FSConfig{Roots: map[string]string{"app": t.TempDir()}}}
	entry := Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapFSWriteScoped}}
	b := rpcTestBroker(t, profile, entry, nil)
	ctx := context.Background()

	if res := b.DispatchRPC(ctx, RPCCall{Call: RPCCallFSWrite, Args: json.RawMessage(`{"root":"app","path":"out.txt"}`)}, make([]byte, MaxFSWriteBytes+1)); res.Status != StatusLimitExceeded {
		t.Fatalf("oversized fs_write status = %d, want %d", res.Status, StatusLimitExceeded)
	}

	toolProfile := &Profile{Grant: []string{"tool_run"}}
	toolEntry := Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapToolRun}}
	tb := rpcTestBroker(t, toolProfile, toolEntry, nil)
	if res := tb.DispatchRPC(ctx, RPCCall{Call: RPCCallToolRun, Args: json.RawMessage(`{"tool":"psql"}`)}, make([]byte, MaxToolArgsBytes+1)); res.Status != StatusLimitExceeded {
		t.Fatalf("oversized tool args status = %d, want %d", res.Status, StatusLimitExceeded)
	}
}

type rpcStoreHandler struct{ calls int }

func (h *rpcStoreHandler) Exec(context.Context, string, StorePolicy, string, StoreRequest) (StoreResult, error) {
	h.calls++
	return StoreResult{RowsAffected: 3}, nil
}

func TestDispatchRPCStoreExec(t *testing.T) {
	handler := &rpcStoreHandler{}
	profile := &Profile{
		Grant:  []string{"store_exec"},
		Stores: map[string]StorePolicy{"appdb": {Driver: "sqlite", DSNSecret: "dbDsn"}},
	}
	entry := Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapStoreExec}}
	b := rpcTestBroker(t, profile, entry, map[string]string{"dbDsn": "file:test.db"}, func(o *BrokerOptions) {
		o.StoreHandler = handler
	})
	res := b.DispatchRPC(context.Background(), RPCCall{Call: RPCCallStoreExec, Args: json.RawMessage(`{"profile":"appdb"}`)}, []byte(`{"statements":[]}`))
	if res.Status != StatusOK {
		t.Fatalf("store_exec status = %d", res.Status)
	}
	if handler.calls != 1 {
		t.Fatalf("store calls = %d, want 1", handler.calls)
	}
	if !strings.Contains(string(res.Data), `"rowsAffected":3`) {
		t.Fatalf("store response = %s", res.Data)
	}

	missing := rpcTestBroker(t, &Profile{}, entry, nil)
	if res := missing.DispatchRPC(context.Background(), RPCCall{Call: RPCCallStoreExec, Args: json.RawMessage(`{"profile":"appdb"}`)}, nil); res.Status != StatusDenied {
		t.Fatalf("ungranted store status = %d, want %d", res.Status, StatusDenied)
	}
}

type rpcTCPConn struct {
	reads int
}

func (c *rpcTCPConn) Read(_ context.Context, buf []byte) (int, error) {
	c.reads++
	if c.reads > 1 {
		return 0, io.EOF
	}
	return copy(buf, "hello"), nil
}
func (c *rpcTCPConn) Write(_ context.Context, data []byte) (int, error) { return len(data), nil }
func (c *rpcTCPConn) Close() error                                      { return nil }

type rpcTCPHandler struct{ calls int }

func (h *rpcTCPHandler) Connect(context.Context, TCPPolicy, string, int, bool) (TCPConn, error) {
	h.calls++
	return &rpcTCPConn{}, nil
}

func TestDispatchRPCTCP(t *testing.T) {
	handler := &rpcTCPHandler{}
	profile := &Profile{
		Grant: []string{"net_tcp"},
		Net: NetConfig{TCP: TCPPolicy{
			Allow:    []TCPAllow{{Host: "device.local", Port: 9000}},
			MaxConns: 2,
			MaxBytes: 1024,
			Timeout:  "5s",
		}},
	}
	entry := Entry{ID: "probe", Capabilities: []packmanifest.Capability{packmanifest.CapNetTCP}}
	b := rpcTestBroker(t, profile, entry, nil, func(o *BrokerOptions) { o.TCPHandler = handler })
	ctx := context.Background()

	res := b.DispatchRPC(ctx, RPCCall{Call: RPCCallTCPConnect, Args: json.RawMessage(`{"host":"device.local","port":9000,"tls":false}`)}, nil)
	if res.Status != StatusOK || res.Handle == 0 {
		t.Fatalf("tcp_connect = %+v", res)
	}
	handle := strconv.Itoa(int(res.Handle))
	read := b.DispatchRPC(ctx, RPCCall{Call: RPCCallTCPRead, Args: json.RawMessage(`{"handle":` + handle + `,"maxBytes":16}`)}, nil)
	if read.Status != 5 || string(read.Data) != "hello" {
		t.Fatalf("tcp_read = %+v", read)
	}
	if closed := b.DispatchRPC(ctx, RPCCall{Call: RPCCallTCPClose, Args: json.RawMessage(`{"handle":` + handle + `}`)}, nil); closed.Status != StatusOK {
		t.Fatalf("tcp_close status = %d", closed.Status)
	}
	if res := b.DispatchRPC(ctx, RPCCall{Call: RPCCallTCPConnect, Args: json.RawMessage(`{"host":"other.local","port":9000}`)}, nil); res.Status != StatusDenied {
		t.Fatalf("non-allowlisted connect status = %d, want %d", res.Status, StatusDenied)
	}
}

func TestCaptureSurfaceRedaction(t *testing.T) {
	const value = "S3CRET_VALUE"
	profile := &Profile{Grant: []string{"resolve_secret"}, Secrets: []string{"dbCred"}}
	entry := Entry{
		ID:           "handler",
		Capabilities: []packmanifest.Capability{packmanifest.CapResolveSecret},
		Secrets:      []string{"dbCred"},
		Params:       map[string]any{"credentials": map[string]any{"secretRef": "dbCred"}},
	}
	b := rpcTestBroker(t, profile, entry, map[string]string{"dbCred": value})

	b.AppendLog("logging " + value)
	b.SetFail("failed with " + value)
	if status := b.SetResult([]byte(`{"v":"` + value + `"}`)); status != StatusOK {
		t.Fatalf("SetResult status = %d", status)
	}
	capture := b.Capture()
	if len(capture.Logs) != 1 || strings.Contains(capture.Logs[0], value) || !strings.Contains(capture.Logs[0], Redacted) {
		t.Fatalf("logs = %v", capture.Logs)
	}
	if strings.Contains(capture.Fail, value) || !strings.Contains(capture.Fail, Redacted) {
		t.Fatalf("fail = %q", capture.Fail)
	}
	if strings.Contains(string(capture.Result), value) || !strings.Contains(string(capture.Result), Redacted) {
		t.Fatalf("result = %q", capture.Result)
	}

	if status := b.SetResult([]byte("not-json")); status != StatusInvalidArgument {
		t.Fatalf("invalid result status = %d", status)
	}
	if status := b.SetResult(make([]byte, MaxResultBytes+1)); status != StatusLimitExceeded {
		t.Fatalf("oversized result status = %d", status)
	}
	if got := b.Redact("x " + value); strings.Contains(got, value) {
		t.Fatalf("Redact = %q", got)
	}
}

func TestImportExports(t *testing.T) {
	for _, c := range packmanifest.KnownCapabilities() {
		if !packmanifest.IsGuestCapability(c) {
			if _, ok := ImportExports(c); ok {
				t.Fatalf("host-only capability %s must not have guest exports", c)
			}
			continue
		}
		exports, ok := ImportExports(c)
		if !ok || len(exports) == 0 {
			t.Fatalf("capability %s has no exports", c)
		}
	}
	exports, ok := ImportExports(packmanifest.CapNetTCP)
	if !ok || len(exports) != 4 {
		t.Fatalf("net_tcp exports = %v", exports)
	}
	if _, ok := ImportExports("ext.unknown"); ok {
		t.Fatal("unknown capability must fail closed")
	}
}
