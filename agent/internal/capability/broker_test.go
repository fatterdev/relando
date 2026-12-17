package capability

import (
	"context"
	"strings"
	"testing"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/tetratelabs/wazero"
)

type fakeStoreHandler struct{ rows int64 }

func (f fakeStoreHandler) Exec(context.Context, string, StorePolicy, string, StoreRequest) (StoreResult, error) {
	return StoreResult{RowsAffected: f.rows}, nil
}

type otherStoreHandler struct{}

func (otherStoreHandler) Exec(context.Context, string, StorePolicy, string, StoreRequest) (StoreResult, error) {
	return StoreResult{}, nil
}

func TestRegisterStoreHandlerHook(t *testing.T) {
	RegisterStoreHandler(fakeStoreHandler{rows: 7})
	defer RegisterStoreHandler(nil)

	b := NewBroker(BrokerOptions{Profile: &Profile{}, Logf: func(string, ...any) {}})
	handler := b.resolveStoreHandler()
	if handler == nil {
		t.Fatal("expected registered store handler")
	}
	result, err := handler.Exec(context.Background(), "appdb", StorePolicy{}, "dsn", StoreRequest{})
	if err != nil || result.RowsAffected != 7 {
		t.Fatalf("handler result = %+v, err = %v", result, err)
	}

	explicit := NewBroker(BrokerOptions{
		Profile:      &Profile{},
		StoreHandler: otherStoreHandler{},
		Logf:         func(string, ...any) {},
	})
	if _, ok := explicit.resolveStoreHandler().(otherStoreHandler); !ok {
		t.Fatalf("explicit handler did not take precedence: %T", explicit.resolveStoreHandler())
	}
}

func TestNewHostModuleRejectsUnknownCapability(t *testing.T) {
	ctx := context.Background()
	rt := wazero.NewRuntime(ctx)
	defer func() { _ = rt.Close(ctx) }()

	b := NewBroker(BrokerOptions{Profile: &Profile{}, Logf: func(string, ...any) {}})
	_, err := b.NewHostModule(ctx, rt, []packmanifest.Capability{"root_everything"})
	if err == nil || !strings.Contains(err.Error(), "unknown import capability") {
		t.Fatalf("expected unknown capability failure, got %v", err)
	}
}

func TestBrokerProfileAccessor(t *testing.T) {
	profile := &Profile{Grant: []string{"fs_read"}}
	b := NewBroker(BrokerOptions{Profile: profile, Logf: func(string, ...any) {}})
	if b.Profile() != profile {
		t.Fatal("Profile() did not return the configured profile")
	}
}

func TestDecodeStrictRejectsUnknownFields(t *testing.T) {
	var req StoreRequest
	if err := decodeStrict([]byte(`{"statements":[],"extra":true}`), &req); err == nil {
		t.Fatal("expected unknown field rejection")
	}
	if err := decodeStrict([]byte(`{"statements":[]}`), &req); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if err := decodeStrict([]byte(`{"statements":[]}{}`), &req); err == nil {
		t.Fatal("expected trailing content rejection")
	}
}
