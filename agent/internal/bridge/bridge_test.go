package bridge_test

import (
	"context"
	"testing"

	"github.com/fatterdev/relando/agent/internal/bridge"
)

func TestEnvBridge(t *testing.T) {
	t.Setenv("AGENT_BRIDGE_DIMS", `{"sql.shared":51,"net.shared":3}`)
	b := bridge.FromEnv()
	dims, err := b.ReadDims(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if dims["sql.shared"].(float64) != 51 || dims["net.shared"].(float64) != 3 {
		t.Fatalf("dims=%v", dims)
	}
}

func TestNopWhenUnset(t *testing.T) {
	t.Setenv("AGENT_BRIDGE_DIMS", "")
	b := bridge.FromEnv()
	dims, err := b.ReadDims(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(dims) != 0 {
		t.Fatalf("expected empty, got %v", dims)
	}
}
