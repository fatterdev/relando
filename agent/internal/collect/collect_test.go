package collect_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fatterdev/relando/agent/internal/bridge"
	"github.com/fatterdev/relando/agent/internal/collect"
	"github.com/fatterdev/relando/agent/internal/config"
	"github.com/fatterdev/relando/agent/internal/store"
)

func TestJournalWinsOverAgentDims(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	if err := st.SetJournalDim(ctx, "sql.shared", 52); err != nil {
		t.Fatal(err)
	}
	col := &collect.Collector{
		Store: st,
		Cfg: config.Config{
			Dimensions: map[string]any{"sql.shared": 51},
		},
		Bridge: bridge.NopBridge{},
	}
	obs, err := col.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Dimensions["sql.shared"].(float64) != 52 {
		t.Fatalf("journal must win over AGENT_DIMS seed: %v", obs.Dimensions)
	}
}

func TestBridgeSeedThenJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	col := &collect.Collector{
		Store:  st,
		Cfg:    config.Config{},
		Bridge: mapBridge{"net.shared": 7},
	}
	obs, err := col.Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Dimensions["net.shared"] != 7 {
		t.Fatalf("bridge seed missing: %v", obs.Dimensions)
	}
}

type mapBridge map[string]any

func (m mapBridge) ReadDims(context.Context) (map[string]any, error) { return m, nil }
func (mapBridge) DualWrite(context.Context, string, any) error       { return nil }
