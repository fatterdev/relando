package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/fatterdev/relando/pkg/supply"
)

func TestProbeObservationsRoundTripAndMonotonic(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Now().UTC()
	obs := supply.Observation{
		ParameterID: "db.engine.version", EndpointID: "ep1", SchemaVersion: 1,
		Value: "16.0.4125.3", ObservedAt: now, Status: supply.StatusOK,
		ProviderRef: "ext.demo.probe@1", ProviderContentHash: "hash", SigningKeyID: "key",
	}
	if err := st.UpsertProbeObservations(ctx, []supply.Observation{obs}); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListProbeObservations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Value != "16.0.4125.3" || list[0].Status != supply.StatusOK {
		t.Fatalf("list = %+v", list)
	}
	older := obs
	older.Value = "15.0.2000.5"
	older.ObservedAt = now.Add(-time.Hour)
	if err := st.UpsertProbeObservations(ctx, []supply.Observation{older}); err != nil {
		t.Fatal(err)
	}
	list, err = st.ListProbeObservations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Value != "16.0.4125.3" {
		t.Fatalf("older observation overwrote newer: %+v", list)
	}
}
