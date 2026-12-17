// Package bridge connects the Agent to an optional progressive journal (P1).
package bridge

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
)

// ProgressiveJournalBridge reads (and optionally dual-writes) dimension values
// from a host progressive journal or lab override.
type ProgressiveJournalBridge interface {
	ReadDims(ctx context.Context) (map[string]any, error)
	// DualWrite is optional; NopBridge / EnvBridge ignore it.
	DualWrite(ctx context.Context, dim string, value any) error
}

// NopBridge returns empty dims and ignores dual-writes.
type NopBridge struct{}

func (NopBridge) ReadDims(context.Context) (map[string]any, error) {
	return map[string]any{}, nil
}

func (NopBridge) DualWrite(context.Context, string, any) error { return nil }

// EnvBridge merges AGENT_BRIDGE_DIMS JSON (object of dim → value) into collect.
type EnvBridge struct{}

func (EnvBridge) ReadDims(context.Context) (map[string]any, error) {
	raw := os.Getenv("AGENT_BRIDGE_DIMS")
	if raw == "" {
		return map[string]any{}, nil
	}
	var dims map[string]any
	if err := json.Unmarshal([]byte(raw), &dims); err != nil {
		return nil, fmt.Errorf("AGENT_BRIDGE_DIMS: %w", err)
	}
	if dims == nil {
		return map[string]any{}, nil
	}
	return dims, nil
}

func (EnvBridge) DualWrite(context.Context, string, any) error { return nil }

// FromEnv returns EnvBridge when AGENT_BRIDGE_DIMS is set, otherwise NopBridge.
func FromEnv() ProgressiveJournalBridge {
	if os.Getenv("AGENT_BRIDGE_DIMS") != "" {
		return EnvBridge{}
	}
	return NopBridge{}
}
