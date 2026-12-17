// Package collect builds ObservedState for Engine report.
package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/fatterdev/relando/agent/internal/bridge"
	"github.com/fatterdev/relando/agent/internal/config"
	"github.com/fatterdev/relando/agent/internal/store"
	"github.com/fatterdev/relando/pkg/matcher"
	"github.com/fatterdev/relando/pkg/paramcatalog"
	"github.com/fatterdev/relando/pkg/supply"
)

// ObservedState matches contracts/openapi-v0.yaml ObservedState.
type ObservedState struct {
	ReportedAt        time.Time            `json:"reportedAt"`
	Dimensions        matcher.DimMap       `json:"dimensions"`
	AppliedEntries    []store.AppliedEntry `json:"appliedEntries,omitempty"`
	JournalSource     string               `json:"journalSource,omitempty"`
	ProductsInstalled []string             `json:"productsInstalled,omitempty"`
	DatabaseIdentity  *string              `json:"databaseIdentity,omitempty"`
	LegacySQLNum      *int                 `json:"legacySqlNum,omitempty"`
	LegacyNetNum      *int                 `json:"legacyNetNum,omitempty"`
	RebootPending     bool                 `json:"rebootPending"`
	InstallingJobID   *string              `json:"installingJobId,omitempty"`
	// ProbeAPI/vocabularyVersion advertise the D10 probe runtime. Old Agents
	// omit them and are fenced by the Engine for catalogued-parameter steps.
	ProbeAPI          int    `json:"probeApi,omitempty"`
	VocabularyVersion string `json:"vocabularyVersion,omitempty"`
	// KnownParameters is the resolvable set a probeApi >= 3 Agent reports
	// (C5 M6). In v1 it is the embedded floor; C5b extends it with verified
	// signed supplements. The Engine fences only the parameters outside it.
	KnownParameters *supply.KnownParameters `json:"knownParameters,omitempty"`
	Platform        string                  `json:"platform,omitempty"`
	Endpoints       []supply.Endpoint       `json:"endpoints,omitempty"`
}

// Collector assembles dimensions from SQLite journal + config / file / env.
type Collector struct {
	Store     *store.Store
	Cfg       config.Config
	Bridge    bridge.ProgressiveJournalBridge
	Endpoints []supply.Endpoint
	// CatalogProvider returns the evaluation catalog (floor ∪ verified signed
	// supplements, C5b/M7). Nil keeps the embedded floor.
	CatalogProvider func() *paramcatalog.Catalog
}

// Collect merges lab seeds with the authoritative SQLite journal.
// Precedence (low → high): bridge → AGENT_OBSERVED_JSON / AGENT_DIMS seed → journal.
// Journal always wins for dims already applied by executors (Phase 2 exit / multi-tick).
func (c *Collector) Collect(ctx context.Context) (ObservedState, error) {
	dims := matcher.DimMap{}
	usedBridge := false

	br := c.Bridge
	if br == nil {
		br = bridge.FromEnv()
	}
	if bd, err := br.ReadDims(ctx); err != nil {
		return ObservedState{}, err
	} else if len(bd) > 0 {
		usedBridge = true
		for k, v := range bd {
			dims[k] = v
		}
	}

	if c.Cfg.ObservedJSON != "" {
		raw, err := os.ReadFile(c.Cfg.ObservedJSON)
		if err != nil {
			return ObservedState{}, fmt.Errorf("AGENT_OBSERVED_JSON: %w", err)
		}
		var file struct {
			Dimensions map[string]any `json:"dimensions"`
		}
		if err := json.Unmarshal(raw, &file); err != nil {
			return ObservedState{}, err
		}
		if file.Dimensions != nil {
			for k, v := range file.Dimensions {
				dims[k] = v
			}
		} else {
			var flat map[string]any
			if err := json.Unmarshal(raw, &flat); err != nil {
				return ObservedState{}, err
			}
			delete(flat, "reportedAt")
			delete(flat, "rebootPending")
			for k, v := range flat {
				dims[k] = v
			}
		}
	}

	for k, v := range c.Cfg.Dimensions {
		dims[k] = v
	}

	var applied []store.AppliedEntry
	catalog, err := paramcatalog.Load()
	if err != nil {
		return ObservedState{}, err
	}
	if c.CatalogProvider != nil {
		if merged := c.CatalogProvider(); merged != nil {
			catalog = merged
		}
	}
	if c.Store != nil {
		jm, err := c.Store.JournalMap(ctx)
		if err != nil {
			return ObservedState{}, err
		}
		for k, v := range jm {
			dims[k] = v
		}
		if ae, err := c.Store.ListAppliedEntries(ctx); err == nil && len(ae) > 0 {
			applied = ae
			for _, item := range ae {
				matcher.RecordApplied(dims, item.EntryID, item.Rev)
			}
		}
		observations, err := c.Store.ListProbeObservations(ctx)
		if err != nil {
			return ObservedState{}, err
		}
		supply.ApplyObservations(dims, observations, catalog, c.Endpoints, time.Now().UTC())
	}

	// Lab defaults so /due can plan against empty journal + no seed.
	if len(dims) == 0 {
		dims["sql.shared"] = 51
	}

	rebootPending := false
	if c.Store != nil {
		if pending, _, err := c.Store.GetRebootCheckpoint(ctx); err == nil {
			rebootPending = pending
		}
	}

	jSource := "agent"
	if usedBridge && len(applied) == 0 {
		jSource = "legacy-bridge"
	}

	st := ObservedState{
		ReportedAt:        time.Now().UTC(),
		Dimensions:        dims,
		AppliedEntries:    applied,
		JournalSource:     jSource,
		RebootPending:     rebootPending,
		ProbeAPI:          supply.ProbeAPI,
		VocabularyVersion: matcher.VocabularyVersion,
		Platform:          runtime.GOOS,
		Endpoints:         append([]supply.Endpoint(nil), c.Endpoints...),
	}
	known := supply.KnownParametersFromCatalog(catalog)
	st.KnownParameters = &known

	// Bridge: expose legacy progressive counters when present under aliases.
	if v, ok := dims["sql"]; ok {
		if n, ok := asInt(v); ok {
			st.LegacySQLNum = &n
		}
	} else if v, ok := dims["sql.shared"]; ok {
		if n, ok := asInt(v); ok {
			st.LegacySQLNum = &n
		}
	}
	if v, ok := dims["net"]; ok {
		if n, ok := asInt(v); ok {
			st.LegacyNetNum = &n
		}
	} else if v, ok := dims["net.shared"]; ok {
		if n, ok := asInt(v); ok {
			st.LegacyNetNum = &n
		}
	}

	return st, nil
}

func asInt(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case int:
		return t, true
	case int64:
		return int(t), true
	case json.Number:
		i, err := t.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}
