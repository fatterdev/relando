// Package config loads Agent runtime settings from environment.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fatterdev/relando/agent/internal/capability"
	"github.com/fatterdev/relando/pkg/supply"
)

// Config is the Agent process configuration (lab-friendly env vars).
type Config struct {
	EngineURL    string
	EngineAPIKey string
	HostID       string
	DBPath       string
	// AgentKey is an inline per-host credential (discouraged; prefer KeyFile).
	AgentKey string
	// AgentKeyFile is the JSON credential file used for per-host keys and rotation.
	AgentKeyFile string
	// KeyRotateDays enables Agent self-rotation when > 0.
	KeyRotateDays int
	// ObservedJSON is optional path to a JSON file with ObservedState dimensions
	// (or a full ObservedState object). If empty, Dimensions / DimensionsEnv are used.
	ObservedJSON string
	// Dimensions are dim overrides from AGENT_DIMS JSON object, e.g. {"sql.shared":51}.
	Dimensions map[string]any
	// CampaignEntryIDs feeds when_required pulls for local pkg/matcher plans.
	CampaignEntryIDs []string
	// AutoConfirm marks the local plan confirmed and confirms Engine jobs when possible.
	AutoConfirm bool
	// Once runs a single tick then exits (smoke-friendly).
	Once bool
	// HandlerProfile is the ADR-0010 host capability profile. It is never nil:
	// an unset AGENT_HANDLER_PROFILE yields the default-deny profile.
	HandlerProfile *capability.Profile
	// PackHandlersEnabled mirrors the AGENT_PACK_HANDLERS=1 feature gate.
	PackHandlersEnabled bool
	// Endpoints is the host-local endpoint inventory. Addresses/DSNs/store
	// profile names stay local; only the identity is reported to the Engine.
	Endpoints []EndpointConfig
	// HealthEnabled gates the O5 heartbeat/progress (AGENT_HEALTH=0 is the lab
	// kill-switch; default on).
	HealthEnabled bool
	// HealthInterval is the heartbeat period (AGENT_HEALTH_INTERVAL_S, 30s).
	HealthInterval time.Duration
	// ProgressInterval is the step-level progress period while a step runs
	// (AGENT_PROGRESS_INTERVAL_S, 15s).
	ProgressInterval time.Duration
}

// EndpointConfig maps one endpoint id to a host store profile (C3). The
// store profile and its DSN secret never leave the Agent.
type EndpointConfig struct {
	EndpointID   string `json:"endpointId"`
	Kind         string `json:"kind"`
	Scope        string `json:"scope,omitempty"`
	StoreProfile string `json:"storeProfile"`
}

// Report returns the identity-only endpoint view sent in ObservedState.
func (e EndpointConfig) Report() supply.Endpoint {
	return supply.Endpoint{EndpointID: e.EndpointID, Kind: e.Kind, Scope: e.Scope}
}

// EndpointReports returns the identity-only endpoint inventory for ObservedState.
func (c Config) EndpointReports() []supply.Endpoint {
	out := make([]supply.Endpoint, 0, len(c.Endpoints))
	for _, endpoint := range c.Endpoints {
		out = append(out, endpoint.Report())
	}
	return out
}

// Load reads ENGINE_URL, ENGINE_API_KEY, HOST_ID, AGENT_DB_PATH and related env.
// A malformed AGENT_HANDLER_PROFILE fails startup (fail-closed).
func Load() (Config, error) {
	cfg := Config{
		EngineURL:        strings.TrimRight(env("ENGINE_URL", "http://127.0.0.1:8080"), "/"),
		EngineAPIKey:     env("ENGINE_API_KEY", "dev-key"),
		HostID:           env("HOST_ID", "lab-host-1"),
		DBPath:           env("AGENT_DB_PATH", "agent.db"),
		AgentKey:         env("AGENT_KEY", ""),
		AgentKeyFile:     env("AGENT_KEY_FILE", ""),
		KeyRotateDays:    envInt("AGENT_KEY_ROTATE_DAYS", 0),
		ObservedJSON:     env("AGENT_OBSERVED_JSON", ""),
		AutoConfirm:      envBool("AGENT_AUTO_CONFIRM", false),
		Once:             envBool("AGENT_ONCE", true),
		HealthEnabled:    os.Getenv("AGENT_HEALTH") != "0",
		HealthInterval:   time.Duration(envInt("AGENT_HEALTH_INTERVAL_S", 30)) * time.Second,
		ProgressInterval: time.Duration(envInt("AGENT_PROGRESS_INTERVAL_S", 15)) * time.Second,
	}
	profile, err := capability.LoadProfileFromEnv()
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", capability.EnvHandlerProfile, err)
	}
	cfg.HandlerProfile = profile
	cfg.PackHandlersEnabled = os.Getenv(capability.EnvPackHandlers) == "1"
	if raw := os.Getenv("AGENT_DIMS"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &cfg.Dimensions); err != nil {
			return Config{}, fmt.Errorf("AGENT_DIMS: %w", err)
		}
	}
	if raw := os.Getenv("AGENT_ENDPOINTS"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &cfg.Endpoints); err != nil {
			return Config{}, fmt.Errorf("AGENT_ENDPOINTS: %w", err)
		}
		seen := make(map[string]struct{}, len(cfg.Endpoints))
		for i := range cfg.Endpoints {
			e := &cfg.Endpoints[i]
			e.EndpointID = strings.TrimSpace(e.EndpointID)
			e.Kind = strings.TrimSpace(e.Kind)
			e.StoreProfile = strings.TrimSpace(e.StoreProfile)
			if e.EndpointID == "" || e.Kind == "" || e.StoreProfile == "" {
				return Config{}, fmt.Errorf("AGENT_ENDPOINTS[%d]: endpointId, kind, and storeProfile are required (fail-closed)", i)
			}
			if e.Scope == "" {
				e.Scope = "instance"
			}
			if _, dup := seen[e.EndpointID]; dup {
				return Config{}, fmt.Errorf("AGENT_ENDPOINTS[%d]: duplicate endpointId %q", i, e.EndpointID)
			}
			seen[e.EndpointID] = struct{}{}
			if _, ok := cfg.HandlerProfile.Stores[e.StoreProfile]; !ok {
				return Config{}, fmt.Errorf("AGENT_ENDPOINTS[%d]: store profile %q is not configured in AGENT_HANDLER_PROFILE", i, e.StoreProfile)
			}
		}
	}
	if raw := os.Getenv("AGENT_CAMPAIGN_ENTRY_IDS"); raw != "" {
		for _, id := range strings.Split(raw, ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				cfg.CampaignEntryIDs = append(cfg.CampaignEntryIDs, id)
			}
		}
	}
	if cfg.HostID == "" {
		return Config{}, fmt.Errorf("HOST_ID is required")
	}
	if cfg.KeyRotateDays < 0 {
		return Config{}, fmt.Errorf("AGENT_KEY_ROTATE_DAYS must be >= 0")
	}
	if cfg.KeyRotateDays > 0 && cfg.AgentKeyFile == "" {
		return Config{}, fmt.Errorf("AGENT_KEY_ROTATE_DAYS requires AGENT_KEY_FILE")
	}
	return cfg, nil
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envBool(k string, d bool) bool {
	v := os.Getenv(k)
	if v == "" {
		return d
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return d
	}
	return b
}

func envInt(k string, d int) int {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return d
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return d
	}
	return n
}
