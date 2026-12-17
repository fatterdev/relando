package execasset

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// MergeParams merges defaults ← entry params ← host profile (later wins).
// Maps of the form {"secretRef":"name"} resolve to the secret string value.
func MergeParams(defaults, entry, host map[string]any, secrets map[string]string) (map[string]any, error) {
	out := map[string]any{}
	for _, layer := range []map[string]any{defaults, entry, host} {
		if layer == nil {
			continue
		}
		for k, v := range layer {
			out[k] = v
		}
	}
	return resolveSecrets(out, secrets)
}

func resolveSecrets(m map[string]any, secrets map[string]string) (map[string]any, error) {
	out := make(map[string]any, len(m))
	for k, v := range m {
		resolved, err := resolveValue(v, secrets)
		if err != nil {
			return nil, err
		}
		out[k] = resolved
	}
	return out, nil
}

func resolveValue(v any, secrets map[string]string) (any, error) {
	switch t := v.(type) {
	case map[string]any:
		if ref, ok := t["secretRef"].(string); ok && len(t) == 1 {
			return lookupSecret(ref, secrets)
		}
		inner := make(map[string]any, len(t))
		for k, vv := range t {
			r, err := resolveValue(vv, secrets)
			if err != nil {
				return nil, err
			}
			inner[k] = r
		}
		return inner, nil
	default:
		return v, nil
	}
}

func lookupSecret(ref string, secrets map[string]string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", fmt.Errorf("empty secretRef")
	}
	if secrets != nil {
		if v, ok := secrets[ref]; ok {
			return v, nil
		}
	}
	envKey := "AGENT_SECRET_" + secretEnvKey(ref)
	if v := os.Getenv(envKey); v != "" {
		return v, nil
	}
	return "", fmt.Errorf("secretRef %q not found (fail-closed)", ref)
}

func secretEnvKey(ref string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(ref) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// HostParamsFromEnv reads AGENT_HOST_PARAMS JSON object into a map (optional).
func HostParamsFromEnv() map[string]any {
	raw := os.Getenv("AGENT_HOST_PARAMS")
	if raw == "" {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}

// SecretsFromEnv reads AGENT_SECRETS JSON object of string→string.
func SecretsFromEnv() map[string]string {
	raw := os.Getenv("AGENT_SECRETS")
	if raw == "" {
		return nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil
	}
	return m
}
