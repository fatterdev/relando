package capability

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/fatterdev/relando/agent/internal/metrics"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// SecretLookup resolves a host secret by name. It must never log the value.
type SecretLookup func(name string) (string, bool)

// EnvSecretLookup resolves AGENT_SECRET_<NAME> and then the AGENT_SECRETS JSON
// object, matching the existing Agent secret conventions.
func EnvSecretLookup(name string) (string, bool) {
	if v := os.Getenv("AGENT_SECRET_" + secretEnvKey(name)); v != "" {
		return v, true
	}
	raw := os.Getenv("AGENT_SECRETS")
	if raw == "" {
		return "", false
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return "", false
	}
	v, ok := m[name]
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

func secretEnvKey(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// Secret resolves an in-scope secret for the current entry. The invocation
// allowlist is the three-way intersection of handler-declared secrets,
// secretRef names present in the merged params, and host profile secrets
// (ADR-0010 §6). Missing or denied secrets never fall back to an empty value.
func (b *Broker) Secret(name string) (string, error) {
	if !b.granted(packmanifest.CapResolveSecret) {
		metrics.Inc("relando_agent_broker_denials_total")
		return "", fmt.Errorf("%w: resolve_secret not granted to pack %q by host profile", ErrDenied, b.packID())
	}
	metrics.Inc("relando_agent_secret_reads_total")
	if !b.secretInScope(name) {
		return "", fmt.Errorf("%w: secret %q is outside the handler/params/host allowlist", ErrDenied, name)
	}
	value, ok := b.lookupSecret(name)
	if !ok || value == "" {
		return "", fmt.Errorf("%w: secret %q has no host value (fail-closed)", ErrNotFound, name)
	}
	return value, nil
}

// secretInScope implements the three-way allowlist intersection.
func (b *Broker) secretInScope(name string) bool {
	if name == "" {
		return false
	}
	if !containsString(b.entry.Secrets, name) {
		return false
	}
	if !b.profile.SecretGrantedForPack(b.packID(), name) {
		return false
	}
	return paramsReferenceSecret(b.entry.Params, name)
}

func (b *Broker) lookupSecret(name string) (string, bool) {
	if b.secrets != nil {
		if v, ok := b.secrets[name]; ok && v != "" {
			return v, true
		}
	}
	return EnvSecretLookup(name)
}

// inScopeSecretValues returns the values redacted from captured payloads. It is
// computed once when the broker is built so captures stay cheap and stable.
func (b *Broker) inScopeSecretValues() []string {
	if b.entry.Secrets == nil || b.profile == nil {
		return nil
	}
	seen := make(map[string]struct{})
	values := make([]string, 0, len(b.entry.Secrets))
	for _, name := range b.entry.Secrets {
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		if !b.secretInScope(name) {
			continue
		}
		value, ok := b.lookupSecret(name)
		if !ok || value == "" {
			continue
		}
		values = append(values, value)
	}
	return values
}

// paramsReferenceSecret reports whether a merged-params tree contains a
// {"secretRef":"name"} node.
func paramsReferenceSecret(v any, name string) bool {
	switch t := v.(type) {
	case map[string]any:
		if ref, ok := t["secretRef"].(string); ok && len(t) == 1 && ref == name {
			return true
		}
		for _, inner := range t {
			if paramsReferenceSecret(inner, name) {
				return true
			}
		}
	case map[string]string:
		if len(t) == 1 {
			if ref, ok := t["secretRef"]; ok && ref == name {
				return true
			}
		}
	case []any:
		for _, inner := range t {
			if paramsReferenceSecret(inner, name) {
				return true
			}
		}
	case []map[string]any:
		for _, inner := range t {
			if paramsReferenceSecret(inner, name) {
				return true
			}
		}
	}
	return false
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}
