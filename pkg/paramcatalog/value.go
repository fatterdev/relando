package paramcatalog

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var defaultVersionPattern = regexp.MustCompile(`^\d+(\.\d+){1,3}$`)

var semverPattern = regexp.MustCompile(`^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

// ValidateValue validates an observation value against the contract. v1
// contracts keep their historical behavior (domain only for version, enum
// string-only, json any); v2 contracts enforce their type-specific constraints.
// No implicit coercion: a value that does not match is an error observation.
func ValidateValue(p Parameter, value any) error {
	switch p.Type {
	case TypeInteger:
		n, ok := integerValue(value)
		if !ok {
			return fmt.Errorf("value %v is not an integer", value)
		}
		if c := p.Constraints; c != nil {
			if c.Min != nil && n < *c.Min {
				return fmt.Errorf("value %d is below minimum %d", n, *c.Min)
			}
			if c.Max != nil && n > *c.Max {
				return fmt.Errorf("value %d is above maximum %d", n, *c.Max)
			}
		}
	case TypeVersion:
		s, ok := value.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return fmt.Errorf("value %v is not a version string", value)
		}
		pattern := defaultVersionPattern
		if p.Constraints != nil && strings.TrimSpace(p.Constraints.Pattern) != "" {
			compiled, err := regexp.Compile(p.Constraints.Pattern)
			if err != nil {
				return fmt.Errorf("catalog constraints.pattern: %w", err)
			}
			pattern = compiled
		} else if strings.TrimSpace(p.Domain) != "" {
			compiled, err := regexp.Compile(p.Domain)
			if err != nil {
				return fmt.Errorf("catalog domain: %w", err)
			}
			pattern = compiled
		}
		if !pattern.MatchString(s) {
			return fmt.Errorf("value %q does not match %s", s, pattern)
		}
	case TypeString:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("value %v is not a string", value)
		}
		if c := p.Constraints; c != nil {
			if c.MinLength != nil && len(s) < *c.MinLength {
				return fmt.Errorf("value length %d is below minimum %d", len(s), *c.MinLength)
			}
			if c.MaxLength != nil && len(s) > *c.MaxLength {
				return fmt.Errorf("value length %d is above maximum %d", len(s), *c.MaxLength)
			}
			if c.Pattern != "" {
				compiled, err := regexp.Compile(c.Pattern)
				if err != nil {
					return fmt.Errorf("catalog constraints.pattern: %w", err)
				}
				if !compiled.MatchString(s) {
					return fmt.Errorf("value %q does not match %s", s, compiled)
				}
			}
			if c.Format != "" {
				if err := validateFormat(c.Format, s); err != nil {
					return err
				}
			}
		}
	case TypeEnum:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("value %v is not a string", value)
		}
		if p.Constraints != nil && len(p.Constraints.Values) > 0 && !containsString(p.Constraints.Values, s) {
			return fmt.Errorf("value %q is not one of %v", s, p.Constraints.Values)
		}
	case TypeBoolean:
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("value %v is not a boolean", value)
		}
	case TypeDuration:
		s, ok := value.(string)
		if !ok {
			return fmt.Errorf("value %v is not a duration string", value)
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("value %q is not a duration", s)
		}
		if c := p.Constraints; c != nil {
			if c.MinDuration != "" {
				min, err := time.ParseDuration(c.MinDuration)
				if err != nil {
					return fmt.Errorf("catalog constraints.minDuration: %w", err)
				}
				if d < min {
					return fmt.Errorf("value %s is below minimum %s", d, min)
				}
			}
			if c.MaxDuration != "" {
				max, err := time.ParseDuration(c.MaxDuration)
				if err != nil {
					return fmt.Errorf("catalog constraints.maxDuration: %w", err)
				}
				if d > max {
					return fmt.Errorf("value %s is above maximum %s", d, max)
				}
			}
		}
	case TypeJSON:
		// Any JSON value is valid; SR6 may add a schema.
	default:
		return fmt.Errorf("unknown catalog type %q", p.Type)
	}
	return nil
}

// integerValue preserves the v1 no-coercion rules. It intentionally accepts
// only the types the observation ingress can produce.
func integerValue(v any) (int64, bool) {
	switch t := v.(type) {
	case int:
		return int64(t), true
	case int64:
		return t, true
	case float64:
		if math.IsNaN(t) || math.IsInf(t, 0) || t != math.Trunc(t) ||
			t < math.MinInt64 || t > math.MaxInt64 {
			return 0, false
		}
		return int64(t), true
	case json.Number:
		i, err := t.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func validateFormat(format, value string) error {
	switch format {
	case FormatHostname:
		if !validHostname(value) {
			return fmt.Errorf("value %q is not a valid hostname", value)
		}
	case FormatURI:
		if !validURI(value) {
			return fmt.Errorf("value %q is not a valid URI", value)
		}
	case FormatSemver:
		if !semverPattern.MatchString(value) {
			return fmt.Errorf("value %q is not a valid semantic version", value)
		}
	default:
		return fmt.Errorf("unknown string format %q", format)
	}
	return nil
}

func validURI(value string) bool {
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.Scheme != ""
}

func validHostname(value string) bool {
	value = strings.TrimSuffix(value, ".")
	if len(value) == 0 || len(value) > 253 {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
				(r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	return true
}
