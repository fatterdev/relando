package paramcatalog

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ValidateProposalFields validates the optional semantic fields of a pack
// proposal without requiring the governance fields (displayName, owner, kind,
// lifecycle) that the Engine fills at admission. The pack manifest and the
// Engine proposal path share this validator; a complete contract additionally
// uses ValidateParameter.
func ValidateProposalFields(p Parameter) error {
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("id required (fail-closed)")
	}
	if !paramIDPattern.MatchString(p.ID) {
		return fmt.Errorf("id %q must be lowercase dotted (fail-closed)", p.ID)
	}
	if p.SchemaVersion < 1 {
		return fmt.Errorf("schemaVersion must be >= 1")
	}
	if p.Type != "" {
		if err := oneOf("type", p.Type, TypeInteger, TypeVersion, TypeString, TypeBoolean, TypeEnum, TypeDuration, TypeJSON); err != nil {
			return err
		}
	}
	if p.Scope != "" {
		if err := oneOf("scope", p.Scope, ScopeHost, ScopeEndpoint, ScopeDatabase, ScopeTenant, ScopeGlobal); err != nil {
			return err
		}
	}
	if p.Cardinality != "" {
		if err := oneOf("cardinality", p.Cardinality, CardinalityOne, CardinalityMany, CardinalityPerEndpoint); err != nil {
			return err
		}
	}
	if p.Sensitivity != "" {
		if err := oneOf("sensitivity", p.Sensitivity, SensitivityPublic, SensitivityInternal, SensitivitySensitive, SensitivitySecretAdjacent); err != nil {
			return err
		}
	}
	if p.WriteAuthority != "" {
		if err := oneOf("writeAuthority", p.WriteAuthority, WriteAuthorityProbeOnly, WriteAuthorityExecutor, WriteAuthorityJournal, WriteAuthorityManual, WriteAuthorityInternal); err != nil {
			return err
		}
	}
	if p.Freshness != "" {
		if err := validateFreshness(p.Freshness); err != nil {
			return err
		}
	}
	return validateSemanticFields(p)
}

// validateSemanticFields validates digestVersion, domain, constraints, unit,
// concept references and examples. It does not require the governance fields.
func validateSemanticFields(p Parameter) error {
	switch p.DigestVersion {
	case 0, DigestVersionV1:
		if p.Constraints != nil {
			return fmt.Errorf("digestVersion 2 required for constraints")
		}
		if strings.TrimSpace(p.Domain) != "" {
			if _, err := regexp.Compile(p.Domain); err != nil {
				return fmt.Errorf("domain regex: %w", err)
			}
		}
		if err := validateConceptRefs(p.ConceptRefs); err != nil {
			return err
		}
		return validateExamples(p)
	case DigestVersionV2:
		if p.Type == "" {
			return fmt.Errorf("type required for digestVersion 2")
		}
		if strings.TrimSpace(p.Domain) != "" {
			return fmt.Errorf("domain is deprecated in digestVersion 2; use constraints.pattern")
		}
		if err := validateConstraints(p.Type, p.Constraints); err != nil {
			return err
		}
		if err := validateUnit(p.Type, p.Unit); err != nil {
			return err
		}
		if err := validateConceptRefs(p.ConceptRefs); err != nil {
			return err
		}
		return validateExamples(p)
	default:
		return fmt.Errorf("digestVersion %d is not supported (want 1 or 2)", p.DigestVersion)
	}
}

func validateFreshness(value string) error {
	d, err := time.ParseDuration(value)
	if err != nil || d <= 0 {
		return fmt.Errorf("freshness %q must be a positive duration (fail-closed)", value)
	}
	return nil
}

func validateConstraints(typ string, c *Constraints) error {
	if c == nil || c.Empty() {
		if typ == TypeEnum {
			return fmt.Errorf("constraints.values required for enum")
		}
		return nil
	}
	if c.Pattern != "" {
		if typ != TypeVersion && typ != TypeString {
			return fmt.Errorf("constraints key %q is not allowed for type %q", "pattern", typ)
		}
		if _, err := regexp.Compile(c.Pattern); err != nil {
			return fmt.Errorf("constraints.pattern: %w", err)
		}
	}
	if c.Min != nil || c.Max != nil {
		if typ != TypeInteger {
			return fmt.Errorf("constraints key %q is not allowed for type %q", "min/max", typ)
		}
		if c.Min != nil && c.Max != nil && *c.Min > *c.Max {
			return fmt.Errorf("constraints.min %d is greater than max %d", *c.Min, *c.Max)
		}
	}
	if c.MinLength != nil || c.MaxLength != nil {
		if typ != TypeString {
			return fmt.Errorf("constraints key %q is not allowed for type %q", "minLength/maxLength", typ)
		}
		if c.MinLength != nil && *c.MinLength < 0 {
			return fmt.Errorf("constraints.minLength must be >= 0")
		}
		if c.MaxLength != nil && *c.MaxLength < 0 {
			return fmt.Errorf("constraints.maxLength must be >= 0")
		}
		if c.MinLength != nil && c.MaxLength != nil && *c.MinLength > *c.MaxLength {
			return fmt.Errorf("constraints.minLength %d is greater than maxLength %d", *c.MinLength, *c.MaxLength)
		}
	}
	if c.Values != nil {
		if typ != TypeEnum {
			return fmt.Errorf("constraints key %q is not allowed for type %q", "values", typ)
		}
		if len(c.Values) == 0 {
			return fmt.Errorf("constraints.values required for enum")
		}
		if len(c.Values) > MaxEnumValues {
			return fmt.Errorf("constraints.values has %d entries, maximum is %d", len(c.Values), MaxEnumValues)
		}
		seen := make(map[string]struct{}, len(c.Values))
		for _, value := range c.Values {
			if strings.TrimSpace(value) == "" {
				return fmt.Errorf("constraints.values contains an empty value")
			}
			if _, dup := seen[value]; dup {
				return fmt.Errorf("constraints.values contains duplicate %q", value)
			}
			seen[value] = struct{}{}
		}
	}
	if c.Format != "" {
		if typ != TypeString {
			return fmt.Errorf("constraints key %q is not allowed for type %q", "format", typ)
		}
		if err := oneOf("format", c.Format, FormatHostname, FormatURI, FormatSemver); err != nil {
			return err
		}
	}
	if c.MinDuration != "" || c.MaxDuration != "" {
		if typ != TypeDuration {
			return fmt.Errorf("constraints key %q is not allowed for type %q", "minDuration/maxDuration", typ)
		}
		var min, max time.Duration
		var err error
		if c.MinDuration != "" {
			min, err = time.ParseDuration(c.MinDuration)
			if err != nil {
				return fmt.Errorf("constraints.minDuration: %w", err)
			}
		}
		if c.MaxDuration != "" {
			max, err = time.ParseDuration(c.MaxDuration)
			if err != nil {
				return fmt.Errorf("constraints.maxDuration: %w", err)
			}
		}
		if c.MinDuration != "" && c.MaxDuration != "" && min > max {
			return fmt.Errorf("constraints.minDuration %s is greater than maxDuration %s", min, max)
		}
	}
	if typ == TypeEnum && len(c.Values) == 0 {
		return fmt.Errorf("constraints.values required for enum")
	}
	if typ == TypeBoolean || typ == TypeJSON {
		return fmt.Errorf("constraints are not allowed for type %q", typ)
	}
	return nil
}

func validateUnit(typ, unit string) error {
	if unit == "" {
		return nil
	}
	if typ != TypeInteger {
		return fmt.Errorf("unit is only allowed for type %q", TypeInteger)
	}
	if _, ok := LookupUnit(unit); !ok {
		return fmt.Errorf("unit %q is not a known UCUM code", unit)
	}
	return nil
}

func validateConceptRefs(refs []ConceptRef) error {
	if len(refs) > MaxConceptRefs {
		return fmt.Errorf("conceptRefs has %d entries, maximum is %d", len(refs), MaxConceptRefs)
	}
	seen := make(map[[2]string]struct{}, len(refs))
	for _, ref := range refs {
		if strings.TrimSpace(ref.System) == "" || strings.TrimSpace(ref.System) != ref.System {
			return fmt.Errorf("conceptRefs system is required and must not have surrounding whitespace")
		}
		if len(ref.System) > 64 {
			return fmt.Errorf("conceptRefs system %q is longer than 64 characters", ref.System)
		}
		if strings.TrimSpace(ref.ID) == "" || strings.TrimSpace(ref.ID) != ref.ID {
			return fmt.Errorf("conceptRefs id is required and must not have surrounding whitespace")
		}
		if len(ref.ID) > 256 {
			return fmt.Errorf("conceptRefs id %q is longer than 256 characters", ref.ID)
		}
		if ref.URL != "" {
			if len(ref.URL) > 2048 {
				return fmt.Errorf("conceptRefs url for %s/%s is longer than 2048 characters", ref.System, ref.ID)
			}
			parsed, err := url.Parse(ref.URL)
			if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
				return fmt.Errorf("conceptRefs url %q must be an absolute http or https URL", ref.URL)
			}
		}
		key := [2]string{ref.System, ref.ID}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("conceptRefs contains duplicate %s/%s", ref.System, ref.ID)
		}
		seen[key] = struct{}{}
	}
	return nil
}

func validateExamples(p Parameter) error {
	if len(p.Examples) > MaxExamples {
		return fmt.Errorf("examples has %d entries, maximum is %d", len(p.Examples), MaxExamples)
	}
	for i, example := range p.Examples {
		if err := ValidateValue(p, example); err != nil {
			return fmt.Errorf("examples[%d]: %w", i, err)
		}
	}
	return nil
}
