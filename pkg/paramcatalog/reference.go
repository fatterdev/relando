package paramcatalog

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// RenderParameterReference renders the checked-in Markdown reference of the
// catalog floor: one row per contract sorted by (id, schemaVersion), with the
// semantic fields the Portal shows (digest version, unit, constraints, concept
// refs, examples). The output is deterministic and includes the floor digest;
// docs/parameter-reference.md is compared byte-for-byte by
// TestParameterReference, so a floor change without a regenerated reference
// fails the test.
func RenderParameterReference(c *Catalog) string {
	if c == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Parameter reference\n\n")
	b.WriteString("Generated from `pkg/paramcatalog/catalog.json`; do not edit by hand.\n")
	b.WriteString("Regenerate with `go run ./pkg/paramcatalog/cmd/genparamdocs` from the repository root.\n\n")
	fmt.Fprintf(&b, "Floor version `%s` (document schemaVersion %d, %d contracts).\n\n",
		CanonicalDigest(c), c.SchemaVersion, len(c.Parameters))
	b.WriteString("A v2 contract (`digestVersion: 2`) includes `kind`, `unit` and `constraints` in its contract digest; ")
	b.WriteString("a v1 contract omits them. A v2 unit is a UCUM code; a v1 unit is legacy free text and is never read as UCUM. ")
	b.WriteString("A deprecated v1 twin stays resolvable for locks that pin it.\n\n")
	b.WriteString("| Parameter | Schema | Digest version | Lifecycle | Type | Unit | Constraints | Concept refs | Examples |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")

	params := append([]Parameter(nil), c.Parameters...)
	sort.Slice(params, func(i, j int) bool {
		if params[i].ID != params[j].ID {
			return params[i].ID < params[j].ID
		}
		return params[i].SchemaVersion < params[j].SchemaVersion
	})
	for _, p := range params {
		fmt.Fprintf(&b, "| %s | %d | %d | %s | %s | %s | %s | %s | %s |\n",
			markdownCell(markdownCode(p.ID)),
			p.SchemaVersion,
			referenceDigestVersion(p),
			markdownCell(referenceLifecycle(p)),
			markdownCell(markdownCode(p.Type)),
			markdownCell(referenceUnit(p)),
			markdownCell(referenceConstraints(p.Constraints)),
			markdownCell(referenceConceptRefs(p.ConceptRefs)),
			markdownCell(referenceExamples(p.Examples)),
		)
	}
	return b.String()
}

// referenceDigestVersion is the effective contract digest version: an absent
// digestVersion is the v1 algorithm.
func referenceDigestVersion(p Parameter) int {
	if p.DigestVersion == DigestVersionV2 {
		return DigestVersionV2
	}
	return DigestVersionV1
}

func referenceLifecycle(p Parameter) string {
	if p.ReplacedBy != 0 {
		return fmt.Sprintf("%s (replaced by %d)", p.Lifecycle, p.ReplacedBy)
	}
	return p.Lifecycle
}

// referenceUnit distinguishes a v2 UCUM code from a v1 free-text unit. A v2
// code resolves against the curated catalog; an unknown code is a publish
// error, so a served v2 unit always resolves (the fallback keeps the renderer
// total).
func referenceUnit(p Parameter) string {
	if p.Unit == "" {
		return "—"
	}
	if referenceDigestVersion(p) == DigestVersionV2 {
		if unit, ok := LookupUnit(p.Unit); ok {
			return fmt.Sprintf("%s (UCUM %s)", markdownCode(p.Unit), unit.DisplayName)
		}
		return markdownCode(p.Unit) + " (UCUM)"
	}
	return markdownCode(p.Unit) + " (v1 free text)"
}

func referenceConstraints(c *Constraints) string {
	if c.Empty() {
		return "—"
	}
	parts := make([]string, 0, 9)
	if c.Pattern != "" {
		parts = append(parts, "pattern "+markdownCode(c.Pattern))
	}
	if c.Min != nil {
		parts = append(parts, fmt.Sprintf("min %d", *c.Min))
	}
	if c.Max != nil {
		parts = append(parts, fmt.Sprintf("max %d", *c.Max))
	}
	if c.MinLength != nil {
		parts = append(parts, fmt.Sprintf("minLength %d", *c.MinLength))
	}
	if c.MaxLength != nil {
		parts = append(parts, fmt.Sprintf("maxLength %d", *c.MaxLength))
	}
	if len(c.Values) > 0 {
		values := make([]string, len(c.Values))
		for i, value := range c.Values {
			values[i] = markdownCode(value)
		}
		parts = append(parts, "values "+strings.Join(values, ", "))
	}
	if c.Format != "" {
		parts = append(parts, "format "+markdownCode(c.Format))
	}
	if c.MinDuration != "" {
		parts = append(parts, "minDuration "+markdownCode(c.MinDuration))
	}
	if c.MaxDuration != "" {
		parts = append(parts, "maxDuration "+markdownCode(c.MaxDuration))
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, "; ")
}

func referenceConceptRefs(refs []ConceptRef) string {
	if len(refs) == 0 {
		return "—"
	}
	parts := make([]string, len(refs))
	for i, ref := range refs {
		parts[i] = markdownCode(ref.System + "/" + ref.ID)
		if ref.URL != "" {
			parts[i] += " ([link](" + ref.URL + "))"
		}
	}
	return strings.Join(parts, "; ")
}

func referenceExamples(examples []any) string {
	if len(examples) == 0 {
		return "—"
	}
	parts := make([]string, len(examples))
	for i, example := range examples {
		raw, err := json.Marshal(example)
		if err != nil {
			raw = []byte(fmt.Sprint(example))
		}
		parts[i] = markdownCode(string(raw))
	}
	return strings.Join(parts, ", ")
}

// markdownCode wraps a value in a code span with a fence longer than any
// backtick run in the value, so a pattern or example cannot break the table.
func markdownCode(value string) string {
	longest, run := 0, 0
	for _, r := range value {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
			continue
		}
		run = 0
	}
	fence := strings.Repeat("`", longest+1)
	if longest == 0 {
		return fence + value + fence
	}
	return fence + " " + value + " " + fence
}

// markdownCell escapes the GFM table delimiter and flattens newlines. A pipe
// inside a code span still splits a GFM cell, so it is escaped after the span
// is built; GFM renders `\|` as a literal pipe inside a code span.
func markdownCell(value string) string {
	value = strings.ReplaceAll(value, "|", `\|`)
	value = strings.ReplaceAll(value, "\r\n", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}
