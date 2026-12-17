// Command marketplace-gen renders the public marketplace catalog from the
// reviewed pack data. The catalog is deterministic: no timestamps, packs
// sorted by (id, rev), capabilities sorted. A real signed pack will carry a
// signature bundle; this first catalog marks the reference packs as unsigned
// until the v1.0.0 release produces the signed bundles.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

const (
	sourcePath = "marketplace/data/packs.json"
	outputPath = "marketplace/public/catalog.json"
)

type pack struct {
	ID           string   `json:"id"`
	Rev          int      `json:"rev"`
	Summary      string   `json:"summary"`
	Capabilities []string `json:"capabilities"`
	Risk         string   `json:"risk"`
	Status       string   `json:"status"`
}

type document struct {
	SchemaVersion int    `json:"schemaVersion"`
	Packs         []pack `json:"packs"`
}

var validRisk = map[string]bool{"low": true, "medium": true, "high": true}
var validStatus = map[string]bool{"reference": true, "signed": true, "deprecated": true}

func main() {
	raw, err := os.ReadFile(sourcePath)
	if err != nil {
		fail("read %s: %v", sourcePath, err)
	}
	var src document
	if err := json.Unmarshal(raw, &src); err != nil {
		fail("decode %s: %v", sourcePath, err)
	}
	if src.SchemaVersion != 1 {
		fail("%s: unsupported schemaVersion %d", sourcePath, src.SchemaVersion)
	}
	if len(src.Packs) == 0 {
		fail("%s: no packs", sourcePath)
	}

	seen := make(map[string]bool, len(src.Packs))
	for index := range src.Packs {
		p := &src.Packs[index]
		if p.ID == "" || p.Rev <= 0 || p.Summary == "" || len(p.Capabilities) == 0 {
			fail("pack %d: id, rev, summary and capabilities are required", index)
		}
		if !validRisk[p.Risk] {
			fail("%s@%d: invalid risk %q", p.ID, p.Rev, p.Risk)
		}
		if !validStatus[p.Status] {
			fail("%s@%d: invalid status %q", p.ID, p.Rev, p.Status)
		}
		key := fmt.Sprintf("%s@%d", p.ID, p.Rev)
		if seen[key] {
			fail("duplicate pack %s", key)
		}
		seen[key] = true
		sort.Strings(p.Capabilities)
	}
	sort.Slice(src.Packs, func(i, j int) bool {
		if src.Packs[i].ID != src.Packs[j].ID {
			return src.Packs[i].ID < src.Packs[j].ID
		}
		return src.Packs[i].Rev < src.Packs[j].Rev
	})

	out, err := json.MarshalIndent(document{SchemaVersion: 1, Packs: src.Packs}, "", "  ")
	if err != nil {
		fail("encode catalog: %v", err)
	}
	out = append(out, '\n')
	if err := os.WriteFile(outputPath, out, 0o644); err != nil {
		fail("write %s: %v", outputPath, err)
	}
	fmt.Printf("wrote %s (%d packs)\n", outputPath, len(src.Packs))
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "marketplace-gen: "+format+"\n", args...)
	os.Exit(1)
}
