package admission

import (
	"fmt"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

// Contract is one parameter admission row projected into the catalog document.
// It is not paramcatalog.Contract (a provider edge): State is the admission
// state and ReplacedBy is the replacement schemaVersion recorded on a
// deprecated contract.
type Contract struct {
	Parameter  paramcatalog.Parameter
	State      string
	ReplacedBy int
}

// BuildDocument projects admission rows into the canonical catalog document.
//
// The document starts from the base revision's schemaVersion, legacy dims, and
// alias table (the non-admission compatibility data). The document shape is v2
// when the base is v2 or when any served contract needs the v2 shape; a v1 base
// with only v1 contracts stays v1, so the floor projection is unchanged. Only
// admitted contracts (lifecycle active) and deprecated contracts (lifecycle
// deprecated plus ReplacedBy) are served; retired, proposed, in_review,
// rejected, and withdrawn contracts are omitted, so a predicate on them fails
// closed. The stored Parameter.Lifecycle is ignored and rebuilt from State.
//
// The document is canonicalized with paramcatalog.Canonical and parsed back
// with paramcatalog.Parse, so the one validator rejects a duplicate
// (id, schemaVersion) or more than one active version per id. The returned
// catalog is the parsed (indexed) document, the bytes are the canonical form,
// and the digest is paramcatalog.Digest. A failed build returns no partial
// document.
func BuildDocument(base *paramcatalog.Catalog, contracts []Contract) (*paramcatalog.Catalog, []byte, string, error) {
	if base == nil {
		return nil, nil, "", fmt.Errorf("admission: base catalog required (fail-closed)")
	}
	params := make([]paramcatalog.Parameter, 0, len(contracts))
	for i, contract := range contracts {
		if err := ValidateState(StateKindParameter, contract.State); err != nil {
			return nil, nil, "", fmt.Errorf("admission: contracts[%d]: %w", i, err)
		}
		var lifecycle string
		switch contract.State {
		case ParameterAdmitted:
			lifecycle = paramcatalog.LifecycleActive
		case ParameterDeprecated:
			lifecycle = paramcatalog.LifecycleDeprecated
		default:
			// Proposed, in_review, rejected, withdrawn, and retired contracts
			// are never served as vocabulary.
			continue
		}
		p := contract.Parameter
		p.Lifecycle = lifecycle
		p.ReplacedBy = contract.ReplacedBy
		params = append(params, p)
	}
	doc := &paramcatalog.Catalog{
		SchemaVersion: documentSchemaVersion(base, params),
		LegacyDims:    append([]string{}, base.LegacyDims...),
		AliasList:     append([]paramcatalog.Alias{}, base.AliasEntries()...),
		Parameters:    params,
	}
	canonical, err := paramcatalog.Canonical(doc)
	if err != nil {
		return nil, nil, "", fmt.Errorf("admission: canonicalize document: %w", err)
	}
	parsed, err := paramcatalog.Parse(canonical)
	if err != nil {
		return nil, nil, "", fmt.Errorf("admission: validate document: %w", err)
	}
	digest, err := paramcatalog.Digest(parsed)
	if err != nil {
		return nil, nil, "", fmt.Errorf("admission: digest document: %w", err)
	}
	return parsed, canonical, digest, nil
}

// documentSchemaVersion is the built document shape. A v2 base is never
// downgraded to v1; a v1 base is raised to v2 when any served contract needs
// the v2 shape (paramcatalog.RequiresV2Document). A v1-only served set keeps
// the v1 document, so the floor projection and every v1 golden stay unchanged,
// and a pending (unserved) v2 proposal cannot flip the served document shape.
func documentSchemaVersion(base *paramcatalog.Catalog, served []paramcatalog.Parameter) int {
	if base.SchemaVersion == paramcatalog.SchemaVersionV2 {
		return paramcatalog.SchemaVersionV2
	}
	for _, p := range served {
		if paramcatalog.RequiresV2Document(p) {
			return paramcatalog.SchemaVersionV2
		}
	}
	return paramcatalog.SchemaVersionV1
}
