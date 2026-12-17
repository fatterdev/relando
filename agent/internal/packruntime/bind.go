package packruntime

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"

	"github.com/fatterdev/relando/agent/internal/engineclient"
	"github.com/fatterdev/relando/pkg/opcatalog"
	"github.com/fatterdev/relando/pkg/packmanifest"
)

// GrantChecker is the host policy surface binding needs (ADR-0010 §3).
type GrantChecker interface {
	Grants(capability packmanifest.Capability) bool
	Override(op string) string // host-profile override pack ref "ext.pack@rev", or ""
}

// PackGrantChecker is the optional per-pack grant surface (ADR-0010 §5
// follow-up). When implemented, handler eligibility is evaluated against the
// handler's pack rather than the host-wide grant set.
type PackGrantChecker interface {
	GrantsForPack(packID string, capability packmanifest.Capability) bool
}

// PackRef pins an enabled pack identity.
type PackRef struct {
	ID   string
	Rev  int
	Hash string
	// Signed is true only when the host trust store verified a /due signature
	// for this pinned pack. It drives the isolation routing of unsigned packs.
	Signed bool
}

// String renders the pack pin as ext.<pack>@<rev>.
func (p PackRef) String() string {
	return fmt.Sprintf("%s@%d", p.ID, p.Rev)
}

// HandlerRef identifies one declared handler in an enabled pack.
type HandlerRef struct {
	PackID   string
	PackRev  int
	PackHash string
	// PackSigned is true only when the host trust store verified a /due
	// signature for this pinned pack. An unverified or absent signature means
	// the pack is untrusted for isolation routing (ADR-0010 §10).
	PackSigned   bool
	HandlerID    string
	Op           string
	Match        map[string]string
	Capabilities []packmanifest.Capability
}

// PackRef renders the handler's pack pin as ext.<pack>@<rev>.
func (h HandlerRef) PackRef() string {
	return fmt.Sprintf("%s@%d", h.PackID, h.PackRev)
}

// String renders the handler as ext.<pack>@<rev>#<handlerId>.
func (h HandlerRef) String() string {
	return fmt.Sprintf("%s#%s", h.PackRef(), h.HandlerID)
}

type indexedPack struct {
	ref       PackRef
	handlers  []HandlerRef
	ops       map[string]struct{}
	executors map[string]struct{}
}

// Index is the handler/engine index built from /due enabledPacks provides
// (ADR-0010 §8).
type Index struct {
	packs map[string]indexedPack
}

// BuildIndex builds the binding index from /due enabledPacks. When a pack has
// no provides (older Server), the pack bundle is inspected lazily; this is a
// compatibility path, not the target. Legacy manifest/wasm packs stay inert
// and provide no handlers.
func BuildIndex(ctx context.Context, packs []engineclient.EnabledPack, loader *Loader) (*Index, error) {
	index := &Index{packs: make(map[string]indexedPack, len(packs))}
	for _, pack := range packs {
		id := strings.TrimSpace(pack.ID)
		if id == "" {
			return nil, fmt.Errorf("packruntime: enabled pack with empty id (fail-closed)")
		}
		if !strings.HasPrefix(id, "ext.") {
			return nil, fmt.Errorf("packruntime: enabled pack %q is not an ext.* pack (fail-closed)", id)
		}
		rev := pack.Rev
		if rev <= 0 {
			rev = 1
		}
		if _, dup := index.packs[id]; dup {
			return nil, fmt.Errorf("packruntime: enabled pack %s listed more than once (fail-closed)", id)
		}
		// Signed means the host trust store verified the /due signature. A
		// signature present while AGENT_PACK_TRUST is unset is not verified,
		// so the pack stays untrusted for isolation routing.
		ref := PackRef{
			ID:     id,
			Rev:    rev,
			Hash:   pack.ContentHash,
			Signed: loader != nil && loader.RequireSignature && pack.Signature != nil,
		}

		// Register the /due signature before any fallback inspection so the
		// loader verifies exactly the pinned rev (ADR-0010 §10, F3).
		if pack.Signature != nil {
			if loader == nil {
				return nil, fmt.Errorf("packruntime: enabled pack %s@%d carries a signature but no bundle loader is configured (fail-closed)", id, rev)
			}
			if pack.SigningKeyID != "" && pack.SigningKeyID != pack.Signature.KeyID {
				return nil, fmt.Errorf("packruntime: pack %s@%d signingKeyId %q disagrees with signature keyId %q (fail-closed)",
					id, rev, pack.SigningKeyID, pack.Signature.KeyID)
			}
			loader.SetSignature(id, rev, *pack.Signature)
		}

		provides := pack.Provides
		if provides == nil {
			log.Printf("packruntime: enabled pack %s@%d has no provides from /due; inspecting the bundle (compatibility path for older Server)", id, rev)
			if loader == nil {
				return nil, fmt.Errorf("packruntime: pack %s@%d has no provides and no bundle loader is configured (fail-closed)", id, rev)
			}
			bundle, isBundle, err := loader.Resolve(ctx, id, rev)
			if err != nil {
				return nil, fmt.Errorf("packruntime: inspect pack %s@%d: %w", id, rev, err)
			}
			if !isBundle {
				index.packs[id] = indexedPack{ref: ref, ops: map[string]struct{}{}, executors: map[string]struct{}{}}
				continue
			}
			if ref.Hash != "" && !strings.EqualFold(bundle.Hash, ref.Hash) {
				return nil, fmt.Errorf("packruntime: pack %s@%d bundle hash %s disagrees with pin %s (fail-closed)",
					id, rev, bundle.Hash, ref.Hash)
			}
			synthesized := ProvidesFromManifest(bundle.Manifest)
			provides = &synthesized
		}

		indexed, err := indexPack(ref, *provides)
		if err != nil {
			return nil, err
		}
		index.packs[id] = indexed
	}
	return index, nil
}

// ProvidesFromManifest projects a validated manifest into the /due provides
// shape. Empty lists are non-nil so JSON stays [] rather than null.
func ProvidesFromManifest(m packmanifest.Manifest) engineclient.PackProvides {
	provides := engineclient.PackProvides{
		Handlers:  make([]engineclient.HandlerDecl, 0, len(m.Handlers)),
		Ops:       make([]engineclient.OpDecl, 0, len(m.Ops)),
		Executors: make([]engineclient.ExecutorDecl, 0, len(m.Executors)),
		Probes:    make([]engineclient.ProbeDecl, 0, len(m.Probes)),
	}
	for _, handler := range m.Handlers {
		match := make(map[string]string, len(handler.Match))
		for key, value := range handler.Match {
			match[key] = value
		}
		provides.Handlers = append(provides.Handlers, engineclient.HandlerDecl{
			ID:           handler.ID,
			Op:           handler.Op,
			Match:        match,
			Capabilities: copyStrings(handler.Capabilities),
		})
	}
	for _, op := range m.Ops {
		provides.Ops = append(provides.Ops, engineclient.OpDecl{ID: op.ID, Capabilities: copyStrings(op.Capabilities)})
	}
	requires := parameterDecls(m.Parameters, "requires")
	produces := parameterDecls(m.Parameters, "produces")
	for _, executor := range m.Executors {
		provides.Executors = append(provides.Executors, engineclient.ExecutorDecl{
			ID:           executor.ID,
			Capabilities: copyStrings(executor.Capabilities),
			Requires:     requires,
			Produces:     produces,
		})
	}
	for _, probe := range m.Probes {
		provides.Probes = append(provides.Probes, engineclient.ProbeDecl{
			Parameter:    probe.Parameter,
			Kind:         probe.Kind,
			EndpointKind: probe.EndpointKind,
			Platforms:    copyStrings(probe.Platforms),
			Capabilities: copyStrings(probe.Capabilities),
			Placement:    probe.Placement,
		})
	}
	return provides
}

func parameterDecls(params *packmanifest.Parameters, kind string) []engineclient.ParameterDecl {
	if params == nil {
		return nil
	}
	var in []packmanifest.ParameterContract
	switch kind {
	case "requires":
		in = params.Requires
	case "produces":
		in = params.Produces
	default:
		return nil
	}
	out := make([]engineclient.ParameterDecl, 0, len(in))
	for _, ct := range in {
		out = append(out, engineclient.ParameterDecl{
			ID: ct.ID, SchemaVersion: ct.SchemaVersion,
			EndpointKinds: copyStrings(ct.EndpointKinds), Type: ct.Type, Optional: ct.Optional,
		})
	}
	return out
}

func indexPack(ref PackRef, provides engineclient.PackProvides) (indexedPack, error) {
	pack := indexedPack{
		ref:       ref,
		ops:       make(map[string]struct{}, len(provides.Ops)),
		executors: make(map[string]struct{}, len(provides.Executors)),
	}
	seenHandlers := make(map[string]struct{}, len(provides.Handlers))
	for _, decl := range provides.Handlers {
		if strings.TrimSpace(decl.ID) == "" {
			return indexedPack{}, fmt.Errorf("pack %s: handler with empty id in provides (fail-closed)", ref)
		}
		if strings.TrimSpace(decl.Op) == "" {
			return indexedPack{}, fmt.Errorf("pack %s: handler %q has empty op in provides (fail-closed)", ref, decl.ID)
		}
		if _, dup := seenHandlers[decl.ID]; dup {
			return indexedPack{}, fmt.Errorf("pack %s: duplicate handler %q in provides (fail-closed)", ref, decl.ID)
		}
		seenHandlers[decl.ID] = struct{}{}
		caps, err := parseCapabilities(ref.String(), decl.Capabilities)
		if err != nil {
			return indexedPack{}, err
		}
		match := make(map[string]string, len(decl.Match))
		for key, value := range decl.Match {
			match[key] = value
		}
		pack.handlers = append(pack.handlers, HandlerRef{
			PackID:       ref.ID,
			PackRev:      ref.Rev,
			PackHash:     ref.Hash,
			PackSigned:   ref.Signed,
			HandlerID:    decl.ID,
			Op:           decl.Op,
			Match:        match,
			Capabilities: caps,
		})
	}
	for _, decl := range provides.Ops {
		if strings.TrimSpace(decl.ID) == "" {
			return indexedPack{}, fmt.Errorf("pack %s: op with empty id in provides (fail-closed)", ref)
		}
		if _, dup := pack.ops[decl.ID]; dup {
			return indexedPack{}, fmt.Errorf("pack %s: duplicate op %q in provides (fail-closed)", ref, decl.ID)
		}
		pack.ops[decl.ID] = struct{}{}
	}
	for _, decl := range provides.Executors {
		if strings.TrimSpace(decl.ID) == "" {
			return indexedPack{}, fmt.Errorf("pack %s: executor with empty id in provides (fail-closed)", ref)
		}
		if _, dup := pack.executors[decl.ID]; dup {
			return indexedPack{}, fmt.Errorf("pack %s: duplicate executor %q in provides (fail-closed)", ref, decl.ID)
		}
		pack.executors[decl.ID] = struct{}{}
	}
	return pack, nil
}

// PackSigned reports whether the host trust store verified the /due signature
// for an enabled pack. Bundle engines use it for the same unsigned routing rule
// as handlers.
func (idx *Index) PackSigned(packID string) bool {
	if idx == nil {
		return false
	}
	pack, ok := idx.packs[strings.TrimSpace(packID)]
	return ok && pack.ref.Signed
}

// Resolve is the package-level binding entrypoint (ADR-0010 §3).
func Resolve(op string, mergedParams map[string]any, index *Index, checker GrantChecker) (HandlerRef, error) {
	return index.Resolve(op, mergedParams, checker)
}

// Resolve returns the effective handler for an op (ADR-0010 §3). Extension ops
// bind only to their own pack; core handler-backed ops bind by exact selector
// match, host override, and specificity within one pack. Ambiguity and missing
// capability grants fail closed.
func (idx *Index) Resolve(op string, mergedParams map[string]any, checker GrantChecker) (HandlerRef, error) {
	op = strings.TrimSpace(op)
	if op == "" {
		return HandlerRef{}, fmt.Errorf("binding: empty op (fail-closed)")
	}
	if idx == nil || idx.packs == nil {
		return HandlerRef{}, fmt.Errorf("op %q: no handler index (fail-closed)", op)
	}
	if strings.HasPrefix(op, "ext.") {
		return idx.resolveExt(op, checker)
	}
	return idx.resolveCore(op, mergedParams, checker)
}

func (idx *Index) resolveExt(op string, checker GrantChecker) (HandlerRef, error) {
	packID, localID, ok := strings.Cut(op, ":")
	if !ok || packID == "" || localID == "" {
		return HandlerRef{}, fmt.Errorf("op %q: extension ops must be ext.<pack>:<opId> (fail-closed)", op)
	}
	pack, enabled := idx.packs[packID]
	if !enabled {
		return HandlerRef{}, fmt.Errorf("op %q: pack %q not enabled (fail-closed)", op, packID)
	}
	if _, declared := pack.ops[op]; !declared {
		return HandlerRef{}, fmt.Errorf("op %q: not declared by pack %s (fail-closed)", op, pack.ref)
	}
	candidates := make([]HandlerRef, 0, 1)
	for _, handler := range pack.handlers {
		if handler.Op == op {
			candidates = append(candidates, handler)
		}
	}
	switch len(candidates) {
	case 0:
		return HandlerRef{}, fmt.Errorf("op %q: no handler registered by pack %s (fail-closed)", op, pack.ref)
	case 1:
		return eligibleHandler(candidates[0], "{}", checker)
	default:
		return HandlerRef{}, ambiguousHandlerError(op, "{}", candidates, "in pack "+pack.ref.String())
	}
}

func (idx *Index) resolveCore(op string, mergedParams map[string]any, checker GrantChecker) (HandlerRef, error) {
	core, ok := opcatalog.Lookup(op)
	if !ok {
		return HandlerRef{}, fmt.Errorf("op %q: not a known core op (fail-closed)", op)
	}
	if core.Class != opcatalog.ClassHandlerBacked {
		return HandlerRef{}, fmt.Errorf("op %q: %s core op cannot be bound to a pack handler (fail-closed)", op, core.Class)
	}
	if err := requireParams(op, core.RequiredParams, mergedParams); err != nil {
		return HandlerRef{}, err
	}
	selector := selectorString(core, mergedParams)
	candidates := idx.coreCandidates(op, mergedParams)

	override, err := overrideRef(checker, op)
	if err != nil {
		return HandlerRef{}, err
	}
	if override != "" {
		filtered := make([]HandlerRef, 0, len(candidates))
		for _, handler := range candidates {
			if handler.PackRef() == override {
				filtered = append(filtered, handler)
			}
		}
		if len(filtered) == 0 {
			return HandlerRef{}, fmt.Errorf("op %q selector %s: host override %s does not provide a matching handler; candidates: %s (fail-closed)",
				op, selector, override, candidateList(candidates))
		}
		candidates = filtered
	}

	switch len(candidates) {
	case 0:
		return HandlerRef{}, fmt.Errorf("op %q selector %s: no handler registered among enabled packs (fail-closed)", op, selector)
	case 1:
		return eligibleHandler(candidates[0], selector, checker)
	}

	packs := make(map[string]struct{}, len(candidates))
	for _, handler := range candidates {
		packs[handler.PackID] = struct{}{}
	}
	if len(packs) > 1 {
		return HandlerRef{}, ambiguousHandlerError(op, selector, candidates, "across packs")
	}

	best := candidates[0]
	tie := false
	for _, handler := range candidates[1:] {
		switch {
		case len(handler.Match) > len(best.Match):
			best = handler
			tie = false
		case len(handler.Match) == len(best.Match):
			tie = true
		}
	}
	if tie {
		return HandlerRef{}, ambiguousHandlerError(op, selector, candidates, "specificity tie in pack "+best.PackRef())
	}
	return eligibleHandler(best, selector, checker)
}

func (idx *Index) coreCandidates(op string, mergedParams map[string]any) []HandlerRef {
	packIDs := make([]string, 0, len(idx.packs))
	for packID := range idx.packs {
		packIDs = append(packIDs, packID)
	}
	sort.Strings(packIDs)
	var candidates []HandlerRef
	for _, packID := range packIDs {
		for _, handler := range idx.packs[packID].handlers {
			if handler.Op == op && matchSatisfied(handler.Match, mergedParams) {
				candidates = append(candidates, handler)
			}
		}
	}
	return candidates
}

func matchSatisfied(match map[string]string, params map[string]any) bool {
	for key, want := range match {
		value, ok := params[key]
		if !ok {
			return false
		}
		got, ok := value.(string)
		if !ok || got != want {
			return false
		}
	}
	return true
}

// requireParams enforces the op catalog's required params before handler
// resolution (ADR-0010 §2/§3, design §3). A missing key or a nil value fails
// closed; the error names the op and every missing param so diagnosis is
// actionable. Extension ops carry no core required params.
func requireParams(op string, required []string, params map[string]any) error {
	missing := make([]string, 0, len(required))
	for _, name := range required {
		value, ok := params[name]
		if !ok || value == nil {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if len(missing) == 1 {
		return fmt.Errorf("op %q: missing required param %q (fail-closed)", op, missing[0])
	}
	quoted := make([]string, len(missing))
	for i, name := range missing {
		quoted[i] = strconv.Quote(name)
	}
	return fmt.Errorf("op %q: missing required params %s (fail-closed)", op, strings.Join(quoted, ", "))
}

func selectorString(op opcatalog.Op, params map[string]any) string {
	parts := make([]string, 0, len(op.SelectorKeys))
	for _, key := range op.SelectorKeys {
		value, ok := params[key]
		if !ok {
			continue
		}
		got, ok := value.(string)
		if !ok {
			continue
		}
		parts = append(parts, key+"="+got)
	}
	if len(parts) == 0 {
		return "{}"
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func overrideRef(checker GrantChecker, op string) (string, error) {
	if checker == nil {
		return "", nil
	}
	raw := strings.TrimSpace(checker.Override(op))
	if raw == "" {
		return "", nil
	}
	at := strings.LastIndex(raw, "@")
	if at <= 0 || at == len(raw)-1 {
		return "", fmt.Errorf("op %q: host override %q must be ext.<pack>@<rev> (fail-closed)", op, raw)
	}
	id := raw[:at]
	if !strings.HasPrefix(id, "ext.") {
		return "", fmt.Errorf("op %q: host override %q must name an ext.* pack (fail-closed)", op, raw)
	}
	rev, err := strconv.Atoi(raw[at+1:])
	if err != nil || rev <= 0 {
		return "", fmt.Errorf("op %q: host override %q has an invalid rev (fail-closed)", op, raw)
	}
	return fmt.Sprintf("%s@%d", id, rev), nil
}

func eligibleHandler(handler HandlerRef, selector string, checker GrantChecker) (HandlerRef, error) {
	var missing []string
	for _, capability := range handler.Capabilities {
		if checker == nil || !grantsForPack(checker, handler.PackID, capability) {
			missing = append(missing, string(capability))
		}
	}
	if len(missing) == 0 {
		return handler, nil
	}
	sort.Strings(missing)
	return HandlerRef{}, fmt.Errorf("op %q selector %s: handler %s requires %s not granted to pack %q by host profile (fail-closed)",
		handler.Op, selector, handler, capabilityPhrase(missing), handler.PackID)
}

func grantsForPack(checker GrantChecker, packID string, capability packmanifest.Capability) bool {
	if checker == nil {
		return false
	}
	if perPack, ok := checker.(PackGrantChecker); ok {
		return perPack.GrantsForPack(packID, capability)
	}
	return checker.Grants(capability)
}

func capabilityPhrase(missing []string) string {
	if len(missing) == 1 {
		return fmt.Sprintf("capability %q", missing[0])
	}
	quoted := make([]string, len(missing))
	for i, name := range missing {
		quoted[i] = strconv.Quote(name)
	}
	return "capabilities " + strings.Join(quoted, ", ")
}

func ambiguousHandlerError(op, selector string, candidates []HandlerRef, where string) error {
	return fmt.Errorf("op %q selector %s: ambiguous handler %s; candidates: %s (fail-closed)",
		op, selector, where, candidateList(candidates))
}

func candidateList(candidates []HandlerRef) string {
	if len(candidates) == 0 {
		return "(none)"
	}
	items := make([]string, len(candidates))
	for i, handler := range candidates {
		items[i] = handler.String()
	}
	sort.Strings(items)
	return strings.Join(items, ", ")
}

func parseCapabilities(pack string, raw []string) ([]packmanifest.Capability, error) {
	out := make([]packmanifest.Capability, 0, len(raw))
	for _, name := range raw {
		capability, ok := packmanifest.ParseCapability(name)
		if !ok {
			return nil, fmt.Errorf("pack %s: unknown capability %q (fail-closed)", pack, name)
		}
		out = append(out, capability)
	}
	return out, nil
}

func copyStrings(in []string) []string {
	out := make([]string, len(in))
	copy(out, in)
	return out
}
