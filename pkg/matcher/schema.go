package matcher

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// PredicateSchemaVersion is the highest predicate grammar version supported by
// this matcher. v2 adds recursive boolean nodes (`all`, `any`, `not`) with
// three-valued, fail-closed evaluation.
const PredicateSchemaVersion = 2

//go:generate go run ../paramcatalog/cmd/genvocab -catalog ../paramcatalog/catalog.json -out vocabulary_gen.go

const (
	maxPredicateDepth = 16
	maxPredicateNodes = 256
)

// DimMap is ObservedState dimensions (journal, host versions, etc.).
type DimMap map[string]any

// Clause is one predicate comparison (a leaf of the v2 expression tree).
type Clause struct {
	Dim   string `json:"dim"`
	Op    string `json:"op"`
	Value any    `json:"value"`
}

// Expr is one node of the recursive predicate grammar (v2):
//
//	Expr := Clause
//	      | { "all": [ Expr, ... ] }
//	      | { "any": [ Expr, ... ] }
//	      | { "not": Expr }
//	      | { "all": [ Expr, ... ], "any": [ Expr, ... ] } // legacy root
//
// A node is a clause when Dim, Op, or Value is set. Group nodes use All/Any,
// and a negated node uses Not exclusively. The legacy `{all, any}` root keeps
// its v1 meaning: (all clauses) AND (at least one any clause).
type Expr struct {
	Dim   string
	Op    string
	Value any
	All   []Expr
	Any   []Expr
	Not   *Expr
}

// PredicateDoc is the predicate document root. It is an alias of Expr so the
// recursive grammar can be used anywhere a document is expected.
type PredicateDoc = Expr

// ClauseExpr wraps a leaf clause as an expression node.
func ClauseExpr(c Clause) Expr {
	return Expr{Dim: c.Dim, Op: c.Op, Value: c.Value}
}

// AllOf builds an AND group.
func AllOf(children ...Expr) Expr {
	if children == nil {
		children = []Expr{}
	}
	return Expr{All: children}
}

// AnyOf builds an OR group.
func AnyOf(children ...Expr) Expr {
	if children == nil {
		children = []Expr{}
	}
	return Expr{Any: children}
}

// NotOf builds a negated expression.
func NotOf(child Expr) Expr {
	return Expr{Not: &child}
}

// IsClause reports whether the node is a comparison leaf.
func (e Expr) IsClause() bool {
	return e.Not == nil && e.All == nil && e.Any == nil &&
		(e.Dim != "" || e.Op != "" || e.Value != nil)
}

// MarshalJSON emits the canonical JSON shape for a node.
func (e Expr) MarshalJSON() ([]byte, error) {
	switch {
	case e.Not != nil:
		if e.Dim != "" || e.Op != "" || e.Value != nil || e.All != nil || e.Any != nil {
			return nil, fmt.Errorf("predicate node mixes not with other keys")
		}
		return json.Marshal(map[string]any{"not": e.Not})
	case e.IsClause():
		if e.All != nil || e.Any != nil {
			return nil, fmt.Errorf("predicate clause mixes group keys")
		}
		return json.Marshal(Clause{Dim: e.Dim, Op: e.Op, Value: e.Value})
	default:
		if e.Dim != "" || e.Op != "" || e.Value != nil {
			return nil, fmt.Errorf("predicate clause requires dim and op")
		}
		obj := map[string]any{}
		if e.All != nil {
			obj["all"] = e.All
		}
		if e.Any != nil {
			obj["any"] = e.Any
		}
		return json.Marshal(obj)
	}
}

// UnmarshalJSON parses one node and rejects mixed or unknown shapes early.
func (e *Expr) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("predicate node must be an object")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return fmt.Errorf("predicate node must be an object: %w", err)
	}

	_, hasNot := raw["not"]
	_, hasAll := raw["all"]
	_, hasAny := raw["any"]
	_, hasDim := raw["dim"]
	_, hasOp := raw["op"]
	_, hasValue := raw["value"]

	if hasNot {
		if len(raw) != 1 {
			return fmt.Errorf("not must be the only predicate key (fail-closed)")
		}
		if isNullJSON(raw["not"]) {
			return fmt.Errorf("not requires an object (fail-closed)")
		}
		var child Expr
		if err := json.Unmarshal(raw["not"], &child); err != nil {
			return fmt.Errorf("not: %w", err)
		}
		*e = Expr{Not: &child}
		return nil
	}

	if hasAll || hasAny {
		for k := range raw {
			if k != "all" && k != "any" {
				return fmt.Errorf("unknown predicate key %q (fail-closed)", k)
			}
		}
		if hasDim || hasOp || hasValue {
			return fmt.Errorf("predicate node mixes group and clause keys (fail-closed)")
		}
		var out Expr
		if hasAll {
			if isNullJSON(raw["all"]) {
				return fmt.Errorf("all requires an array (fail-closed)")
			}
			if err := json.Unmarshal(raw["all"], &out.All); err != nil {
				return fmt.Errorf("all: %w", err)
			}
		}
		if hasAny {
			if isNullJSON(raw["any"]) {
				return fmt.Errorf("any requires an array (fail-closed)")
			}
			if err := json.Unmarshal(raw["any"], &out.Any); err != nil {
				return fmt.Errorf("any: %w", err)
			}
		}
		*e = out
		return nil
	}

	for k := range raw {
		if k != "dim" && k != "op" && k != "value" {
			return fmt.Errorf("unknown predicate key %q (fail-closed)", k)
		}
	}
	var c Clause
	if hasDim {
		if err := json.Unmarshal(raw["dim"], &c.Dim); err != nil {
			return fmt.Errorf("dim: %w", err)
		}
	}
	if hasOp {
		if err := json.Unmarshal(raw["op"], &c.Op); err != nil {
			return fmt.Errorf("op: %w", err)
		}
	}
	if hasValue {
		if err := json.Unmarshal(raw["value"], &c.Value); err != nil {
			return fmt.Errorf("value: %w", err)
		}
	}
	*e = ClauseExpr(c)
	return nil
}

func isNullJSON(b json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(b), []byte("null"))
}

// Truth is the three-valued result of predicate evaluation. Missing dimensions
// are Unknown rather than false, so `not` can never turn absence into evidence.
type Truth uint8

const (
	// TruthFalse means the predicate is known to be false.
	TruthFalse Truth = iota
	// TruthTrue means the predicate is known to be true.
	TruthTrue
	// TruthUnknown means the predicate depends on a missing dimension.
	TruthUnknown
)

func (t Truth) String() string {
	switch t {
	case TruthFalse:
		return "false"
	case TruthTrue:
		return "true"
	case TruthUnknown:
		return "unknown"
	default:
		return fmt.Sprintf("truth(%d)", t)
	}
}

var knownOps = map[string]struct{}{
	"eq": {}, "neq": {}, "lt": {}, "lte": {}, "gt": {}, "gte": {}, "in": {},
}

// ValidateStartMode fails closed on unknown startMode values (P9).
func ValidateStartMode(start string) error {
	switch start {
	case "", "unattended", "interactive", "unattended_after_confirm":
		return nil
	default:
		return fmt.Errorf("unknown startMode %q (fail-closed)", start)
	}
}

// ValidateOfferMode fails closed on unknown offerMode values (P9).
func ValidateOfferMode(offer string) error {
	switch offer {
	case "", "always", "when_required", "campaign_only":
		return nil
	default:
		return fmt.Errorf("unknown offerMode %q (fail-closed)", offer)
	}
}

// ValidatePredicateVersion fails closed when a predicate document was written
// for a grammar version newer than this matcher understands.
func ValidatePredicateVersion(version int) error {
	if version <= 0 {
		version = 1
	}
	if version > PredicateSchemaVersion {
		return fmt.Errorf("predicate schemaVersion %d exceeds supported %d (fail-closed)", version, PredicateSchemaVersion)
	}
	return nil
}

// RequiresConfirmStart reports whether a step triggers plan-level operator confirmation (P14).
func RequiresConfirmStart(start string) bool {
	return start == "interactive" || start == "unattended_after_confirm"
}

// ValidatePredicate fails closed on unknown keys, dims, ops, malformed nodes,
// and excessive nesting or size. It is the floor wrapper of
// ValidatePredicateVocab.
func ValidatePredicate(raw json.RawMessage) error {
	return ValidatePredicateVocab(DefaultVocabulary(), raw)
}

// ValidatePredicateVocab is ValidatePredicate against an explicit vocabulary.
func ValidatePredicateVocab(v *Vocabulary, raw json.RawMessage) error {
	if v == nil {
		return fmt.Errorf("matcher: nil vocabulary (fail-closed)")
	}
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var doc PredicateDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("predicate json: %w", err)
	}
	return ValidateExprVocab(v, doc)
}

// ValidateExpr validates a programmatic expression tree against the floor.
func ValidateExpr(doc PredicateDoc) error {
	return ValidateExprVocab(DefaultVocabulary(), doc)
}

// ValidateExprVocab validates a programmatic expression tree against an
// explicit vocabulary.
func ValidateExprVocab(v *Vocabulary, doc PredicateDoc) error {
	if v == nil {
		return fmt.Errorf("matcher: nil vocabulary (fail-closed)")
	}
	nodes := 0
	return validateExprNode(v, doc, true, 0, &nodes)
}

func validateExprNode(v *Vocabulary, e Expr, root bool, depth int, nodes *int) error {
	*nodes++
	if *nodes > maxPredicateNodes {
		return fmt.Errorf("predicate exceeds %d nodes (fail-closed)", maxPredicateNodes)
	}
	if depth > maxPredicateDepth {
		return fmt.Errorf("predicate exceeds depth %d (fail-closed)", maxPredicateDepth)
	}

	if e.Not != nil {
		if e.Dim != "" || e.Op != "" || e.Value != nil || e.All != nil || e.Any != nil {
			return fmt.Errorf("not must be the only predicate key (fail-closed)")
		}
		return validateExprNode(v, *e.Not, false, depth+1, nodes)
	}

	if e.All != nil && e.Any != nil && !root {
		return fmt.Errorf("mixed all/any is only allowed at the document root (fail-closed)")
	}

	if e.IsClause() {
		if e.All != nil || e.Any != nil {
			return fmt.Errorf("predicate clause mixes group keys (fail-closed)")
		}
		return validateClause(v, Clause{Dim: e.Dim, Op: e.Op, Value: e.Value})
	}

	for _, child := range e.All {
		if err := validateExprNode(v, child, false, depth+1, nodes); err != nil {
			return err
		}
	}
	for _, child := range e.Any {
		if err := validateExprNode(v, child, false, depth+1, nodes); err != nil {
			return err
		}
	}
	return nil
}

func validateClause(v *Vocabulary, c Clause) error {
	if c.Dim == "" {
		return fmt.Errorf("predicate clause missing dim (fail-closed)")
	}
	if c.Op == "" {
		return fmt.Errorf("predicate clause missing op (fail-closed)")
	}
	if !v.Knows(c.Dim) {
		return fmt.Errorf("unknown dim %q (fail-closed)", c.Dim)
	}
	if _, ok := knownOps[c.Op]; !ok {
		return fmt.Errorf("unknown op %q (fail-closed)", c.Op)
	}
	if c.Dim == "entryApplied" {
		switch c.Op {
		case "eq", "neq", "in":
		default:
			return fmt.Errorf("op %q unsupported on entryApplied (fail-closed)", c.Op)
		}
	}
	if c.Op == "in" {
		if _, err := sliceItems(c.Value); err != nil {
			return fmt.Errorf("op in requires array value (fail-closed)")
		}
	}
	return nil
}

// IsEmptyExpr reports whether an expression has no effective constraint.
// Empty `all` groups are vacuous; an empty `any` is vacuous only at the
// document root (legacy v1), while a nested empty `any` is an unconditional
// false and therefore not empty.
func IsEmptyExpr(e Expr) bool {
	return isEmptyExpr(e, true)
}

func isEmptyExpr(e Expr, root bool) bool {
	if e.Not != nil {
		return false
	}
	if e.IsClause() {
		return false
	}
	if !root && e.Any != nil && len(e.Any) == 0 {
		return false
	}
	for _, child := range e.All {
		if !isEmptyExpr(child, false) {
			return false
		}
	}
	for _, child := range e.Any {
		if !isEmptyExpr(child, false) {
			return false
		}
	}
	return true
}

// EvalExpr evaluates an expression with three-valued logic against the floor.
// A non-empty reason accompanies TruthUnknown (e.g. "unknown dimension sql.shared").
func EvalExpr(doc PredicateDoc, state DimMap) (Truth, string, error) {
	return EvalExprVocab(DefaultVocabulary(), doc, state)
}

// EvalExprVocab evaluates an expression against an explicit vocabulary.
func EvalExprVocab(v *Vocabulary, doc PredicateDoc, state DimMap) (Truth, string, error) {
	if v == nil {
		return TruthFalse, "", fmt.Errorf("matcher: nil vocabulary (fail-closed)")
	}
	if err := ValidateExprVocab(v, doc); err != nil {
		return TruthFalse, "", err
	}
	return evalExprNode(v, doc, state, true)
}

// EvalPredicate returns whether doc holds on state. Invalid docs => false + error.
// It is the two-valued compatibility wrapper: only TruthTrue counts as true.
func EvalPredicate(doc PredicateDoc, state DimMap) (bool, error) {
	return EvalPredicateVocab(DefaultVocabulary(), doc, state)
}

// EvalPredicateVocab is EvalPredicate against an explicit vocabulary.
func EvalPredicateVocab(v *Vocabulary, doc PredicateDoc, state DimMap) (bool, error) {
	truth, _, err := EvalExprVocab(v, doc, state)
	return truth == TruthTrue, err
}

func evalExprNode(v *Vocabulary, e Expr, state DimMap, root bool) (Truth, string, error) {
	if e.Not != nil {
		truth, reason, err := evalExprNode(v, *e.Not, state, false)
		if err != nil {
			return TruthFalse, "", err
		}
		switch truth {
		case TruthTrue:
			return TruthFalse, "", nil
		case TruthFalse:
			return TruthTrue, "", nil
		default:
			return TruthUnknown, reason, nil
		}
	}

	if e.IsClause() {
		return evalClauseTruth(v, Clause{Dim: e.Dim, Op: e.Op, Value: e.Value}, state)
	}

	if root {
		return evalRootGroup(v, e, state)
	}
	switch {
	case e.All != nil && e.Any != nil:
		return TruthFalse, "", fmt.Errorf("mixed all/any is only allowed at the document root (fail-closed)")
	case e.All != nil:
		return evalAll(v, e.All, state)
	case e.Any != nil:
		return evalAny(v, e.Any, state)
	default:
		return TruthTrue, "", nil
	}
}

// evalRootGroup keeps the v1 document semantics: missing/empty all is true and
// missing/empty any is no constraint (true).
func evalRootGroup(v *Vocabulary, e Expr, state DimMap) (Truth, string, error) {
	switch {
	case e.All != nil && e.Any != nil:
		allTruth, allReason, err := evalAll(v, e.All, state)
		if err != nil {
			return TruthFalse, "", err
		}
		if allTruth == TruthFalse {
			return TruthFalse, "", nil
		}
		anyTruth, anyReason, err := evalAnyOrTrue(v, e.Any, state)
		if err != nil {
			return TruthFalse, "", err
		}
		if anyTruth == TruthFalse {
			return TruthFalse, "", nil
		}
		if allTruth == TruthUnknown {
			return TruthUnknown, allReason, nil
		}
		if anyTruth == TruthUnknown {
			return TruthUnknown, anyReason, nil
		}
		return TruthTrue, "", nil
	case e.All != nil:
		return evalAll(v, e.All, state)
	case e.Any != nil:
		return evalAnyOrTrue(v, e.Any, state)
	default:
		return TruthTrue, "", nil
	}
}

func evalAll(v *Vocabulary, children []Expr, state DimMap) (Truth, string, error) {
	unknownReason := ""
	for _, child := range children {
		truth, reason, err := evalExprNode(v, child, state, false)
		if err != nil {
			return TruthFalse, "", err
		}
		if truth == TruthFalse {
			return TruthFalse, "", nil
		}
		if truth == TruthUnknown && unknownReason == "" {
			unknownReason = reason
		}
	}
	if unknownReason != "" {
		return TruthUnknown, unknownReason, nil
	}
	return TruthTrue, "", nil
}

func evalAny(v *Vocabulary, children []Expr, state DimMap) (Truth, string, error) {
	unknownReason := ""
	for _, child := range children {
		truth, reason, err := evalExprNode(v, child, state, false)
		if err != nil {
			return TruthFalse, "", err
		}
		if truth == TruthTrue {
			return TruthTrue, "", nil
		}
		if truth == TruthUnknown && unknownReason == "" {
			unknownReason = reason
		}
	}
	if unknownReason != "" {
		return TruthUnknown, unknownReason, nil
	}
	return TruthFalse, "", nil
}

func evalAnyOrTrue(v *Vocabulary, children []Expr, state DimMap) (Truth, string, error) {
	if len(children) == 0 {
		return TruthTrue, "", nil
	}
	return evalAny(v, children, state)
}

func resolveDim(v *Vocabulary, dim string) string {
	return v.Resolve(dim)
}

func lookup(v *Vocabulary, state DimMap, dim string) (any, bool) {
	canonical := resolveDim(v, dim)
	if val, ok := state[dim]; ok {
		return val, true
	}
	if val, ok := state[canonical]; ok {
		return val, true
	}
	// Also accept an alias key when looking up a canonical dim.
	for _, alias := range v.aliasesFor(canonical) {
		if val, ok := state[alias]; ok {
			return val, true
		}
	}
	return nil, false
}

// AppliedSet extracts the set of applied entry identifiers from state["entryApplied"].
func AppliedSet(state DimMap) map[string]struct{} {
	set := map[string]struct{}{}
	raw, ok := state["entryApplied"]
	if !ok || raw == nil {
		return set
	}
	switch v := raw.(type) {
	case string:
		if v != "" {
			set[v] = struct{}{}
		}
	case []string:
		for _, s := range v {
			if s != "" {
				set[s] = struct{}{}
			}
		}
	case []any:
		for _, item := range v {
			s := fmt.Sprint(item)
			if s != "" {
				set[s] = struct{}{}
			}
		}
	}
	return set
}

// WalkClauses visits every clause with its effective polarity. A `not` node
// flips polarity; `all`/`any` groups preserve it.
func WalkClauses(e Expr, positive bool, fn func(Clause, bool)) {
	switch {
	case e.Not != nil:
		WalkClauses(*e.Not, !positive, fn)
	case e.IsClause():
		fn(Clause{Dim: e.Dim, Op: e.Op, Value: e.Value}, positive)
	default:
		for _, child := range e.All {
			WalkClauses(child, positive, fn)
		}
		for _, child := range e.Any {
			WalkClauses(child, positive, fn)
		}
	}
}

// EntryDependencies returns the entry IDs that a requires expression depends on
// positively. `not (entryApplied neq X)` depends on X; `not (entryApplied eq X)`
// does not. Order follows the expression and duplicates are removed.
func EntryDependencies(doc PredicateDoc) []string {
	var ids []string
	seen := map[string]struct{}{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	addClause := func(c Clause) {
		switch c.Op {
		case "eq":
			add(fmt.Sprint(c.Value))
		case "in":
			items, err := sliceItems(c.Value)
			if err != nil {
				return
			}
			for _, item := range items {
				add(fmt.Sprint(item))
			}
		}
	}
	WalkClauses(doc, true, func(c Clause, positive bool) {
		if c.Dim != "entryApplied" {
			return
		}
		switch {
		case positive && (c.Op == "eq" || c.Op == "in"):
			addClause(c)
		case !positive && c.Op == "neq":
			add(fmt.Sprint(c.Value))
		}
	})
	return ids
}

// EvalClause evaluates one clause leaf with three-valued logic against the
// floor. Callers that need the exact unresolved inputs behind a document should
// use RelevantUnknownClauses instead.
func EvalClause(c Clause, state DimMap) (Truth, string, error) {
	return EvalClauseVocab(DefaultVocabulary(), c, state)
}

// EvalClauseVocab is EvalClause against an explicit vocabulary.
func EvalClauseVocab(v *Vocabulary, c Clause, state DimMap) (Truth, string, error) {
	if v == nil {
		return TruthFalse, "", fmt.Errorf("matcher: nil vocabulary (fail-closed)")
	}
	return evalClauseTruth(v, c, state)
}

// RelevantUnknownClauses returns the unknown clauses whose value can still
// change the document's truth against the floor. Unknown clauses in a branch
// that is already determined (for example an `all` with a false child, or an
// `any` with a true child) are pruned, so collection never probes an input that
// cannot unblock the entry. The returned clauses preserve walk order.
func RelevantUnknownClauses(doc PredicateDoc, state DimMap) ([]Clause, error) {
	return RelevantUnknownClausesVocab(DefaultVocabulary(), doc, state)
}

// RelevantUnknownClausesVocab is RelevantUnknownClauses against an explicit
// vocabulary.
func RelevantUnknownClausesVocab(v *Vocabulary, doc PredicateDoc, state DimMap) ([]Clause, error) {
	if v == nil {
		return nil, fmt.Errorf("matcher: nil vocabulary (fail-closed)")
	}
	if err := ValidateExprVocab(v, doc); err != nil {
		return nil, err
	}
	_, clauses := relevantExprNode(v, doc, state, true)
	return clauses, nil
}

func relevantExprNode(v *Vocabulary, e Expr, state DimMap, root bool) (Truth, []Clause) {
	if e.Not != nil {
		truth, clauses := relevantExprNode(v, *e.Not, state, false)
		switch truth {
		case TruthTrue:
			return TruthFalse, nil
		case TruthFalse:
			return TruthTrue, nil
		default:
			return TruthUnknown, clauses
		}
	}
	if e.IsClause() {
		clause := Clause{Dim: e.Dim, Op: e.Op, Value: e.Value}
		truth, _, err := evalClauseTruth(v, clause, state)
		if err != nil {
			return TruthFalse, nil
		}
		if truth == TruthUnknown {
			return TruthUnknown, []Clause{clause}
		}
		return truth, nil
	}
	if root {
		return relevantRootGroup(v, e, state)
	}
	switch {
	case e.All != nil:
		return relevantAll(v, e.All, state)
	case e.Any != nil:
		return relevantAny(v, e.Any, state)
	default:
		return TruthTrue, nil
	}
}

func relevantRootGroup(v *Vocabulary, e Expr, state DimMap) (Truth, []Clause) {
	switch {
	case e.All != nil && e.Any != nil:
		allTruth, allClauses := relevantAll(v, e.All, state)
		if allTruth == TruthFalse {
			return TruthFalse, nil
		}
		anyTruth, anyClauses := relevantAnyOrTrue(v, e.Any, state)
		if anyTruth == TruthFalse {
			return TruthFalse, nil
		}
		if allTruth == TruthTrue && anyTruth == TruthTrue {
			return TruthTrue, nil
		}
		var clauses []Clause
		if allTruth == TruthUnknown {
			clauses = append(clauses, allClauses...)
		}
		if anyTruth == TruthUnknown {
			clauses = append(clauses, anyClauses...)
		}
		return TruthUnknown, clauses
	case e.All != nil:
		return relevantAll(v, e.All, state)
	case e.Any != nil:
		return relevantAnyOrTrue(v, e.Any, state)
	default:
		return TruthTrue, nil
	}
}

func relevantAll(v *Vocabulary, children []Expr, state DimMap) (Truth, []Clause) {
	var clauses []Clause
	unknown := false
	for _, child := range children {
		truth, childClauses := relevantExprNode(v, child, state, false)
		switch truth {
		case TruthFalse:
			return TruthFalse, nil
		case TruthUnknown:
			unknown = true
			clauses = append(clauses, childClauses...)
		}
	}
	if unknown {
		return TruthUnknown, clauses
	}
	return TruthTrue, nil
}

func relevantAny(v *Vocabulary, children []Expr, state DimMap) (Truth, []Clause) {
	var clauses []Clause
	unknown := false
	for _, child := range children {
		truth, childClauses := relevantExprNode(v, child, state, false)
		switch truth {
		case TruthTrue:
			return TruthTrue, nil
		case TruthUnknown:
			unknown = true
			clauses = append(clauses, childClauses...)
		}
	}
	if unknown {
		return TruthUnknown, clauses
	}
	return TruthFalse, nil
}

func relevantAnyOrTrue(v *Vocabulary, children []Expr, state DimMap) (Truth, []Clause) {
	if len(children) == 0 {
		return TruthTrue, nil
	}
	return relevantAny(v, children, state)
}

func evalClauseTruth(v *Vocabulary, c Clause, state DimMap) (Truth, string, error) {
	if c.Dim == "entryApplied" {
		applied := AppliedSet(state)
		switch c.Op {
		case "eq":
			_, has := applied[fmt.Sprint(c.Value)]
			return boolTruth(has), "", nil
		case "neq":
			_, has := applied[fmt.Sprint(c.Value)]
			return boolTruth(!has), "", nil
		case "in":
			items, err := sliceItems(c.Value)
			if err != nil {
				return TruthFalse, "", err
			}
			for _, item := range items {
				if _, has := applied[fmt.Sprint(item)]; has {
					return TruthTrue, "", nil
				}
			}
			return TruthFalse, "", nil
		default:
			return TruthFalse, "", fmt.Errorf("op %q unsupported on entryApplied", c.Op)
		}
	}

	left, ok := lookup(v, state, c.Dim)
	if !ok {
		return TruthUnknown, fmt.Sprintf("unknown dimension %s", c.Dim), nil
	}
	switch c.Op {
	case "eq":
		return boolTruth(compareEqual(left, c.Value)), "", nil
	case "neq":
		return boolTruth(!compareEqual(left, c.Value)), "", nil
	case "lt", "lte", "gt", "gte":
		cmp, err := compareOrdered(left, c.Value)
		if err != nil {
			return TruthFalse, "", err
		}
		switch c.Op {
		case "lt":
			return boolTruth(cmp < 0), "", nil
		case "lte":
			return boolTruth(cmp <= 0), "", nil
		case "gt":
			return boolTruth(cmp > 0), "", nil
		case "gte":
			return boolTruth(cmp >= 0), "", nil
		}
	case "in":
		items, err := sliceItems(c.Value)
		if err != nil {
			return TruthFalse, "", err
		}
		for _, item := range items {
			if compareEqual(left, item) {
				return TruthTrue, "", nil
			}
		}
		return TruthFalse, "", nil
	}
	return TruthFalse, "", fmt.Errorf("unknown op %q", c.Op)
}

func boolTruth(v bool) Truth {
	if v {
		return TruthTrue
	}
	return TruthFalse
}

func sliceItems(v any) ([]any, error) {
	switch arr := v.(type) {
	case []any:
		return arr, nil
	case []string:
		out := make([]any, len(arr))
		for i, s := range arr {
			out[i] = s
		}
		return out, nil
	default:
		return nil, fmt.Errorf("op in requires array value")
	}
}

func compareEqual(a, b any) bool {
	af, aok := asFloat(a)
	bf, bok := asFloat(b)
	if aok && bok {
		return af == bf
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func compareOrdered(a, b any) (int, error) {
	af, aok := asFloat(a)
	bf, bok := asFloat(b)
	if aok && bok {
		switch {
		case af < bf:
			return -1, nil
		case af > bf:
			return 1, nil
		default:
			return 0, nil
		}
	}
	as, aok := a.(string)
	bs, bok := b.(string)
	if !aok || !bok {
		as = fmt.Sprint(a)
		bs = fmt.Sprint(b)
	}
	return compareDotted(as, bs), nil
}

func asFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func compareDotted(a, b string) int {
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	n := len(ap)
	if len(bp) > n {
		n = len(bp)
	}
	for i := 0; i < n; i++ {
		var ai, bi int
		if i < len(ap) {
			// Non-numeric segments parse as 0 (lenient dotted compare).
			_, _ = fmt.Sscanf(ap[i], "%d", &ai)
		}
		if i < len(bp) {
			_, _ = fmt.Sscanf(bp[i], "%d", &bi)
		}
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
	}
	return 0
}
