package execasset

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
)

// Program is the exec.statement_batch manifest shape.
type Program struct {
	Format      string         `json:"format"`
	ID          string         `json:"id"`
	Rev         int            `json:"rev"`
	StopOnError *bool          `json:"stopOnError"`
	Statements  []Statement    `json:"statements"`
	Params      map[string]any `json:"params"`
}

// Statement is one ordered op invocation.
type Statement struct {
	Op     string         `json:"op"`
	Params map[string]any `json:"params"`
	// Extra fields from the statement JSON are ignored at decode; pass via Params.
}

// HandlerRunner executes a handler-backed core op or an ext.* op through the
// pack handler runtime (ADR-0010 §3). Implementations resolve the effective
// handler, load its bundle module, and enforce capability/secret policy.
type HandlerRunner interface {
	RunHandler(ctx context.Context, op string, params map[string]any, step StepContext) error
}

// ToolRunner runs a host-allowlisted tool through the capability tool broker.
type ToolRunner interface {
	RunTool(ctx context.Context, tool string, args []string) ([]byte, error)
}

// EvidenceWriter writes content-addressed evidence and returns its hash.
type EvidenceWriter interface {
	WriteEvidence(ctx context.Context, kind string, data []byte) (string, error)
}

// StepContext is host/step data available to ops.
type StepContext struct {
	EntryID      string
	EntryRev     int
	ContentHash  string
	ArtifactPath string // local path if downloaded; empty if none
	Params       map[string]any
	// RawParams is the unresolved handler param set (executor defaults ← step),
	// with secretRef nodes preserved (ADR-0010 §6). Statement params are merged
	// on top at execution time.
	RawParams       map[string]any
	EnabledPacks    map[string]struct{} // pack id (ext.publisher.name) → present
	InteractiveHost bool                // true only when startMode == "interactive"
	Handler         HandlerRunner       // nil keeps the legacy fail-closed stubs
	Tools           ToolRunner          // nil keeps the legacy invoke_tool refusal
	Evidence        EvidenceWriter      // nil keeps the legacy emit_evidence stub
}

// ParseProgram decodes a statement_batch manifest from asset bytes.
func ParseProgram(data []byte) (Program, error) {
	var p Program
	if err := json.Unmarshal(data, &p); err != nil {
		return p, fmt.Errorf("parse statement_batch: %w", err)
	}
	if p.Format != "" && p.Format != "manifest" {
		return p, fmt.Errorf("unsupported executor format %q (expected manifest)", p.Format)
	}
	if len(p.Statements) == 0 {
		return p, fmt.Errorf("statement_batch has no statements")
	}
	return p, nil
}

// RunProgram executes statements in order. Advances must be applied by the caller only on nil error.
func RunProgram(ctx context.Context, p Program, step StepContext) error {
	stop := true
	if p.StopOnError != nil {
		stop = *p.StopOnError
	}
	for i, st := range p.Statements {
		if err := ctx.Err(); err != nil {
			return err
		}
		op := strings.TrimSpace(st.Op)
		if op == "" {
			return fmt.Errorf("statement[%d]: empty op", i)
		}
		if err := runOp(ctx, op, st, step); err != nil {
			if stop {
				return fmt.Errorf("statement[%d] op=%s: %w", i, op, err)
			}
			log.Printf("execasset: statement[%d] op=%s failed (continue): %v", i, op, err)
		}
	}
	return nil
}

func runOp(ctx context.Context, op string, st Statement, step StepContext) error {
	if strings.HasPrefix(op, "ext.") {
		if step.Handler != nil {
			return step.Handler.RunHandler(ctx, op, rawOpParams(step, st), step)
		}
		return runExtOp(op, step)
	}
	merged := mergeStmtParams(step.Params, st.Params)
	switch op {
	case "verify_digest":
		return opVerifyDigest(step)
	case "emit_evidence":
		return opEmitEvidence(ctx, merged, step)
	case "log":
		msg := paramString(merged, "message")
		if msg == "" {
			msg = paramString(merged, "msg")
		}
		log.Printf("execasset: log entry=%s interactive=%v msg=%s", step.EntryID, step.InteractiveHost, msg)
		return nil
	case "arm_reboot":
		// Reboot is still driven by advances.rebootPending in the Runner; treat as no-op success.
		log.Printf("execasset: arm_reboot entry=%s (advances handle checkpoint)", step.EntryID)
		return nil
	case "store_exec":
		if step.Handler != nil {
			return step.Handler.RunHandler(ctx, op, rawOpParams(step, st), step)
		}
		return failClosedKnownOp(op, "no handler registered (fail-closed)")
	case "store_publish":
		if step.Handler != nil {
			return step.Handler.RunHandler(ctx, op, rawOpParams(step, st), step)
		}
		return opStorePublish(merged)
	case "sync_tree":
		if step.Handler != nil {
			return step.Handler.RunHandler(ctx, op, rawOpParams(step, st), step)
		}
		return opSyncTree(merged)
	case "extract_archive":
		return opExtractArchive(merged)
	case "patch_doc":
		return opPatchDoc(merged)
	case "service_stop", "service_start", "service_recycle":
		return opService(ctx, op, merged)
	case "invoke_tool":
		return opInvokeTool(ctx, merged, step)
	case "infra_apply", "image_apply":
		if step.Handler != nil {
			return step.Handler.RunHandler(ctx, op, rawOpParams(step, st), step)
		}
		return failClosedKnownOp(op, "no handler registered (fail-closed)")
	default:
		// Unknown capability — fail closed (P9).
		return fmt.Errorf("unknown or unimplemented op %q (fail-closed)", op)
	}
}

// rawOpParams merges the unresolved executor/step params with the statement
// params. secretRef nodes are preserved (ADR-0010 §6): the guest receives
// placeholders and resolves them through env.secret_get.
func rawOpParams(step StepContext, st Statement) map[string]any {
	base := step.RawParams
	if base == nil {
		base = step.Params
	}
	return MergeRawParams(base, st.Params, nil)
}

// opInvokeTool runs a host-allowlisted tool through the capability tool broker.
// Without a broker the op keeps the legacy fail-closed refusal.
func opInvokeTool(ctx context.Context, params map[string]any, step StepContext) error {
	tool := paramString(params, "tool")
	if tool == "" {
		return fmt.Errorf("invoke_tool: tool required (fail-closed)")
	}
	if step.Tools == nil {
		return fmt.Errorf("invoke_tool: tool %q not allowlisted on this host (fail-closed)", tool)
	}
	args, err := paramStringSlice(params, "args")
	if err != nil {
		return fmt.Errorf("invoke_tool: %w", err)
	}
	out, err := step.Tools.RunTool(ctx, tool, args)
	if err != nil {
		return fmt.Errorf("invoke_tool: %w", err)
	}
	log.Printf("execasset: invoke_tool entry=%s tool=%s args=%d output=%d bytes", step.EntryID, tool, len(args), len(out))
	return nil
}

// opEmitEvidence writes content-addressed evidence through the evidence writer.
// A missing writer or a statement without data keeps the legacy stub behavior
// (the embedded statement_batch carries a bare emit_evidence statement).
func opEmitEvidence(ctx context.Context, params map[string]any, step StepContext) error {
	data, present, err := evidencePayload(params)
	if err != nil {
		return err
	}
	if step.Evidence == nil || !present {
		log.Printf("execasset: emit_evidence entry=%s (stub ok)", step.EntryID)
		return nil
	}
	kind := paramString(params, "kind")
	if kind == "" {
		kind = "evidence"
	}
	hash, err := step.Evidence.WriteEvidence(ctx, kind, data)
	if err != nil {
		return fmt.Errorf("emit_evidence: %w", err)
	}
	log.Printf("execasset: emit_evidence entry=%s kind=%s hash=%s bytes=%d", step.EntryID, kind, hash, len(data))
	return nil
}

func evidencePayload(params map[string]any) ([]byte, bool, error) {
	if raw, ok := params["dataBase64"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, true, fmt.Errorf("emit_evidence: dataBase64 must be a string (fail-closed)")
		}
		data, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, true, fmt.Errorf("emit_evidence: dataBase64: %w", err)
		}
		return data, true, nil
	}
	if raw, ok := params["data"]; ok {
		s, ok := raw.(string)
		if !ok {
			return nil, true, fmt.Errorf("emit_evidence: data must be a string (fail-closed)")
		}
		return []byte(s), true, nil
	}
	return nil, false, nil
}

func paramStringSlice(params map[string]any, key string) ([]string, error) {
	raw, ok := params[key]
	if !ok || raw == nil {
		return nil, nil
	}
	switch t := raw.(type) {
	case []string:
		return append([]string(nil), t...), nil
	case []any:
		out := make([]string, 0, len(t))
		for i, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be a string (fail-closed)", key, i)
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%s must be an array of strings (fail-closed)", key)
	}
}

func failClosedKnownOp(op, msg string) error {
	return fmt.Errorf("%s: %s", op, msg)
}

func mergeStmtParams(step, stmt map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range step {
		out[k] = v
	}
	for k, v := range stmt {
		out[k] = v
	}
	return out
}

// MergeRawParams merges handler params (executor defaults ← step ← statement)
// without resolving secretRef nodes (ADR-0010 §6). Nested maps are deep-merged;
// a {"secretRef":"name"} object is atomic and is never merged into or resolved.
// Input maps are not mutated.
func MergeRawParams(defaults, step, stmt map[string]any) map[string]any {
	out := map[string]any{}
	mergeRawInto(out, defaults)
	mergeRawInto(out, step)
	mergeRawInto(out, stmt)
	return out
}

func mergeRawInto(dst, src map[string]any) {
	for k, v := range src {
		if isSecretRefNodeValue(v) {
			dst[k] = v
			continue
		}
		srcMap, srcIsMap := v.(map[string]any)
		dstMap, dstIsMap := dst[k].(map[string]any)
		if srcIsMap && dstIsMap && !isSecretRefNode(dstMap) {
			merged := make(map[string]any, len(dstMap)+len(srcMap))
			for dk, dv := range dstMap {
				merged[dk] = dv
			}
			mergeRawInto(merged, srcMap)
			dst[k] = merged
			continue
		}
		dst[k] = v
	}
}

func isSecretRefNodeValue(v any) bool {
	m, ok := v.(map[string]any)
	return ok && isSecretRefNode(m)
}

func isSecretRefNode(m map[string]any) bool {
	if len(m) != 1 {
		return false
	}
	_, ok := m["secretRef"].(string)
	return ok
}

func paramString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// opStorePublish is a known core capability; real handlers come from packs/host profile.
func opStorePublish(params map[string]any) error {
	pkg := paramString(params, "package")
	format := paramString(params, "packageFormat")
	if pkg == "" || format == "" {
		return fmt.Errorf("store_publish: package and packageFormat required (fail-closed)")
	}
	return fmt.Errorf("store_publish: no handler registered for packageFormat %q (fail-closed)", format)
}

// opSyncTree is a known core capability; real handlers come from packs/host profile.
func opSyncTree(params map[string]any) error {
	from := paramString(params, "from")
	to := paramString(params, "to")
	if from == "" || to == "" {
		return fmt.Errorf("sync_tree: from and to required (fail-closed)")
	}
	return fmt.Errorf("sync_tree: no handler registered (fail-closed)")
}

func runExtOp(op string, step StepContext) error {
	// Form: ext.publisher.pack:opId  or bare pack id prefix check.
	packID := op
	if i := strings.Index(op, ":"); i > 0 {
		packID = op[:i]
	}
	// Pack id is ext.publisher.name — strip trailing :op if any already handled.
	if step.EnabledPacks == nil {
		return fmt.Errorf("extension op %q: no packs enabled (fail-closed)", op)
	}
	if _, ok := step.EnabledPacks[packID]; !ok {
		return fmt.Errorf("extension op %q: pack %q not enabled (fail-closed)", op, packID)
	}
	return fmt.Errorf("extension op %q: pack enabled but handler not loaded (fail-closed)", op)
}

func opVerifyDigest(step StepContext) error {
	want := step.ContentHash
	if want == "" {
		if v, ok := step.Params["contentHash"].(string); ok {
			want = v
		}
	}
	if want == "" {
		log.Printf("execasset: verify_digest entry=%s skipped (no contentHash)", step.EntryID)
		return nil
	}
	path := step.ArtifactPath
	if path == "" {
		if v, ok := step.Params["artifactPath"].(string); ok {
			path = v
		}
	}
	if path == "" {
		return fmt.Errorf("verify_digest: contentHash set but no local artifact path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("verify_digest read: %w", err)
	}
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("verify_digest mismatch: got %s want %s", got, want)
	}
	log.Printf("execasset: verify_digest ok entry=%s", step.EntryID)
	return nil
}

// ParseEnabledPacks parses AGENT_ENABLED_PACKS as comma-separated pack ids.
func ParseEnabledPacks(raw string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out[p] = struct{}{}
		}
	}
	return out
}

// PackRef is a minimal enabled-pack identity (id required; rev and contentHash optional for checks).
type PackRef struct {
	ID          string
	Rev         int
	ContentHash string
}

// ResolveEnabledPacks prefers control-plane pins when non-empty; otherwise lab env.
func ResolveEnabledPacks(due []PackRef, envCSV string) map[string]struct{} {
	if len(due) > 0 {
		out := map[string]struct{}{}
		for _, p := range due {
			id := strings.TrimSpace(p.ID)
			if id != "" {
				out[id] = struct{}{}
			}
		}
		return out
	}
	return ParseEnabledPacks(envCSV)
}
