// Package opcatalog is the single source of truth for Relando core ops
// (ADR-0010 §2). It classifies ops as native, handler-backed, or extension and
// declares the params and selector keys used by pack manifests and binding.
//
// The Server uses this package to validate pack manifests and to power Portal
// suggestions; the Agent uses it to classify ops before handler resolution.
// Core op ids stay vendor-neutral: platform bindings belong in params, host
// handlers, extension packs, or examples.
package opcatalog

// Class is the runtime class of an op.
type Class string

const (
	// ClassNative ops are implemented by Agent host code. Packs cannot
	// override them.
	ClassNative Class = "native"
	// ClassHandlerBacked ops are resolved to an enabled pack handler and fail
	// closed when no handler is registered.
	ClassHandlerBacked Class = "handler-backed"
	// ClassExtension ops are namespaced ext.<pack>:<opId> and may only be
	// provided by that pack.
	ClassExtension Class = "extension"
)

// Op describes one core op.
type Op struct {
	ID             string
	Class          Class
	RequiredParams []string
	SelectorKeys   []string
	Description    string
}

// coreOps is the authoritative core op table (ADR-0010 §2, design §3).
// Order is stable so CoreOps and generated suggestions stay deterministic.
var coreOps = []Op{
	{
		ID:          "verify_digest",
		Class:       ClassNative,
		Description: "Verify a content digest before applying an artifact.",
	},
	{
		ID:          "log",
		Class:       ClassNative,
		Description: "Emit a log line.",
	},
	{
		ID:          "arm_reboot",
		Class:       ClassNative,
		Description: "Mark that a reboot is pending after the step.",
	},
	{
		ID:             "extract_archive",
		Class:          ClassNative,
		RequiredParams: []string{"from", "to"},
		Description:    "Extract a guarded archive to a host directory.",
	},
	{
		ID:             "patch_doc",
		Class:          ClassNative,
		RequiredParams: []string{"path"},
		Description:    "Patch a structured document atomically.",
	},
	{
		ID:             "service_stop",
		Class:          ClassNative,
		RequiredParams: []string{"name"},
		Description:    "Stop a host service.",
	},
	{
		ID:             "service_start",
		Class:          ClassNative,
		RequiredParams: []string{"name"},
		Description:    "Start a host service.",
	},
	{
		ID:             "service_recycle",
		Class:          ClassNative,
		RequiredParams: []string{"name"},
		Description:    "Restart a host service.",
	},
	{
		ID:          "emit_evidence",
		Class:       ClassNative,
		Description: "Emit content-addressed evidence.",
	},
	{
		ID:             "invoke_tool",
		Class:          ClassNative,
		RequiredParams: []string{"tool"},
		Description:    "Run an allowlisted host tool.",
	},
	{
		ID:             "store_exec",
		Class:          ClassHandlerBacked,
		RequiredParams: []string{"profile", "statements"},
		SelectorKeys:   []string{"dialect"},
		Description:    "Execute parameterized statements through a host store profile.",
	},
	{
		ID:             "store_publish",
		Class:          ClassHandlerBacked,
		RequiredParams: []string{"package", "packageFormat"},
		SelectorKeys:   []string{"packageFormat"},
		Description:    "Publish a package to a store through a pack handler.",
	},
	{
		ID:             "sync_tree",
		Class:          ClassHandlerBacked,
		RequiredParams: []string{"from", "to"},
		Description:    "Synchronize a file tree through a pack handler.",
	},
	{
		ID:             "infra_apply",
		Class:          ClassHandlerBacked,
		RequiredParams: []string{"package"},
		SelectorKeys:   []string{"format"},
		Description:    "Apply infrastructure through a pack handler.",
	},
	{
		ID:             "image_apply",
		Class:          ClassHandlerBacked,
		RequiredParams: []string{"image", "target"},
		SelectorKeys:   []string{"targetKind"},
		Description:    "Apply a machine image through a pack handler.",
	},
}

var coreByID = func() map[string]Op {
	out := make(map[string]Op, len(coreOps))
	for _, op := range coreOps {
		out[op.ID] = op
	}
	return out
}()

// knownCapabilities is the capability surface v1 (ADR-0010 §4).
var knownCapabilities = map[string]struct{}{
	"fs_read":         {},
	"fs_write_scoped": {},
	"tool_run":        {},
	"resolve_secret":  {},
	"emit_evidence":   {},
	"store_exec":      {},
	"net_http":        {},
	"net_tcp":         {},
}

// Lookup returns the core op with the given id. Extension ops (ext.*) are not
// core ops and return false.
func Lookup(id string) (Op, bool) {
	op, ok := coreByID[id]
	return op, ok
}

// CoreOps returns a defensive copy of the core op table in stable order.
func CoreOps() []Op {
	out := make([]Op, len(coreOps))
	for i, op := range coreOps {
		out[i] = op
		out[i].RequiredParams = append([]string(nil), op.RequiredParams...)
		out[i].SelectorKeys = append([]string(nil), op.SelectorKeys...)
	}
	return out
}

// IsKnownCapability reports whether name is part of the capability surface v1.
func IsKnownCapability(name string) bool {
	_, ok := knownCapabilities[name]
	return ok
}
