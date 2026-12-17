package execasset

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fatterdev/relando/pkg/archiveio"
)

// extractLimits bound the extract_archive op (fail-closed defaults from
// pkg/archiveio; overridable via params for larger deliveries).
func extractLimits(params map[string]any) archiveio.Limits {
	lim := archiveio.Limits{}
	if v, ok := intParam(params, "maxFiles"); ok {
		lim.MaxFiles = v
	}
	if v, ok := intParam(params, "maxTotalBytes"); ok {
		lim.MaxTotalBytes = int64(v)
	}
	if v, ok := intParam(params, "maxEntryBytes"); ok {
		lim.MaxEntryBytes = int64(v)
	}
	return lim
}

// opExtractArchive extracts a zip archive into a destination directory.
// Params: from/archive (zip path), to/destDir (absolute), optional limits.
func opExtractArchive(params map[string]any) error {
	src := paramString(params, "from")
	if src == "" {
		src = paramString(params, "archive")
	}
	dest := paramString(params, "to")
	if dest == "" {
		dest = paramString(params, "destDir")
	}
	if src == "" {
		return fmt.Errorf("extract_archive: from/archive required (fail-closed)")
	}
	if dest == "" {
		return fmt.Errorf("extract_archive: to/destDir required (fail-closed)")
	}
	if !filepath.IsAbs(dest) {
		return fmt.Errorf("extract_archive: destination %q must be absolute (fail-closed)", dest)
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return fmt.Errorf("extract_archive mkdir dest: %w", err)
	}
	if err := archiveio.ExtractZipSafe(src, dest, extractLimits(params)); err != nil {
		return fmt.Errorf("extract_archive: %w", err)
	}
	return nil
}

// opPatchDoc patches a structured document on host atomically. v1 format: json.
// Params: path (absolute), format (json), set (object of dotted paths →
// value), remove (array of dotted paths). At least one of set/remove.
func opPatchDoc(params map[string]any) error {
	path := paramString(params, "path")
	if path == "" {
		return fmt.Errorf("patch_doc: path required (fail-closed)")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("patch_doc: path %q must be absolute (fail-closed)", path)
	}
	format := paramString(params, "format")
	if format == "" {
		format = "json"
	}
	if format != "json" {
		return fmt.Errorf("patch_doc: unsupported format %q (v1: json; fail-closed)", format)
	}
	set, _ := params["set"].(map[string]any)
	var remove []string
	if raw, ok := params["remove"].([]any); ok {
		for _, item := range raw {
			if s, ok := item.(string); ok {
				remove = append(remove, s)
			}
		}
	}
	if len(set) == 0 && len(remove) == 0 {
		return fmt.Errorf("patch_doc: set or remove required (fail-closed)")
	}
	info, statErr := os.Stat(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("patch_doc read: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("patch_doc parse %s: %w", path, err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	for _, p := range remove {
		if err := docRemove(doc, p); err != nil {
			return fmt.Errorf("patch_doc remove %q: %w", p, err)
		}
	}
	for key, val := range set {
		if err := docSet(doc, key, val); err != nil {
			return fmt.Errorf("patch_doc set %q: %w", key, err)
		}
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	out = append(out, '\n')

	perm := os.FileMode(0o644)
	if statErr == nil {
		perm = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".patch-*.tmp")
	if err != nil {
		return fmt.Errorf("patch_doc temp file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(out); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("patch_doc write temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("patch_doc close temp: %w", err)
	}
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("patch_doc rename: %w", err)
	}
	return nil
}

// docSet writes value at dotted path, creating intermediate objects.
func docSet(doc map[string]any, path string, val any) error {
	parts := strings.Split(path, ".")
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("empty path segment")
		}
	}
	cur := doc
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur[p].(map[string]any)
		if !ok {
			if _, exists := cur[p]; exists {
				return fmt.Errorf("segment %q is not an object", p)
			}
			next = map[string]any{}
			cur[p] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = val
	return nil
}

// docRemove deletes value at dotted path; missing paths are no-ops.
func docRemove(doc map[string]any, path string) error {
	parts := strings.Split(path, ".")
	cur := doc
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur[p].(map[string]any)
		if !ok {
			return nil // parent absent: nothing to remove
		}
		cur = next
	}
	delete(cur, parts[len(parts)-1])
	return nil
}

// serviceCommandTimeout bounds each service control command.
const serviceCommandTimeout = 60 * time.Second

// svcRunner is the injectable command executor (tests swap it out).
var svcRunner = defaultSvcRunner

func defaultSvcRunner(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	// On Windows, `sc stop <svc>` returns asynchronously while the service is
	// still STOP_PENDING; poll `sc query` until STOP_PENDING clears before returning.
	if runtime.GOOS == "windows" && name == "sc" && len(args) >= 2 && args[0] == "stop" {
		svcName := args[1]
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			qOut, qErr := exec.CommandContext(ctx, "sc", "query", svcName).CombinedOutput()
			if qErr != nil {
				break
			}
			if !strings.Contains(strings.ToUpper(string(qOut)), "STOP_PENDING") {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	return nil
}

func runSvc(ctx context.Context, name string, args ...string) error {
	c, cancel := context.WithTimeout(ctx, serviceCommandTimeout)
	defer cancel()
	return svcRunner(c, name, args...)
}

// opService implements service_stop / service_start / service_recycle.
// Core op ids stay vendor-neutral; the platform controller is a host handler
// (Windows: sc.exe; systemd hosts: systemctl).
func opService(ctx context.Context, op string, params map[string]any) error {
	name := paramString(params, "name")
	if name == "" {
		return fmt.Errorf("%s: name required (fail-closed)", op)
	}
	if strings.ContainsAny(name, " \t;|&") {
		return fmt.Errorf("%s: service name %q contains forbidden characters (fail-closed)", op, name)
	}
	switch op {
	case "service_stop":
		return svcControl(ctx, "stop", name)
	case "service_start":
		return svcControl(ctx, "start", name)
	case "service_recycle":
		if err := svcControl(ctx, "stop", name); err != nil {
			return fmt.Errorf("service_recycle stop: %w", err)
		}
		return svcControl(ctx, "start", name)
	}
	return fmt.Errorf("%s: unknown service op (fail-closed)", op)
}

func svcControl(ctx context.Context, action, name string) error {
	switch runtime.GOOS {
	case "windows":
		return runSvc(ctx, "sc", action, name)
	default:
		// systemd hosts; action map: stop→stop, start→start, recycle→restart.
		unit := action
		if action == "recycle" {
			unit = "restart"
		}
		return runSvc(ctx, "systemctl", unit, name)
	}
}

func intParam(m map[string]any, key string) (int, bool) {
	if m == nil {
		return 0, false
	}
	switch v := m[key].(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	}
	return 0, false
}
