package capability

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/fatterdev/relando/pkg/packmanifest"
)

// FSRead reads root/rel through the fs_read capability policy: the host must
// grant fs_read, the root must be named in the profile, and the path must stay
// inside the root after symlink resolution.
func (b *Broker) FSRead(root, rel string) ([]byte, error) {
	if !b.granted(packmanifest.CapFSRead) {
		return nil, fmt.Errorf("%w: fs_read not granted to pack %q by host profile", ErrDenied, b.packID())
	}
	abs, err := b.resolveFSPath(root, rel, false)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("%w: read %q in root %q: %v", classifyFSError(err), rel, root, err)
	}
	return data, nil
}

// FSReadAbsolute reads an absolute host path through fs_read. The path must be
// inside at least one configured fs root after symlink resolution; device
// namespace paths are rejected. It returns the resolved path and bytes.
func (b *Broker) FSReadAbsolute(abs string) (string, []byte, error) {
	return b.FSReadAbsoluteLimit(abs, 0)
}

// FSReadAbsoluteLimit is FSReadAbsolute with a byte cap. A non-positive cap
// means unlimited (tests/backcompat); probes always pass a positive cap.
func (b *Broker) FSReadAbsoluteLimit(abs string, maxBytes int) (string, []byte, error) {
	if !b.granted(packmanifest.CapFSRead) {
		return "", nil, fmt.Errorf("%w: fs_read not granted to pack %q by host profile", ErrDenied, b.packID())
	}
	real, err := b.ResolveFSAbsolute(abs)
	if err != nil {
		return "", nil, err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", nil, fmt.Errorf("%w: stat %q: %v", classifyFSError(err), abs, err)
	}
	if info.IsDir() {
		return "", nil, fmt.Errorf("%w: path %q is a directory (fail-closed)", ErrDenied, abs)
	}
	if maxBytes > 0 && info.Size() > int64(maxBytes) {
		return "", nil, fmt.Errorf("%w: file %q exceeds maxBytes %d", ErrLimit, abs, maxBytes)
	}
	file, err := os.Open(real)
	if err != nil {
		return "", nil, fmt.Errorf("%w: read %q: %v", classifyFSError(err), abs, err)
	}
	defer file.Close()
	var reader io.Reader = file
	if maxBytes > 0 {
		reader = io.LimitReader(file, int64(maxBytes)+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return "", nil, fmt.Errorf("%w: read %q: %v", classifyFSError(err), abs, err)
	}
	if maxBytes > 0 && len(data) > maxBytes {
		return "", nil, fmt.Errorf("%w: file %q exceeds maxBytes %d", ErrLimit, abs, maxBytes)
	}
	return real, data, nil
}

// ResolveFSAbsolute validates an absolute host path against the configured fs
// roots and returns the symlink-resolved path. It does not read the file.
func (b *Broker) ResolveFSAbsolute(abs string) (string, error) {
	if !b.granted(packmanifest.CapFSRead) {
		return "", fmt.Errorf("%w: fs_read not granted to pack %q by host profile", ErrDenied, b.packID())
	}
	abs = strings.TrimSpace(abs)
	if abs == "" || strings.ContainsRune(abs, '\x00') {
		return "", fmt.Errorf("%w: invalid path (fail-closed)", ErrInvalid)
	}
	if strings.HasPrefix(abs, `\\?\`) || strings.HasPrefix(abs, `\\.\`) {
		return "", fmt.Errorf("%w: device path %q is not allowed (fail-closed)", ErrDenied, abs)
	}
	if !filepath.IsAbs(abs) {
		return "", fmt.Errorf("%w: path %q must be absolute (fail-closed)", ErrInvalid, abs)
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("%w: path %q", ErrNotFound, abs)
		}
		return "", fmt.Errorf("%w: resolve %q: %v", classifyFSError(err), abs, err)
	}
	roots := b.fsRoots()
	if len(roots) == 0 {
		return "", fmt.Errorf("%w: no fs roots configured for pack %q", ErrDenied, b.packID())
	}
	for _, root := range roots {
		rootAbs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		rootReal, err := filepath.EvalSymlinks(rootAbs)
		if err != nil {
			continue
		}
		if withinRoot(rootReal, real) {
			return real, nil
		}
	}
	return "", fmt.Errorf("%w: path %q is outside every configured fs root (fail-closed)", ErrDenied, abs)
}

// FSWrite atomically writes data to root/rel through the fs_write_scoped
// policy: a temp file is created inside the root and renamed over the target.
func (b *Broker) FSWrite(root, rel string, data []byte) error {
	if !b.granted(packmanifest.CapFSWriteScoped) {
		return fmt.Errorf("%w: fs_write_scoped not granted to pack %q by host profile", ErrDenied, b.packID())
	}
	abs, err := b.resolveFSPath(root, rel, true)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(abs, data); err != nil {
		return fmt.Errorf("%w: write %q in root %q: %v", classifyFSError(err), rel, root, err)
	}
	return nil
}

// resolveFSPath validates a guest path against one named root and returns the
// absolute host path. It rejects absolute paths, drive letters, traversal
// segments, and symlink escapes.
func (b *Broker) resolveFSPath(root, rel string, write bool) (string, error) {
	rootDir, ok := b.fsRoots()[root]
	if !ok || strings.TrimSpace(rootDir) == "" {
		return "", fmt.Errorf("%w: fs root %q not configured for pack %q", ErrDenied, root, b.packID())
	}
	cleanRel, err := cleanRelativePath(rel)
	if err != nil {
		return "", err
	}
	rootAbs, err := filepath.Abs(rootDir)
	if err != nil {
		return "", fmt.Errorf("%w: fs root %q: %v", ErrInvalid, root, err)
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("%w: fs root %q does not exist", ErrNotFound, root)
		}
		return "", fmt.Errorf("%w: fs root %q: %v", classifyFSError(err), root, err)
	}
	abs := filepath.Join(rootAbs, cleanRel)
	if !withinRoot(rootAbs, abs) {
		return "", fmt.Errorf("%w: path %q escapes root %q", ErrDenied, rel, root)
	}

	if !write {
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			if os.IsNotExist(err) {
				return "", fmt.Errorf("%w: path %q in root %q", ErrNotFound, rel, root)
			}
			return "", fmt.Errorf("%w: path %q in root %q: %v", classifyFSError(err), rel, root, err)
		}
		if !withinRoot(rootReal, real) {
			return "", fmt.Errorf("%w: path %q escapes root %q through a symlink", ErrDenied, rel, root)
		}
		return real, nil
	}

	// Writes: validate the nearest existing ancestor (the target may not exist
	// yet) and refuse to replace a symlink target.
	ancestor := abs
	for {
		if _, statErr := os.Lstat(ancestor); statErr == nil {
			break
		} else if !os.IsNotExist(statErr) {
			return "", fmt.Errorf("%w: stat %q: %v", classifyFSError(statErr), ancestor, statErr)
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			break
		}
		ancestor = parent
	}
	ancestorReal, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		return "", fmt.Errorf("%w: resolve %q: %v", classifyFSError(err), ancestor, err)
	}
	if !withinRoot(rootReal, ancestorReal) {
		return "", fmt.Errorf("%w: path %q escapes root %q through a symlink", ErrDenied, rel, root)
	}
	if fi, err := os.Lstat(abs); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: path %q is a symlink (fail-closed)", ErrDenied, rel)
	}
	return abs, nil
}

// cleanRelativePath normalizes a guest path to a platform path and rejects
// absolute paths, drive letters, NUL, and traversal segments.
func cleanRelativePath(rel string) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("%w: empty path (fail-closed)", ErrInvalid)
	}
	if strings.ContainsRune(rel, '\x00') {
		return "", fmt.Errorf("%w: path contains NUL (fail-closed)", ErrInvalid)
	}
	// Treat both separators as path separators so `..\..` cannot slip through
	// on Windows while `/`-separated manifests keep working on every host.
	normalized := strings.ReplaceAll(rel, "\\", "/")
	if strings.HasPrefix(normalized, "/") {
		return "", fmt.Errorf("%w: path %q must be relative (fail-closed)", ErrDenied, rel)
	}
	if len(normalized) >= 2 && normalized[1] == ':' {
		return "", fmt.Errorf("%w: path %q must not carry a drive letter (fail-closed)", ErrDenied, rel)
	}
	clean := path.Clean(normalized)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: path %q escapes the root (fail-closed)", ErrDenied, rel)
	}
	for _, segment := range strings.Split(clean, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("%w: path %q contains an empty or traversal segment (fail-closed)", ErrDenied, rel)
		}
	}
	return filepath.FromSlash(clean), nil
}

// withinRoot reports whether p is root itself or a descendant of root.
func withinRoot(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if filepath.IsAbs(rel) {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func writeFileAtomic(abs string, data []byte) error {
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".relando-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o644); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, abs); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func classifyFSError(err error) error {
	switch {
	case err == nil:
		return nil
	case os.IsNotExist(err):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case os.IsPermission(err):
		return fmt.Errorf("%w: %v", ErrDenied, err)
	default:
		return fmt.Errorf("%w: %v", ErrIO, err)
	}
}
