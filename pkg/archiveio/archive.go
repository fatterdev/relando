// Package archiveio provides guarded archive extraction for apply paths:
// traversal-safe paths, entry-count, per-entry and total uncompressed size
// limits (zip-bomb protection). Both catalog apply (extract_archive op) and
// the OpsJob archive escape hatch share it.
package archiveio

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Limits bound extraction. Zero values fall back to the defaults.
type Limits struct {
	MaxFiles      int   // max entries (default 10000)
	MaxTotalBytes int64 // max uncompressed total (default 512 MiB)
	MaxEntryBytes int64 // max uncompressed per entry (default 64 MiB)
}

const (
	defaultMaxFiles      = 10000
	defaultMaxTotalBytes = 512 << 20
	defaultMaxEntryBytes = 64 << 20
)

func (l Limits) files() int {
	if l.MaxFiles > 0 {
		return l.MaxFiles
	}
	return defaultMaxFiles
}

func (l Limits) total() int64 {
	if l.MaxTotalBytes > 0 {
		return l.MaxTotalBytes
	}
	return defaultMaxTotalBytes
}

func (l Limits) entry() int64 {
	if l.MaxEntryBytes > 0 {
		return l.MaxEntryBytes
	}
	return defaultMaxEntryBytes
}

// ExtractZipSafe extracts zipPath into destRoot, refusing path escapes,
// absolute entry names, symlinks, and archives exceeding the limits based on
// both declared header metadata and actual decompressed byte counts (fail-closed).
func ExtractZipSafe(zipPath, destRoot string, lim Limits) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()
	if len(zr.File) > lim.files() {
		return fmt.Errorf("zip has %d entries, limit %d (fail-closed)", len(zr.File), lim.files())
	}
	maxTotal := uint64(lim.total())
	maxEntry := uint64(lim.entry())
	var declaredTotal uint64
	for _, f := range zr.File {
		if f.UncompressedSize64 > maxEntry {
			return fmt.Errorf("zip entry %q exceeds per-entry limit %d (fail-closed)", f.Name, lim.entry())
		}
		if maxTotal-declaredTotal < f.UncompressedSize64 {
			return fmt.Errorf("zip uncompressed total exceeds %d bytes (fail-closed)", lim.total())
		}
		declaredTotal += f.UncompressedSize64
	}
	destRoot = filepath.Clean(destRoot)
	var actualTotal int64
	for _, f := range zr.File {
		raw := f.Name
		clean := filepath.Clean(raw)
		// Entry names must be relative, portable, slash-separated paths.
		if strings.Contains(raw, "\\") || (len(clean) >= 2 && clean[1] == ':') {
			return fmt.Errorf("zip entry non-portable path: %q (fail-closed)", raw)
		}
		if strings.HasPrefix(raw, "/") || filepath.IsAbs(clean) {
			return fmt.Errorf("zip entry absolute path: %q (fail-closed)", raw)
		}
		if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("zip entry path escape: %q (fail-closed)", raw)
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("zip entry symlink not permitted: %q (fail-closed)", raw)
		}
		target := filepath.Join(destRoot, clean)
		rel, err := filepath.Rel(destRoot, target)
		if err != nil || strings.HasPrefix(rel, "..") {
			return fmt.Errorf("zip entry escapes root: %q (fail-closed)", raw)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		remaining := lim.total() - actualTotal
		perFileMax := lim.entry()
		if remaining < perFileMax {
			perFileMax = remaining
		}
		n, err := writeZipFile(f, target, perFileMax, lim.entry())
		if err != nil {
			return err
		}
		actualTotal += n
	}
	return nil
}

func writeZipFile(f *zip.File, target string, maxAllowed int64, maxEntry int64) (int64, error) {
	rc, err := f.Open()
	if err != nil {
		return 0, err
	}
	defer rc.Close()
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode()&^0o111|0o644)
	if err != nil {
		return 0, err
	}
	written, copyErr := io.Copy(out, io.LimitReader(rc, maxAllowed+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(target)
		return written, copyErr
	}
	if written > maxAllowed {
		_ = os.Remove(target)
		if maxAllowed < maxEntry {
			return written, fmt.Errorf("zip uncompressed total exceeds limit while extracting %q (fail-closed)", f.Name)
		}
		return written, fmt.Errorf("zip entry %q exceeds per-entry limit %d (fail-closed)", f.Name, maxEntry)
	}
	if closeErr != nil {
		return written, closeErr
	}
	// Preserve execute bit when present (Unix scripts/binaries).
	if f.Mode()&0o111 != 0 {
		_ = os.Chmod(target, f.Mode()&0o755)
	}
	return written, nil
}
