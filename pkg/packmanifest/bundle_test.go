package packmanifest

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestParseBundleValid(t *testing.T) {
	data := validBundle(t)
	b, err := ParseBundle(data, "ext.acme.dbmodel", 3)
	if err != nil {
		t.Fatalf("ParseBundle(valid) = %v", err)
	}
	if b.Hash != sha256HexTest(data) {
		t.Errorf("Hash = %q, want %q", b.Hash, sha256HexTest(data))
	}
	if b.Manifest.GuestABI != 1 || b.Manifest.MinAgentAPI != 1 {
		t.Errorf("manifest defaults = guestAbi %d minAgentApi %d, want 1/1", b.Manifest.GuestABI, b.Manifest.MinAgentAPI)
	}
	for _, path := range []string{ManifestPath, "handlers/shared.wasm", "engines/engine.json"} {
		if _, ok := b.Files[path]; !ok {
			t.Errorf("Files missing %q", path)
		}
	}
	if _, ok := b.Files["README.md"]; ok {
		t.Error("Files includes unreferenced README.md")
	}

	module, err := b.Module("handlers/shared.wasm")
	if err != nil {
		t.Fatalf("Module(shared) = %v", err)
	}
	if !bytes.Equal(module, minimalWasm()) {
		t.Error("Module(shared) bytes differ from bundle entry")
	}
	module[0] = 0xff
	again, err := b.Module("handlers/shared.wasm")
	if err != nil {
		t.Fatalf("Module(shared) second = %v", err)
	}
	if again[0] != 0x00 {
		t.Error("Module returned shared storage instead of a copy")
	}
	if _, err := b.Module("handlers/missing.wasm"); err == nil {
		t.Error("Module(missing) = nil error, want fail-closed")
	}

	if _, err := ParseBundle(data, "", 0); err != nil {
		t.Fatalf("ParseBundle(unpinned) = %v", err)
	}
}

func TestParseBundleRejects(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func([]zipEntry) []zipEntry
		wantID  string
		wantRev int
		want    string
	}{
		{
			name: "missing manifest",
			mutate: func(entries []zipEntry) []zipEntry {
				return filterEntries(entries, func(e zipEntry) bool { return e.name != ManifestPath })
			},
			want: "missing " + ManifestPath,
		},
		{
			name: "invalid manifest json",
			mutate: func(entries []zipEntry) []zipEntry {
				return replaceEntry(entries, ManifestPath, []byte(`{`))
			},
			want: "pack manifest",
		},
		{
			name: "unknown manifest field",
			mutate: func(entries []zipEntry) []zipEntry {
				raw := []byte(`{"apiVersion":"relando.ext/v1","id":"ext.acme.dbmodel","rev":3,"bogus":true}`)
				return replaceEntry(entries, ManifestPath, raw)
			},
			want: "unknown field",
		},
		{
			name:   "registry id mismatch",
			mutate: func(entries []zipEntry) []zipEntry { return entries },
			wantID: "ext.other.pack",
			want:   "does not match registry id",
		},
		{
			name:    "registry rev mismatch",
			mutate:  func(entries []zipEntry) []zipEntry { return entries },
			wantRev: 4,
			want:    "does not match registry rev",
		},
		{
			name: "missing referenced module",
			mutate: func(entries []zipEntry) []zipEntry {
				return filterEntries(entries, func(e zipEntry) bool { return e.name != "handlers/shared.wasm" })
			},
			want: "referenced module",
		},
		{
			name: "wasm too short",
			mutate: func(entries []zipEntry) []zipEntry {
				return replaceEntry(entries, "handlers/shared.wasm", []byte("\x00asm\x01\x00\x00\x00"))
			},
			want: "minimum 16",
		},
		{
			name: "wasm bad magic",
			mutate: func(entries []zipEntry) []zipEntry {
				bad := append([]byte("XXXX"), make([]byte, 12)...)
				return replaceEntry(entries, "handlers/shared.wasm", bad)
			},
			want: "missing wasm magic",
		},
		{
			name: "wasm oversize",
			mutate: func(entries []zipEntry) []zipEntry {
				big := make([]byte, MaxModuleBytes+1)
				copy(big, "\x00asm")
				return replaceEntry(entries, "handlers/shared.wasm", big)
			},
			want: "exceeds cap",
		},
		{
			name: "manifest oversize",
			mutate: func(entries []zipEntry) []zipEntry {
				return replaceEntry(entries, ManifestPath, make([]byte, MaxManifestBytes+1))
			},
			want: "manifest declared size",
		},
		{
			name: "path traversal",
			mutate: func(entries []zipEntry) []zipEntry {
				return append(entries, zipEntry{name: "../evil.wasm", data: minimalWasm()})
			},
			want: "escapes the bundle root",
		},
		{
			name: "absolute path",
			mutate: func(entries []zipEntry) []zipEntry {
				return append(entries, zipEntry{name: "/evil.wasm", data: minimalWasm()})
			},
			want: "must be relative",
		},
		{
			name: "backslash path",
			mutate: func(entries []zipEntry) []zipEntry {
				return append(entries, zipEntry{name: `dir\evil.wasm`, data: minimalWasm()})
			},
			want: "must use '/' separators",
		},
		{
			name: "symlink entry",
			mutate: func(entries []zipEntry) []zipEntry {
				return append(entries, zipEntry{name: "handlers/link.wasm", data: []byte("target"), mode: os.ModeSymlink | 0o777})
			},
			want: "symlink not permitted",
		},
		{
			name: "duplicate entry",
			mutate: func(entries []zipEntry) []zipEntry {
				return append(entries, zipEntry{name: "README.md", data: []byte("duplicate")})
			},
			want: "duplicate entry",
		},
		{
			name: "too many entries",
			mutate: func(entries []zipEntry) []zipEntry {
				for i := 0; i < 125; i++ {
					entries = append(entries, zipEntry{name: "extra/" + strings.Repeat("x", i+1), data: []byte("x")})
				}
				return entries
			},
			want: "entries exceeds cap",
		},
		{
			name: "statement batch empty",
			mutate: func(entries []zipEntry) []zipEntry {
				return replaceEntry(entries, "engines/engine.json", []byte(`{"format":"manifest","statements":[]}`))
			},
			want: "no statements",
		},
		{
			name: "statement batch bad format",
			mutate: func(entries []zipEntry) []zipEntry {
				return replaceEntry(entries, "engines/engine.json", []byte(`{"format":"other","statements":[{"op":"log"}]}`))
			},
			want: "unsupported format",
		},
		{
			name: "statement batch empty op",
			mutate: func(entries []zipEntry) []zipEntry {
				return replaceEntry(entries, "engines/engine.json", []byte(`{"statements":[{"op":""}]}`))
			},
			want: "empty op",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := tc.mutate(validBundleEntries(t))
			data := writeZip(t, entries)
			_, err := ParseBundle(data, tc.wantID, tc.wantRev)
			if err == nil {
				t.Fatalf("ParseBundle() = nil, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseBundle() = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestParseBundleRejectsBadInputs(t *testing.T) {
	if _, err := ParseBundle(nil, "", 0); err == nil || !strings.Contains(err.Error(), "empty archive") {
		t.Errorf("ParseBundle(empty) = %v, want empty archive error", err)
	}
	if _, err := ParseBundle([]byte("not a zip"), "", 0); err == nil || !strings.Contains(err.Error(), "open zip") {
		t.Errorf("ParseBundle(not zip) = %v, want open zip error", err)
	}
	oversize := make([]byte, MaxBundleBytes+1)
	if _, err := ParseBundle(oversize, "", 0); err == nil || !strings.Contains(err.Error(), "exceeds cap") {
		t.Errorf("ParseBundle(oversize) = %v, want size error", err)
	}
}

func TestParseBundleAllowsDirectoryEntries(t *testing.T) {
	entries := append(validBundleEntries(t), zipEntry{name: "handlers/", mode: os.ModeDir | 0o755})
	data := writeZip(t, entries)
	if _, err := ParseBundle(data, "", 0); err != nil {
		t.Fatalf("ParseBundle(directory entry) = %v", err)
	}
}

// TestParseBundleRejectsDeclaredSizeBombs covers zip bombs: entries whose
// declared uncompressed size is huge while the compressed payload is tiny. The
// parser must reject on the declared sizes during directory validation, before
// opening or decompressing any entry.
func TestParseBundleRejectsDeclaredSizeBombs(t *testing.T) {
	// A stream that is not valid deflate: if ParseBundle ever opens the entry,
	// the error would be a decompression error instead of the declared-size
	// rejection this test asserts.
	notDeflate := []byte{0xff, 0xff, 0xff, 0xff}

	cases := []struct {
		name string
		zip  func(testing.TB) []byte
		want string
	}{
		{
			name: "per-entry cap",
			zip: func(t testing.TB) []byte {
				return writeRawZip(t, []rawZipEntry{
					rawManifestEntry(t),
					{name: "bomb.bin", data: []byte("tiny"), declaredSize: MaxBundleBytes + 1, compressed: notDeflate},
				})
			},
			want: "declared size",
		},
		{
			name: "total declared cap",
			zip: func(t testing.TB) []byte {
				return writeRawZip(t, []rawZipEntry{
					rawManifestEntry(t),
					{name: "bomb-a.bin", data: []byte("tiny"), declaredSize: MaxBundleBytes/2 + 1, compressed: notDeflate},
					{name: "bomb-b.bin", data: []byte("tiny"), declaredSize: MaxBundleBytes/2 + 1, compressed: notDeflate},
				})
			},
			want: "declared uncompressed total exceeds",
		},
		{
			name: "manifest cap",
			zip: func(t testing.TB) []byte {
				entry := rawManifestEntry(t)
				entry.declaredSize = MaxManifestBytes + 1
				entry.compressed = notDeflate
				return writeRawZip(t, []rawZipEntry{entry})
			},
			want: "manifest declared size",
		},
		{
			name: "referenced module cap",
			zip: func(t testing.TB) []byte {
				return writeRawZip(t, []rawZipEntry{
					rawManifestEntry(t),
					{name: "handlers/shared.wasm", data: minimalWasm(), declaredSize: MaxModuleBytes + 1, compressed: notDeflate},
					{name: "engines/engine.json", data: []byte(`{"format":"manifest","statements":[{"op":"log"}]}`), declaredSize: 52},
				})
			},
			want: "declared size",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.zip(t)
			// The crafted archive stays tiny: it declares gigabytes while
			// carrying only a few compressed bytes.
			if len(data) > 64<<10 {
				t.Fatalf("crafted zip is %d bytes, want a tiny bomb", len(data))
			}
			_, err := ParseBundle(data, "", 0)
			if err == nil {
				t.Fatalf("ParseBundle() = nil, want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseBundle() = %q, want substring %q", err.Error(), tc.want)
			}
			if strings.Contains(err.Error(), "flate") || strings.Contains(err.Error(), "corrupt") {
				t.Fatalf("ParseBundle() = %q, rejected only after decompression", err.Error())
			}
		})
	}
}

func filterEntries(entries []zipEntry, keep func(zipEntry) bool) []zipEntry {
	out := make([]zipEntry, 0, len(entries))
	for _, entry := range entries {
		if keep(entry) {
			out = append(out, entry)
		}
	}
	return out
}

func replaceEntry(entries []zipEntry, name string, data []byte) []zipEntry {
	out := make([]zipEntry, 0, len(entries))
	for _, entry := range entries {
		if entry.name == name {
			entry.data = data
		}
		out = append(out, entry)
	}
	return out
}
