package packmanifest

import (
	"encoding/json"
	"os"
	"testing"
)

// FuzzParseBundle drives the ZIP bundle decoder with valid, malformed, and
// adversarial archives. It must never panic, and a nil error must always mean a
// fully validated bundle whose referenced modules are present.
func FuzzParseBundle(f *testing.F) {
	f.Add(validBundle(f))
	f.Add([]byte{})
	f.Add([]byte("not a zip"))
	f.Add([]byte{0x50, 0x4b, 0x03, 0x04})
	f.Add(writeZip(f, []zipEntry{
		{name: ManifestPath, data: []byte(`{"apiVersion":"relando.ext/v1","id":"ext.a.pack","rev":1}`)},
		{name: "../evil.wasm", data: minimalWasm()},
	}))
	f.Add(writeZip(f, []zipEntry{
		{name: ManifestPath, data: []byte(`{"apiVersion":"relando.ext/v1","id":"ext.a.pack","rev":1}`)},
		{name: "handlers/link.wasm", data: []byte("target"), mode: os.ModeSymlink | 0o777},
	}))
	f.Add(writeZip(f, []zipEntry{
		{name: "handlers/h.wasm", data: minimalWasm()},
	}))
	f.Add(writeZip(f, []zipEntry{
		{name: ManifestPath, data: []byte(`{"apiVersion":"relando.ext/v1","id":"ext.a.pack","rev":1}`)},
		{name: ManifestPath, data: []byte(`{"apiVersion":"relando.ext/v1","id":"ext.a.pack","rev":1}`)},
	}))
	f.Add(writeRawZip(f, []rawZipEntry{
		rawManifestEntry(f),
		{name: "bomb.bin", data: []byte("tiny"), declaredSize: MaxBundleBytes + 1},
	}))

	f.Fuzz(func(t *testing.T, data []byte) {
		bundle, err := ParseBundle(data, "", 0)
		if err != nil {
			return
		}
		if bundle == nil {
			t.Fatal("ParseBundle returned a nil bundle and nil error")
		}
		if bundle.Files == nil {
			t.Fatal("ParseBundle returned a bundle without files")
		}
		if bundle.Hash == "" {
			t.Fatal("ParseBundle returned a bundle without a content hash")
		}
		if bundle.Manifest.APIVersion != APIVersion {
			t.Fatalf("usable bundle has apiVersion %q, want %q", bundle.Manifest.APIVersion, APIVersion)
		}
		if _, ok := bundle.Files[ManifestPath]; !ok {
			t.Fatalf("usable bundle is missing %s", ManifestPath)
		}
		for _, module := range referencedModules(&bundle.Manifest) {
			if _, ok := bundle.Files[module]; !ok {
				t.Fatalf("usable bundle is missing referenced module %q", module)
			}
		}
	})
}

// FuzzDecodeManifest drives the strict manifest JSON decoder. Unknown fields and
// trailing content must be rejected; arbitrary bytes must never panic.
func FuzzDecodeManifest(f *testing.F) {
	valid, err := json.Marshal(validManifest())
	if err != nil {
		f.Fatalf("marshal valid manifest: %v", err)
	}
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte(`{`))
	f.Add([]byte(`{"apiVersion":"relando.ext/v1","id":"ext.a.pack","rev":1,"bogus":true}`))
	f.Add([]byte(`{"apiVersion":"relando.ext/v1","id":"ext.a.pack","rev":1}{}`))
	f.Add([]byte("\x00\xff\xfe"))

	f.Fuzz(func(t *testing.T, data []byte) {
		manifest, err := DecodeManifest(data)
		if err != nil {
			return
		}
		if manifest == nil {
			t.Fatal("DecodeManifest returned a nil manifest and nil error")
		}
	})
}
