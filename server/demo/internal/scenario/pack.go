package scenario

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/fatterdev/relando/pkg/packmanifest"
)

const (
	packID  = "ext.demo.sqlserver"
	packRev = 1
)

// buildPack renders the reviewed SQL Server version probe pack. The bundle is
// deterministic (sorted entries, zip.Store, fixed timestamps) so re-uploading
// the same rev is byte-identical.
func buildPack() ([]byte, error) {
	manifest := packmanifest.Manifest{
		APIVersion:  packmanifest.APIVersionV2,
		ID:          packID,
		Rev:         packRev,
		MinAgentAPI: packmanifest.SupportedAgentAPIV2,
		Kind:        "probe",
		Capabilities: []string{
			"store_read",
		},
		Parameters: &packmanifest.Parameters{Provides: []packmanifest.ParameterContract{{
			ID:            "db.engine.version",
			SchemaVersion: 2,
			EndpointKinds: []string{"sqlserver"},
			Type:          "version",
		}}},
		Probes: []packmanifest.Probe{{
			Parameter:    "db.engine.version",
			Kind:         packmanifest.ProbeKindSQLQuery,
			EndpointKind: "sqlserver",
			Query:        "SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128))",
			Output:       &packmanifest.ProbeOutput{Column: 0, Type: "version"},
			Timeout:      "10s",
			MaxBytes:     4096,
			MaxRows:      1,
			Capabilities: []string{"store_read"},
			Placement:    "host",
		}},
	}
	doc, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	data, err := deterministicZip(map[string][]byte{
		packmanifest.ManifestPath: append(doc, '\n'),
	})
	if err != nil {
		return nil, err
	}
	if _, err := packmanifest.ParseBundle(data, packID, packRev); err != nil {
		return nil, fmt.Errorf("demo pack self-check: %w", err)
	}
	return data, nil
}

func deterministicZip(files map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sortStrings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		hdr := &zip.FileHeader{Name: name, Method: zip.Store}
		hdr.Modified = time.Unix(0, 0).UTC()
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sortStrings(in []string) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && in[j] < in[j-1]; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}
