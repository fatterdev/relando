package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/packsig"
)

// runPackVerify is the air-gapped/CLI verification entry point:
//
//	relando-agent pack verify -bundle <zip> -signature <json> -trust <json>
//
// It parses the bundle (manifest + referenced modules), verifies the Ed25519
// signature over the bundle content hash with the host-local trust store, and
// prints the verified identity. It never executes pack code.
func runPackVerify(args []string) {
	if err := verifyPack(args); err != nil {
		fmt.Fprintf(os.Stderr, "relando-agent pack verify: %v\n", err)
		os.Exit(1)
	}
}

func verifyPack(args []string) error {
	fs := flag.NewFlagSet("pack verify", flag.ContinueOnError)
	bundlePath := fs.String("bundle", "", "pack bundle ZIP")
	signaturePath := fs.String("signature", "", "signature JSON (packsig.Signature)")
	trustPath := fs.String("trust", "", "trust store JSON (key id -> base64 public key)")
	wantID := fs.String("id", "", "expected pack id (optional; defaults to the manifest id)")
	wantRev := fs.Int("rev", 0, "expected pack rev (optional; defaults to the manifest rev)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*bundlePath) == "" {
		return fmt.Errorf("-bundle is required")
	}
	if strings.TrimSpace(*signaturePath) == "" {
		return fmt.Errorf("-signature is required")
	}
	if strings.TrimSpace(*trustPath) == "" {
		return fmt.Errorf("-trust is required (fail-closed)")
	}

	bundleBytes, err := os.ReadFile(*bundlePath)
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}
	bundle, err := packmanifest.ParseBundle(bundleBytes, strings.TrimSpace(*wantID), *wantRev)
	if err != nil {
		return fmt.Errorf("parse bundle: %w", err)
	}

	signatureBytes, err := os.ReadFile(*signaturePath)
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}
	var sig packsig.Signature
	if err := json.Unmarshal(signatureBytes, &sig); err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}

	trustBytes, err := os.ReadFile(*trustPath)
	if err != nil {
		return fmt.Errorf("read trust store: %w", err)
	}
	trust, err := packsig.ParseTrust(string(trustBytes))
	if err != nil {
		return fmt.Errorf("parse trust store: %w", err)
	}
	if err := trust.Verify(bundle.Manifest.ID, bundle.Manifest.Rev, bundle.Hash, sig); err != nil {
		return fmt.Errorf("verify %s@%d: %w", bundle.Manifest.ID, bundle.Manifest.Rev, err)
	}

	fmt.Printf("pack %s@%d verified: keyId=%s contentHash=%s\n",
		bundle.Manifest.ID, bundle.Manifest.Rev, sig.KeyID, bundle.Hash)
	return nil
}
