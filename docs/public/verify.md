# Verify a Relando release

Every Relando release publishes integrity and provenance material you can check
before you run anything:

- **SHA-256 checksums:** `SHA256SUMS` (unified) and `SHA256SUMS-linux.txt`
  (Linux).
- **`relando-agent-release.json`:** per-file SHA-256, size, VERSIONINFO
  metadata, and Authenticode status of the three Windows PEs.
- **`relando-agent-<version>.sig.json`:** Ed25519 signature over the Agent
  binary content hash (`relando.agent/v1`).
- **GitHub artifact attestations:** verified with `gh attestation verify`.
- **Sigstore cosign keyless blob bundles:** `<asset>.bundle`, verified with
  `cosign verify-blob`.
- **Container images:** cosign keyless signatures with SBOM and provenance
  attestations, pinned by digest.

**v1 signing policy:** the Windows PEs are **unsigned** by default
(`signing: none`) and recorded as `authenticode: NotSigned` in
`relando-agent-release.json`. Authenticode is used only when a code-signing
provider is configured for the release. Sigstore, Ed25519, and GitHub
attestations do **not** remove Windows SmartScreen or antivirus warnings. Never
disable security controls to run a download; verify the checksums and
signatures instead.

Commands below assume you are in the directory with the downloaded assets and
use version `1.0.0` as an example. Replace it with the release version.

## 1. Checksums

### Linux/macOS

```bash
sha256sum -c SHA256SUMS
```

`SHA256SUMS` covers the published release files (Linux binaries, Windows PEs,
release manifest, self-update signature, Windows ZIP bundle, and the Linux
checksum list). Container metadata files are published on tag releases when the
containers job runs; see section 6.

To check one file, compare `sha256sum <file>` with the matching line in
`SHA256SUMS`.

### Windows (PowerShell)

```powershell
Get-Content .\SHA256SUMS | ForEach-Object {
  $hash, $name = $_ -split '\s+', 2
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $name).Hash.ToLowerInvariant()
  if ($actual -ne $hash) { throw "$name: SHA-256 mismatch" }
  Write-Host "$name OK"
}
```

Check the Windows manifest as well:

```powershell
$manifest = Get-Content .\relando-agent-release.json -Raw | ConvertFrom-Json
foreach ($file in $manifest.files) {
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.name).Hash.ToLowerInvariant()
  if ($actual -ne $file.sha256) { throw "$($file.name): SHA-256 mismatch" }
  Write-Host "$($file.name): OK (authenticode=$($file.authenticode))"
}
```

The Windows ZIP bundle (`relando-agent-windows-amd64-<version>.zip`) contains
the same three PEs, manifest, and self-update signature. Extract it and verify
the extracted files; the ZIP itself is listed in `SHA256SUMS`.

## 2. Windows Authenticode status

Read the manifest first:

```powershell
$manifest = Get-Content .\relando-agent-release.json -Raw | ConvertFrom-Json
$manifest | Select-Object product, version, signed
$manifest.files | Select-Object name, authenticode, sha256
```

Or inspect one PE directly:

```powershell
Get-AuthenticodeSignature .\relando-agent.exe | Format-List Status, StatusMessage, SignerCertificate
```

- **Signed release (`signed: true`, `authenticode: Valid`):** verify each PE
  with the Windows SDK tool:

  ```powershell
  signtool verify /pa /all /v .\relando-agent.exe
  signtool verify /pa /all /v .\relando-handler-host.exe
  signtool verify /pa /all /v .\relando-agent-updater.exe
  ```

  Confirm the signer subject matches the certificate subject documented for the
  release (the release workflow checks the configured expected publisher). Do
  not rely on a publisher name that is not present in the certificate.

- **Unsigned v1 release (`signed: false`, `authenticode: NotSigned`):** there is
  no Authenticode signature to verify; `signtool verify` is expected to fail.
  This is the default v1 policy, not a corrupted download. Rely on the SHA-256
  checks, the Ed25519 self-update signature, the GitHub attestation, and the
  cosign bundle below. Windows SmartScreen and some antivirus products may warn
  about unsigned binaries; verify the hashes and signatures, and do not disable
  Defender or SmartScreen to bypass the warning.

## 3. GitHub artifact attestations

Install the GitHub CLI (`gh`) and sign in (`gh auth login`) if needed. Run the
attestation check for each release file you downloaded:

```bash
gh attestation verify engine-linux-amd64 --repo fatterdev/relando
gh attestation verify agent-linux-amd64 --repo fatterdev/relando
gh attestation verify relando-agent-windows-amd64-1.0.0.zip --repo fatterdev/relando
gh attestation verify relando-agent.exe --repo fatterdev/relando
gh attestation verify relando-agent-release.json --repo fatterdev/relando
gh attestation verify SHA256SUMS --repo fatterdev/relando
```

Attestations are issued for the release files, not for the `.bundle` files
themselves. The release workflow verifies the attestations before publishing.
On Windows PowerShell, prefix local file names with `.\` (for example
`gh attestation verify .\relando-agent-windows-amd64-1.0.0.zip --repo fatterdev/relando`).

## 4. Sigstore cosign blob bundles

Each release blob has a matching `<asset>.bundle` (including
`SHA256SUMS.bundle`). Install cosign v3.x, then verify with the identity pinned
to the public release workflow and the GitHub OIDC issuer:

```bash
cosign verify-blob \
  --bundle engine-linux-amd64.bundle \
  --certificate-identity-regexp '^https://github\.com/fatterdev/relando/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  engine-linux-amd64
```

Other blobs use the same pattern, for example:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.bundle \
  --certificate-identity-regexp '^https://github\.com/fatterdev/relando/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS

cosign verify-blob \
  --bundle relando-agent-windows-amd64-1.0.0.zip.bundle \
  --certificate-identity-regexp '^https://github\.com/fatterdev/relando/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  relando-agent-windows-amd64-1.0.0.zip
```

Dry-run artifacts dispatched from a branch are signed from
`refs/heads/<branch>`; use
`'^https://github\.com/fatterdev/relando/\.github/workflows/release\.yml@(refs/tags/v.*|refs/heads/.*)$'`
as the identity regexp when verifying those.
The identity binds the blob to this repository's release workflow, and the
issuer binds it to GitHub Actions OIDC.

## 5. Ed25519 self-update signature

`relando-agent-<version>.sig.json` binds the release version and the SHA-256 of
`relando-agent.exe` to a trusted Ed25519 key (`relando.agent/v1`). Verify it
from a source checkout (Go required):

```bash
go run ./scripts/selfupdate-sign -verify \
  -trust ./self-update-trust.json \
  -binary ./relando-agent.exe \
  -version 1.0.0 \
  -out ./relando-agent-1.0.0.sig.json
```

```powershell
go run ./scripts/selfupdate-sign -verify `
  -trust .\self-update-trust.json `
  -binary .\relando-agent.exe `
  -version 1.0.0 `
  -out .\relando-agent-1.0.0.sig.json
```

`-trust` accepts a trust-store JSON file (or inline JSON) in the
`AGENT_PACK_TRUST` format: an object mapping key id to base64 Ed25519 public
key. Use the release trust store built from the public keys published under
`trust/` in the repository (see section 8) or the `AGENT_PACK_TRUST` configured
on your host. One JSON document may contain several key ids; for the Agent
self-update it only needs the release key, while pack verification needs the
pack key as well. The command checks that `contentHash` matches the binary, that
`version` matches, that `keyId` is trusted, and that the Ed25519 signature
verifies; any mismatch fails closed. The Agent performs the same check against
`AGENT_PACK_TRUST` before it stops its service.

With `signing: signpath` the signature covers the signed `relando-agent.exe`
bytes; in the default `signing: none` release it covers the unsigned bytes.
Verify the exact file you will install (the one inside the ZIP if you use the
bundle).

## 6. Container images

The published images are `ghcr.io/fatterdev/relando-engine` and
`ghcr.io/fatterdev/relando-portal` for `linux/amd64` and `linux/arm64`. Tag
releases publish `container-digests.json` and `docker-compose.release.yml`,
which pin the images by digest. Use the `sha256:...` digests from
`container-digests.json` (fields `engine` and `portal`) or from
`docker-compose.release.yml`:

```bash
ENGINE="ghcr.io/fatterdev/relando-engine@sha256:<engine-digest>"
PORTAL="ghcr.io/fatterdev/relando-portal@sha256:<portal-digest>"
IDENTITY='^https://github\.com/fatterdev/relando/\.github/workflows/release\.yml@refs/tags/v.*$'
ISSUER=https://token.actions.githubusercontent.com

cosign verify \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$ENGINE"
cosign verify \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$PORTAL"

cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$ENGINE"
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$PORTAL"
```

Replace `<engine-digest>` and `<portal-digest>` with the full digests from the
release assets. `cosign verify` checks the keyless signature over the image
digest; `cosign verify-attestation --type spdxjson` checks the SBOM attestation.
The build also attaches OCI SBOM and SLSA provenance (`--provenance=mode=max`).
Deploy from the digest-pinned release compose:

```bash
docker compose -f docker-compose.release.yml --env-file .env up -d
```

See [deploy/compose/README.md](../../deploy/compose/README.md).

## 7. Verify an extension pack

`relando-agent pack verify` is a read-only helper built into the Agent binary.
It parses the pack bundle, verifies the Ed25519 signature (`relando.ext/v1`)
against the trust store, prints the verified pack identity, and never executes
pack code. It does not need Engine settings, a host id, or a database.

Linux:

```bash
PACK_BUNDLE="./pack.zip"
PACK_SIGNATURE="./pack.signature.json"
TRUST_STORE="./trust-store.json"
./agent-linux-amd64 pack verify \
  -bundle "$PACK_BUNDLE" \
  -signature "$PACK_SIGNATURE" \
  -trust "$TRUST_STORE"
```

Windows:

```powershell
$packBundle = '.\pack.zip'
$packSignature = '.\pack.signature.json'
$trustStore = '.\trust-store.json'
.\relando-agent.exe pack verify -bundle $packBundle -signature $packSignature -trust $trustStore
```

Replace `pack.zip` and `pack.signature.json` with the actual pack bundle and
signature file names.

Add `-id <pack-id> -rev <rev>` to require an expected pack identity; without
them the manifest identity is used and must still match the signature. A
mismatch exits non-zero. `-trust` is required (fail-closed) and uses the same
trust-store JSON format as `AGENT_PACK_TRUST`. Success prints:

```text
pack <id>@<rev> verified: keyId=... contentHash=...
```

## 8. Trust keys (`trust/`) — owner action

Relando's Ed25519 trust store is a JSON object mapping key id to base64 public
key. One store can hold several key ids; the same store can cover extension
packs (`relando.ext/v1`), vocabulary documents (`relando.vocabulary/v1`), and
self-update signatures (`relando.agent/v1`). The Agent reads it from
`AGENT_PACK_TRUST` and the Server from `ENGINE_PACK_TRUST`. A store that only
contains the release key can verify the Agent self-update but not a pack signed
by a different pack key.

The public keys belong under `trust/` in this repository (see
[trust/README.md](../../trust/README.md)). The expected files are:

- `trust/release-ed25519.pub` — self-update / Agent release key;
- `trust/pack-ed25519.pub` — extension pack key;
- `trust/vocabulary-ed25519.pub` — vocabulary document key.

Each file is either a base64 Ed25519 public key or a JSON trust store in the
`AGENT_PACK_TRUST` format. One trust-store JSON can hold several key ids; the
Agent and the Server read the combined store from `AGENT_PACK_TRUST` /
`ENGINE_PACK_TRUST`. The commands above expect the JSON trust-store form (as
produced by `scripts/selfupdate-sign -keygen`); if a published file is a bare
base64 public key, wrap it in the trust-store object with its key id
(`ed25519:<sha256(public key)>`) or use the host's `AGENT_PACK_TRUST` JSON.
Only public keys belong in `trust/`; private seeds stay offline or in the
repository secret (`SELFUPDATE_ED25519_PRIVATE_KEY`).

**Owner action (not yet done):** the actual public keys are not committed yet.
Before the first release the maintainer must publish them under `trust/` in
this repository, matching the offline release keys and the host trust store.
Until they are published, use your own trust-store path in the commands above;
never trust a key copied from an issue, chat, or an unverified mirror.
Production hosts should always set `AGENT_PACK_TRUST` (and the Server
`ENGINE_PACK_TRUST`); without a trust store the Agent refuses self-update and
pack trust is not enforced.
