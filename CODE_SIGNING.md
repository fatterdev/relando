# Code signing policy

**Project:** Relando — <https://github.com/fatterdev/relando>

Relando signs its Windows binaries with Authenticode only when a code-signing
provider is configured for the release. The v1 default is `signing: none`: the
three Windows PEs are published unsigned, and the release manifest
(`relando-agent-release.json`) records `signed: false` and
`authenticode: NotSigned` for each file. Unsigned releases are covered by
SHA-256 checksums, the Ed25519 self-update signature, GitHub artifact
attestations, and Sigstore cosign blob bundles.

The SignPath Foundation application for v1.0.0 was not approved (the project
does not yet meet the Foundation's public-visibility bar); the project may
reapply after broader adoption. Relando does not claim SignPath Foundation
signing. Windows SmartScreen and antivirus products may warn about unsigned
binaries; verify the checksums and signatures before running them.

## Signed artifacts

| Artifact | Format | Signature |
|---|---|---|
| `relando-agent.exe`, `relando-handler-host.exe`, `relando-agent-updater.exe` | Windows PE | SHA-256 + GitHub artifact attestation + cosign bundle; Authenticode (SHA-256 + RFC 3161 timestamp) when a provider is configured (`signing: signpath`); `NotSigned` by default in v1 (`signing: none`) |
| `relando-agent-windows-amd64-<version>.zip` | Windows ZIP bundle | SHA-256 + GitHub attestation + cosign bundle; contains the three PEs, `relando-agent-release.json`, and `relando-agent-<version>.sig.json` |
| `relando-agent-release.json` | JSON manifest | SHA-256, size, VERSIONINFO, and Authenticode status of each Windows PE |
| `relando-agent-<version>.sig.json` | JSON | Ed25519 (`relando.agent/v1`) over the `relando-agent.exe` content hash |
| `engine-linux-amd64`, `agent-linux-amd64` | Linux ELF | SHA-256 (`SHA256SUMS`) + GitHub attestation + cosign bundle |
| `ghcr.io/fatterdev/relando-engine`, `ghcr.io/fatterdev/relando-portal` | OCI images | cosign keyless signature + SBOM attestation + buildx SBOM/SLSA provenance, pinned by digest |
| Extension packs | ZIP bundle | Ed25519 (`relando.ext/v1`) |
| Vocabulary documents | JSON | Ed25519 (`relando.vocabulary/v1`) |

The release manifest is authoritative for the Windows Authenticode status: a
file marked `NotSigned` is covered by the SHA-256 checksums, the Ed25519
self-update signature, the GitHub attestation, and the cosign bundle instead.
The Relando Ed25519 signatures for packs, vocabulary documents, and the
self-update payload are a **separate** trust layer; see
[docs/public/security.md](docs/public/security.md).

## Release process

1. A public GitHub Actions workflow builds the binaries from a tagged commit in
   this repository (manual dispatch runs a dry run by default; only a tag can
   publish).
2. The workflow resolves the Windows signing mode (`signing`: `none`,
   `signpath`, `azure`, or `certum`; default `none`; tag pushes use the
   `RELEASE_SIGNING_PROVIDER` repository variable with a `none` fallback).
   `azure` and `certum` are reserved for the post-v1 provider work and fail
   closed until implemented.
3. With `signing: none`, the unsigned PEs are staged and asserted to be
   `NotSigned`; the manifest is written with `signed: false`. With
   `signing: signpath` (a configured paid SignPath subscription), the unsigned
   Windows artifacts are submitted to SignPath, signed on its HSM after manual
   approval, and verified with `signtool verify /pa /all /v` and the configured
   expected publisher subject (`SIGNPATH_EXPECTED_PUBLISHER`).
4. The workflow writes the SHA-256 release manifest with the Authenticode
   status, signs the self-update content hash with the Relando Ed25519 key
   (`scripts/selfupdate-sign`), and creates the Windows ZIP bundle
   (`relando-agent-windows-amd64-<version>.zip`) with the three PEs, manifest,
   and self-update signature.
5. A finalize job writes the unified `SHA256SUMS`, creates GitHub artifact
   attestations (`actions/attest-build-provenance`), signs every release blob
   with cosign keyless (`cosign sign-blob --bundle`), verifies both layers, and
   uploads the finalized assets.
6. Tag builds also push the multi-arch Engine and Portal images to GHCR, sign
   the digests with cosign keyless, attach SBOM/provenance attestations, and
   publish `docker-compose.release.yml` and `container-digests.json` pinned by
   digest.
7. The GitHub Release publishes the Linux binaries, Windows PEs and ZIP,
   manifest, self-update signature, `SHA256SUMS`, `.bundle` files, and container
   metadata (when the containers job ran).

No release is signed from a private repository or from an unverified local
build. The manifest is authoritative: a file marked `NotSigned` is covered by
the SHA-256 checksums and the Ed25519 self-update signature instead.

## Relando Ed25519 release key

Authenticode proves the publisher identity of the Windows PEs when present.
Relando also signs the Agent self-update content hash, extension packs, and
vocabulary documents with its own Ed25519 release key, domain-separated as
`relando.agent/v1`, `relando.ext/v1`, and `relando.vocabulary/v1`. The two
layers are independent: an Authenticode-signed Agent still verifies the Ed25519
self-update signature before it replaces itself.

- **Custody (v1):** the base64 Ed25519 seed is stored only as the
  `SELFUPDATE_ED25519_PRIVATE_KEY` GitHub Actions secret of this repository. It
  is generated offline with `scripts/selfupdate-sign -keygen`, backed up on an
  offline medium, and never committed, printed by the tool, or pasted into an
  issue. An optional `SELFUPDATE_ED25519_KEY_ID` repository variable overrides
  the derived `ed25519:<sha256(public key)>` key id.
- **Custody (long term):** HSM/KMS or an air-gapped signing machine; CI holds
  only a reference. The document format and the trust store do not change, so
  the migration is transparent to Agents.
- **Distribution:** the public half is distributed as `self-update-trust.json`
  (key id → base64 public key) and configured on hosts as `AGENT_PACK_TRUST`
  (and `ENGINE_PACK_TRUST` on the Server). One store can hold several key ids;
  the release key verifies the self-update, and a pack key is needed to verify
  packs signed by a different key. The public keys belong under `trust/` in this
  repository; the maintainer must publish the actual keys there before the first
  release (they are an owner action and are not committed yet). Without a store
  the Agent refuses self-update; pack signatures are enforced whenever the store
  is configured, so production hosts always set it.
- **Lab keys** are separate and are never added to a production trust store.

Signing runs after the Authenticode step (when present) and after the release
manifest is written, on the exact published bytes:

```bash
# CI writes the secret to a 0600 temp file and deletes it after signing.
printf '%s' "$SELFUPDATE_ED25519_PRIVATE_KEY" > "$RUNNER_TEMP/self-update.key"
chmod 600 "$RUNNER_TEMP/self-update.key"
go run ./scripts/selfupdate-sign \
  -binary dist/relando-agent.exe \
  -version "$VERSION" \
  -key-file "$RUNNER_TEMP/self-update.key" \
  -out "dist/relando-agent-$VERSION.sig.json"
rm -f "$RUNNER_TEMP/self-update.key"
```

Pass `-key-id "$SELFUPDATE_ED25519_KEY_ID"` when the variable is set. `-key`
accepts the base64 seed directly, but `-key-file` is preferred because it keeps
the secret out of the process argument list. Verification:

```bash
go run ./scripts/selfupdate-sign -verify -trust self-update-trust.json \
  -binary dist/relando-agent.exe -version "$VERSION" \
  -out "dist/relando-agent-$VERSION.sig.json"
```

**Rotation:** distribute the new key id in `AGENT_PACK_TRUST` /
`ENGINE_PACK_TRUST` first, sign the next release with the new key, then remove
the old key id and retire the old secret. **Revocation:** remove the key id from
every trust store and delete the CI secret, then distribute a replacement key
and re-sign the affected artifacts. The trust store is host-local, so
revocation takes effect when a host receives the updated document; there is no
online revocation list. The full procedure is in
[docs/public/release.md](docs/public/release.md).

## Roles

- **Author / Committer:** [@fatterdev](https://github.com/fatterdev)
- **Reviewer:** [@fatterdev](https://github.com/fatterdev)
- **Approver:** [@fatterdev](https://github.com/fatterdev)

The project is maintained by a solo maintainer for now. A second approver will
be added when the project stabilizes; until then, every signing request is
approved by the maintainer.

## Verification

Full copy-paste commands are in [docs/public/verify.md](docs/public/verify.md).
At minimum, verify the checksums, manifest, attestation, cosign bundle, and
Ed25519 self-update signature.

Linux:

```bash
sha256sum -c SHA256SUMS
gh attestation verify engine-linux-amd64 --repo fatterdev/relando
cosign verify-blob \
  --bundle engine-linux-amd64.bundle \
  --certificate-identity-regexp '^https://github\.com/fatterdev/relando/\.github/workflows/release\.yml@refs/tags/v.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  engine-linux-amd64
```

Windows (PowerShell):

```powershell
Get-Content .\SHA256SUMS | ForEach-Object {
  $hash, $name = $_ -split '\s+', 2
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $name).Hash.ToLowerInvariant()
  if ($actual -ne $hash) { throw "$name: SHA-256 mismatch" }
  Write-Host "$name OK"
}
gh attestation verify .\relando-agent-windows-amd64-1.0.0.zip --repo fatterdev/relando
Get-AuthenticodeSignature .\relando-agent.exe | Format-List Status, SignerCertificate
```

The release manifest (`relando-agent-release.json`) records the SHA-256 of each
Windows file and its Authenticode status. If it reports `signed: true` and
`authenticode: Valid`, verify each PE with `signtool verify /pa /all /v` and
check the signer subject against the expected publisher. If it reports
`signed: false` and `authenticode: NotSigned` (the v1 default), there is no
Authenticode signature to verify; the SHA-256, Ed25519, attestation, and cosign
layers are the trust path. SmartScreen and antivirus warnings are expected for
unsigned binaries.

The self-update signature (`relando-agent-<version>.sig.json`) is verified
against the published trust store:

```powershell
go run ./scripts/selfupdate-sign -verify `
  -trust .\self-update-trust.json `
  -binary .\relando-agent.exe `
  -version 1.0.0 `
  -out .\relando-agent-1.0.0.sig.json
```

The Agent performs the same check against `AGENT_PACK_TRUST` before it stops its
service; see [docs/public/release.md](docs/public/release.md). Extension packs
can be checked with the read-only helper:

```powershell
$packBundle = '.\pack.zip'
$packSignature = '.\pack.signature.json'
$trustStore = '.\self-update-trust.json'
.\relando-agent.exe pack verify -bundle $packBundle -signature $packSignature -trust $trustStore
```

Replace `pack.zip` and `pack.signature.json` with the actual pack bundle and
signature file names.

## Privacy

The Agent communicates only with the Engine URL configured by the operator. It
does not send telemetry to Relando or to third parties. See
[PRIVACY.md](PRIVACY.md).

## Installation and removal

Relando ships binaries and a Windows ZIP bundle, not an installer. Install the
Agent as a service or run it in the foreground.

### Windows

1. Download `relando-agent-windows-amd64-<version>.zip` from the GitHub Release
   and verify it; see [docs/public/verify.md](docs/public/verify.md).
2. Extract the ZIP into one directory (for example `C:\ProgramData\Relando`).
   It contains `relando-agent.exe`, `relando-handler-host.exe`,
   `relando-agent-updater.exe`, `relando-agent-release.json`, and
   `relando-agent-<version>.sig.json`. The handler host must stay beside the
   Agent; the updater is used by the signed two-phase self-update.
3. Configure the service environment (`ENGINE_URL`, `HOST_ID`,
   `AGENT_KEY_FILE`, and the trust/capability settings you need) as system
   environment variables or in your service wrapper. The host key file contains
   a secret: restrict its ACL.
4. Create and start the service:

```powershell
sc.exe create relando-agent binPath= "C:\ProgramData\Relando\relando-agent.exe" start= auto
sc.exe start relando-agent
```

The winget manifest uses the ZIP with `InstallerType: zip` and nested portable
files; `winget install` places the binaries and command aliases but does not
register the Windows service, so the service registration step above still
applies. See `packaging/winget/README.md`. Scoop is optional.

### Linux

Copy `agent-linux-amd64` into a directory, write a systemd unit that sets the
same environment, then:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now relando-agent
```

The Agent stores its authoritative state in SQLite beside the process
(`AGENT_DB_PATH`) and writes logs/evidence to operator-owned paths.

### Removal

```powershell
sc.exe stop relando-agent
sc.exe delete relando-agent
```

```bash
sudo systemctl disable --now relando-agent
```

Then remove the Agent binary, its SQLite database, the artifact/executor cache,
and the local evidence directory. The Engine and Portal are containers or
processes deployed by the operator; remove them with the operator's normal
container/process tooling. Relando does not install or uninstall the Engine on
the host.

## Changes

This policy is part of the public release and is reviewed with the repository.
Changes to the signing provider, certificate, roles, or signed artifact list are
recorded here before the next release.
