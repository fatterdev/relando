# Release and verification

## Versioning

- The first public release is **v1.0.0**.
- Public tags are annotated `vX.Y.Z` on the public `main` commit. The tag is the
  release marker; the public history is append-only.
- The private development line may keep its own bookkeeping; it never publishes
  private tags or commits.

## Release assets

| Asset | Platform | Integrity and signatures |
|---|---|---|
| `engine-linux-amd64` | Linux amd64 | SHA-256 (`SHA256SUMS`), GitHub artifact attestation, cosign bundle |
| `agent-linux-amd64` | Linux amd64 | SHA-256 (`SHA256SUMS`), GitHub artifact attestation, cosign bundle |
| `SHA256SUMS-linux.txt` | Linux checksum list | SHA-256 list; also covered by `SHA256SUMS`, attestation, cosign bundle |
| `relando-agent-windows-amd64-<version>.zip` | Windows amd64 bundle | ZIP with the three PEs, manifest, and self-update signature; SHA-256, attestation, cosign bundle; PEs unsigned by default (`signing: none`) |
| `relando-agent.exe` | Windows amd64 PE | SHA-256; Authenticode when configured, `NotSigned` by default; Ed25519 via `relando-agent-<version>.sig.json`; attestation, cosign bundle |
| `relando-handler-host.exe` | Windows amd64 PE | SHA-256; Authenticode when configured, `NotSigned` by default; attestation, cosign bundle |
| `relando-agent-updater.exe` | Windows amd64 PE | SHA-256; Authenticode when configured, `NotSigned` by default; attestation, cosign bundle |
| `relando-agent-release.json` | Windows release manifest | SHA-256, size, VERSIONINFO, and per-file Authenticode status; attestation, cosign bundle |
| `relando-agent-<version>.sig.json` | Self-update signature | Ed25519 (`relando.agent/v1`) over the `relando-agent.exe` content hash; attestation, cosign bundle |
| `SHA256SUMS` | Unified checksum manifest | SHA-256 for the release files; cosign bundle `SHA256SUMS.bundle`, attestation |
| `<asset>.bundle` | Sigstore cosign bundle | Keyless signature for the matching release blob (including `SHA256SUMS.bundle`) |
| `docker-compose.release.yml`, `container-digests.json` | Container deployment | Published on tag releases when the containers job runs; pins the Engine/Portal images by digest |

The Windows release is distributed as the ZIP bundle: extract it into one
directory so the handler host sits next to `relando-agent.exe` (the default
`AGENT_HANDLER_HOST_PATH` resolves a sibling `relando-handler-host.exe`), with
the updater used by the signed two-phase self-update. The individual Windows
PEs, manifest, and signature are also published for direct download and
verification. The winget manifest uses the ZIP with `InstallerType: zip` and
nested portable files; `winget install` places the binaries and command aliases
but does not register the Windows service (see `packaging/winget/README.md`).

Asset names are produced by the release workflow; the manifest and the
self-update signature always refer to the exact published bytes.

## Release pipeline

The public repository is the canonical build and signing source. A release is
created from a `v*` tag on public `main`, or by a manual `workflow_dispatch`
(dry run by default; a branch dispatch cannot publish):

1. **Resolve mode.** The workflow resolves the version and the Windows signing
   mode (`signing`: `none`, `signpath`, `azure`, or `certum`; default `none`;
   tag pushes use the `RELEASE_SIGNING_PROVIDER` repository variable with a
   `none` fallback). `azure` and `certum` are reserved for the post-v1
   Authenticode provider work and fail closed until implemented.
2. **Test and build Linux.** It runs the Go tests and builds
   `engine-linux-amd64` and `agent-linux-amd64` with `CGO_ENABLED=0`, writes
   `SHA256SUMS-linux.txt`, and uploads them.
3. **Build Windows.** It generates VERSIONINFO (`ProductName`/`ProductVersion`)
   with `go-winres` and builds `relando-agent.exe`,
   `relando-handler-host.exe`, and `relando-agent-updater.exe` unsigned from the
   public tree.
4. **Windows signing mode.** With `signing: none` (v1 default) the workflow
   stages the unsigned PEs and asserts that each one is `NotSigned`. With
   `signing: signpath` (optional, configured for a paid SignPath subscription)
   the unsigned PEs are submitted to SignPath, signed after manual approval,
   and verified with `signtool verify /pa /all /v` and the expected publisher
   subject (`SIGNPATH_EXPECTED_PUBLISHER`).
5. **Manifest.** It writes `relando-agent-release.json` over the exact published
   Windows bytes with SHA-256, size, VERSIONINFO, and Authenticode status
   (`signed: false` and `authenticode: NotSigned` in the unsigned path).
6. **Self-update signature.** It signs the Agent content hash with the Relando
   Ed25519 key (`relando.agent/v1`) and writes
   `relando-agent-<version>.sig.json`.
7. **Windows ZIP.** It creates
   `relando-agent-windows-amd64-<version>.zip` containing the three PEs, the
   release manifest, and the self-update signature.
8. **Containers (tag builds).** It builds the Engine and Portal images for
   `linux/amd64` and `linux/arm64`, pushes them to GHCR, signs the digests with
   cosign keyless, attaches SPDX SBOM attestations and buildx SBOM/SLSA
   provenance, and renders `docker-compose.release.yml` and
   `container-digests.json`. Dry runs build without pushing.
9. **Finalize.** It writes the unified `SHA256SUMS`, attests the release files
   with `actions/attest-build-provenance`, signs every release blob with
   `cosign sign-blob --bundle`, and verifies both layers before uploading the
   finalized assets.
10. **Publish.** A tag push (or a tag dispatch with `dry_run=false`) creates or
    updates the GitHub Release with the Linux binaries, Windows PEs and ZIP,
    manifest, self-update signature, `SHA256SUMS`, `.bundle` files, and (when
    the containers job ran) `docker-compose.release.yml` and
    `container-digests.json`.

No release is signed from a private repository or from an unverified local
build. The Ed25519 self-update key is stored in GitHub Secrets for the first
release; HSM/KMS custody is a later hardening step.

## Windows signing policy

- **v1 default: unsigned (`signing: none`).** The three Windows PEs are
  published unsigned; `relando-agent-release.json` records `signed: false` and
  `authenticode: NotSigned` for each file. They are covered by SHA-256
  (`SHA256SUMS`), the Ed25519 self-update signature, GitHub artifact
  attestations, and cosign blob bundles.
- **Optional: `signing: signpath`.** The existing SignPath path is available
  when a paid SignPath subscription is configured (repository secret
  `SIGNPATH_API_TOKEN`, variables `SIGNPATH_ORGANIZATION_ID`,
  `SIGNPATH_PROJECT_SLUG`, `SIGNPATH_SIGNING_POLICY_SLUG`,
  `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG`, and the required
  `SIGNPATH_EXPECTED_PUBLISHER`). Manual approval happens in SignPath and the
  workflow verifies the Authenticode signature and publisher subject.
- **Reserved: `azure` and `certum`.** The inputs exist for the post-v1
  Authenticode provider work; they fail closed until implemented.
- **No SignPath Foundation claim.** The SignPath Foundation application for
  v1.0.0 was not approved (the project does not yet meet the Foundation's
  public-visibility bar); the project may reapply after broader adoption.
  Relando does not claim SignPath Foundation signing; a paid SignPath
  subscription or another Authenticode certificate can be configured without
  changing the release model.

Sigstore, Ed25519, and GitHub attestations do not remove Windows SmartScreen or
antivirus warnings; see [verify.md](verify.md) for the verification commands.

## Container images

| Image | Platforms | Integrity |
|---|---|---|
| `ghcr.io/fatterdev/relando-engine` | `linux/amd64`, `linux/arm64` | cosign keyless signature, SBOM attestation, SLSA provenance |
| `ghcr.io/fatterdev/relando-portal` | `linux/amd64`, `linux/arm64` | cosign keyless signature, SBOM attestation, SLSA provenance |

On published tag releases the containers job builds and pushes both images, signs their
digests with Sigstore cosign keyless (GitHub OIDC), attaches an SPDX SBOM
attestation and buildx SBOM/SLSA provenance, and publishes
`container-digests.json` and `docker-compose.release.yml` (images pinned by
`@sha256:` digest). The release assets carry the immutable digests; the release
compose uses digests only and never `latest`.

```bash
IDENTITY='^https://github\.com/fatterdev/relando/\.github/workflows/release\.yml@refs/tags/v.*$'
ISSUER=https://token.actions.githubusercontent.com
cosign verify --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" \
  ghcr.io/fatterdev/relando-engine@sha256:...
cosign verify-attestation --type spdxjson --certificate-identity-regexp "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" ghcr.io/fatterdev/relando-engine@sha256:...
```

Pin the identity flags shown in [verify.md](verify.md).

The supported container deployment is `deploy/compose/docker-compose.yml` with
`.env.example` and the `quickstart.sh`/`quickstart.ps1` helpers: it requires
explicit secrets and does not ship lab defaults; OIDC is optional. Behind a TLS
terminator set `ENGINE_PUBLIC_URL` and `ENGINE_SESSION_COOKIE_SECURE=true`. The
release compose asset is the digest-pinned equivalent for reproducible
deployments.

## Marketplace site

`marketplace/` is a static catalog of the signed reference extension packs and
the release assets, published on Cloudflare Pages at `marketplace.relando.fatter.dev`. CI regenerates
`marketplace/public/catalog.json` from
`marketplace/packs/**/manifest.json` + `signature.json` with
`marketplace/gen`, fails closed on an invalid signature, schema or digest,
and deploys the site. It is discovery only: no accounts, payments or live
control-plane data; pinning stays in the Portal Gallery / Engine.

## Relando Ed25519 release key

The self-update signature is produced with Relando's own Ed25519 release key,
independent of Authenticode. The key is domain-separated per asset type
(`relando.agent/v1` for the Agent binary, `relando.ext/v1` for packs,
`relando.vocabulary/v1` for vocabulary documents), so one release key can sign
all three layers.

### Key generation and custody

Generate the key once, on an offline machine or a maintainer workstation, and
never inside CI:

```bash
go run ./scripts/selfupdate-sign -keygen -out-dir .release-keys
# .release-keys/self-update.key          base64 Ed25519 seed — secret
# .release-keys/self-update-trust.json   trust store — public
```

The tool prints the derived `keyId` (`ed25519:<sha256(public key)>`) and writes
the trust document in the `AGENT_PACK_TRUST` format. On Windows, put the output
directory in a location with a restrictive ACL: the POSIX `0600` mode is not
enforced by NTFS.

For the first public release the seed is stored as the repository secret
`SELFUPDATE_ED25519_PRIVATE_KEY`:

```bash
gh secret set SELFUPDATE_ED25519_PRIVATE_KEY --repo fatterdev/relando \
  < .release-keys/self-update.key
```

An optional repository variable `SELFUPDATE_ED25519_KEY_ID` overrides the key id
in the signed document; leave it unset to use the derived
`ed25519:<sha256(public key)>`.

Keep an offline backup of the seed (password manager or sealed medium) and
delete the working copy. The key is never committed, pasted into an issue, or
printed by the tool. Lab keys are separate and never enter a production trust
store.

**Long-term custody:** move signing to an HSM/KMS (or an air-gapped signing
machine) and keep only a reference in CI. The command line, the document
format, and the trust store stay the same, so the migration is transparent to
Agents.

### Signing a release

The workflow signs the exact published `relando-agent.exe` bytes, after the
optional Authenticode step (when a provider is configured) and after the
release manifest is written:

```bash
# CI writes the secret to a 0600 temp file and deletes it after signing.
printf '%s' "$SELFUPDATE_ED25519_PRIVATE_KEY" > "$RUNNER_TEMP/self-update.key"
chmod 600 "$RUNNER_TEMP/self-update.key"
go run ./scripts/selfupdate-sign \
  -binary dist/release/relando-agent.exe \
  -version "$VERSION" \
  -key-file "$RUNNER_TEMP/self-update.key" \
  -out "dist/relando-agent-$VERSION.sig.json"
rm -f "$RUNNER_TEMP/self-update.key"
```

Pass `-key-id "$SELFUPDATE_ED25519_KEY_ID"` when the variable is set. `-key`
accepts the base64 seed directly, but `-key-file` is preferred because it keeps
the secret out of the process argument list. `-hash <sha256>` signs a hash when
the artifact is not on the signing host. The published document is:

```json
{
  "keyId": "ed25519:…",
  "algorithm": "ed25519",
  "value": "<base64 signature>",
  "contentHash": "<lowercase sha256 of relando-agent.exe>",
  "version": "1.0.0"
}
```

`keyId`, `algorithm`, and `value` are exactly the `packsig.Signature` shape the
Agent reads; `contentHash` and `version` bind the signature to the published
bytes.

### Trust store on Agents

`AGENT_PACK_TRUST` is the host-local execution authority for packs, vocabulary
documents, and self-update payloads. It is a JSON map of key id to base64 public
key — the generated `self-update-trust.json` is already in that format:

```json
{
  "ed25519:<sha256(public key)>": "<base64 public key>"
}
```

Distribute it to every Agent host (and `ENGINE_PACK_TRUST` to the Engine) before
the first signed self-update. The public keys belong under `trust/` in the
repository (see [verify.md](verify.md)); the maintainer must publish the actual
public keys there before the first release. The Engine signs vocabulary documents with
`ENGINE_VOCABULARY_SIGNING_KEY` (the same base64 seed), and Agents verify them
against the same store. The Agent refuses self-update without a trust store
(fail closed) and keeps serving the current version. Verification is local, so a
staged self-update survives an Engine outage.

### Verification

```powershell
go run ./scripts/selfupdate-sign -verify `
  -trust .\self-update-trust.json `
  -binary .\relando-agent.exe `
  -version 1.0.0 `
  -out .\relando-agent-1.0.0.sig.json
```

The verifier checks that the document covers the given binary (or `-hash`),
that the version matches when supplied, and that `keyId` is trusted. Any
mismatch fails closed.

### Rotation and revocation

Rotation:

1. Generate a new key and add its `keyId` to every host trust store and to
   `ENGINE_PACK_TRUST`; distribute and confirm the new document.
2. Sign the next release with the new key; the published `keyId` identifies it.
3. Remove the old key from the trust stores only after every Agent carries the
   new document, then delete the old CI secret and its backup.

Revocation (a compromised or retired key):

1. Remove the `keyId` from every `AGENT_PACK_TRUST`/`ENGINE_PACK_TRUST` and
   delete the CI secret.
2. Generate and distribute a replacement key, then re-sign and republish the
   affected artifacts.

The trust store is host-local: there is no online revocation list, so a
revocation takes effect when a host receives the updated document. Rotation
therefore always distributes trust before it changes what is signed.

## Verify a download

See [verify.md](verify.md) for copy-paste verification for Linux, Windows,
containers, and extension packs. In short:

- **Linux:** `sha256sum -c SHA256SUMS`; verify a release blob with
  `cosign verify-blob` against its `.bundle` and with
  `gh attestation verify <file> --repo fatterdev/relando`.
- **Windows:** check the manifest hashes with `Get-FileHash` and verify the
  unified `SHA256SUMS`. When `relando-agent-release.json` reports `signed: true`
  (Authenticode configured), verify each PE with
  `signtool verify /pa /all /v` and check the expected publisher subject. For
  the v1 default (`signed: false`, `authenticode: NotSigned`) there is no
  Authenticode signature; rely on SHA-256, the Ed25519 self-update signature,
  the GitHub attestation, and the cosign bundle. SmartScreen and antivirus
  warnings are expected for unsigned binaries.
- **Self-update:** verify `relando-agent-<version>.sig.json` against the
  published trust store with `scripts/selfupdate-sign -verify`; see [Relando
  Ed25519 release key](#relando-ed25519-release-key) above and
  [verify.md](verify.md#5-ed25519-self-update-signature). The Agent performs
  the same check locally before it stops its service.
- **Containers:** verify the digest from `container-digests.json` or
  `docker-compose.release.yml` with `cosign verify` and
  `cosign verify-attestation --type spdxjson`.
- **Packs:** `relando-agent pack verify -bundle <zip> -signature <json>
  -trust <json>`.

## Self-update

The Agent self-update is a signed two-phase OpsJob (`exec.self_update`):

1. **Stage.** Download the artifact, verify its Ed25519 signature against
   `AGENT_PACK_TRUST` (`relando.agent/v1`), verify the staged binary hash.
2. **Stop and copy.** Stop the service, copy the new binary into place, write
   the config, start the service.
3. **Health.** Probe the Agent health endpoint. On success, commit the phase;
   on failure, roll back to the previous binary and record the result.
4. **Evidence.** The updater state file (phase, from/to version, hashes,
   result) is recorded on the OpsJob.

The service is never uninstalled. The updater requires `AGENT_SELF_UPDATE=1`
(lab gate) and a configured trust store; without them it fails closed.

## Upgrade and rollback

- **Engine/Portal.** Deploy the new containers/binaries; migrations are applied
  before the Engine starts. A database without the 015/016 migrations still
  serves the embedded catalog floor, so a rollback does not brick `/due`.
- **Agent.** Use the self-update OpsJob for a signed in-place upgrade. For a
  manual rollback, stop the service, restore the previous binary, and start it;
  the SQLite state stays authoritative.
- **Packs/vocabulary.** Pins and signed revisions are content-addressed; roll
  back by pinning/activating the previous revision. Revoked providers fail
  closed until re-admitted.

## Compatibility

- The Agent keeps the pre-v2 `agent-probe-unsupported` fence, the v2 global
  vocabulary fence, and the v3 per-parameter fence, so an older Agent is
  excluded precisely, not silently.
- Plan/lock digests are stable within a catalog revision. A change to
  `planDigest`, `supplyLockDigest`, collection/probe digests, or P14 semantics
  is a protocol change and is called out in the release notes.
- The public release notes list any digest movement and the affected versions.

## Maintainer checklist

- [ ] Private tests, vet, gofmt, Portal build, and lab test are green.
- [ ] Version bumped; `CHANGELOG.md` updated.
- [ ] Public snapshot exported through the allowlist (no private docs, no
      secrets).
- [ ] Public CI green.
- [ ] Repository configuration present: `SELFUPDATE_ED25519_PRIVATE_KEY` (and
      optional `SELFUPDATE_ED25519_KEY_ID`); `RELEASE_SIGNING_PROVIDER` unset or
      `none` for the v1 unsigned release, or `signpath` plus the SignPath
      secret/variables and expected publisher subject when Authenticode is
      configured. `azure`/`certum` remain reserved until implemented.
- [ ] Public Ed25519 keys published under `trust/` (owner action) and matching
      the offline release keys; the trust store is distributed to hosts
      (`AGENT_PACK_TRUST`/`ENGINE_PACK_TRUST`).
- [ ] GHCR package visibility is public (owner enables it once) and the
      release/container workflows can run.
- [ ] Tag `vX.Y.Z` on public `main`.
- [ ] Run a manual dispatch dry run (`signing: none` by default) and verify the
      Linux binaries, unsigned PEs with `authenticode: NotSigned`, manifest,
      Ed25519 self-update signature, Windows ZIP, `SHA256SUMS`, attestations,
      cosign bundles, and (when pushed) digest-pinned container metadata.
- [ ] With `signing: signpath` only: approve the SignPath request; verify all
      three PEs with `signtool verify /pa /all /v` and the expected publisher
      subject. With `signing: none`: confirm `signed: false` and
      `authenticode: NotSigned` in the manifest; do not describe the release as
      Authenticode-signed.
- [ ] Verify the manifest hashes, `sha256sum -c SHA256SUMS`,
      `gh attestation verify`, `cosign verify-blob`, the container
      `cosign verify`/`verify-attestation` by digest, and the self-update
      signature.
- [ ] Confirm the release `keyId` is in the distributed trust store
      (`AGENT_PACK_TRUST`/`ENGINE_PACK_TRUST`); rotate trust before signing with
      a new key.
- [ ] Generate and validate the winget manifest from the release ZIP and submit
      it to `microsoft/winget-pkgs` (external pull request; owner action).
      Scoop is optional.
- [ ] Run a self-update on a lab host and confirm `healthy`.
- [ ] Merge public `main` back into private.
