# Code signing policy

**Project:** Relando — <https://github.com/fatterdev/relando>

Relando signs its Windows binaries with Authenticode when a code-signing
certificate is available. The release manifest (`relando-agent-release.json`)
records the Authenticode status of each published file.

The SignPath Foundation application for v1.0.0 was not approved (the project
does not yet meet the Foundation's public-visibility bar); the project may
reapply after broader adoption. Until a certificate is in place, the Windows
binaries are published unsigned with SHA-256 checksums and the Ed25519
self-update signature. Windows SmartScreen may warn about unsigned binaries;
verify the checksums and the Ed25519 signature before running them.

## Signed artifacts

| Artifact | Format | Signature |
|---|---|---|
| `relando-agent.exe` | Windows PE | Authenticode (SHA-256 + RFC 3161 timestamp) |
| `relando-handler-host.exe` | Windows PE | Authenticode (SHA-256 + RFC 3161 timestamp) |
| `relando-agent-updater.exe` | Windows PE | Authenticode (SHA-256 + RFC 3161 timestamp) |

The release manifest records whether each Windows file is signed. Unsigned
releases are still covered by the SHA-256 checksums and the Ed25519 self-update
signature.

The Linux Engine and Agent binaries are published with SHA-256 checksums; they
are not Authenticode-signed.
The Relando Ed25519 signatures for packs, vocabulary documents, and the
self-update payload are a **separate** trust layer; see
[docs/public/security.md](docs/public/security.md).

## Release process

1. A public GitHub Actions workflow builds the binaries from a tagged commit in
   this repository.
2. When an Authenticode signing provider is configured, the unsigned Windows
   artifacts are submitted to it (manual approval where the provider requires
   it).
3. The provider signs the binaries on its HSM and returns them.
4. The workflow verifies the Authenticode signature (when signed), writes the
   SHA-256 release manifest with the Authenticode status, signs the self-update
   content hash with the Relando Ed25519 key (`scripts/selfupdate-sign`), and
   publishes the artifacts on the GitHub Release.

No release is signed from a private repository or from an unverified local
build. The manifest is authoritative: a file marked `NotSigned` is covered by
the SHA-256 checksums and the Ed25519 self-update signature instead.

## Relando Ed25519 release key

Authenticode proves the publisher identity of the Windows PEs when present.
Relando also
signs the Agent self-update content hash, extension packs, and vocabulary
documents with its own Ed25519 release key, domain-separated as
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
  (and `ENGINE_PACK_TRUST` on the Server). The same trust store covers packs,
  vocabulary documents, and self-update payloads. Without a store the Agent
  refuses self-update; pack signatures are enforced whenever the store is
  configured, so production hosts always set it.
- **Lab keys** are separate and are never added to a production trust store.

Signing runs after Authenticode and after the release manifest is written, on
the exact published bytes:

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

```powershell
signtool verify /pa /all /v .\relando-agent.exe
```

The release manifest (`relando-agent-release.json`) records the SHA-256 of each
signed file and its Authenticode status. The self-update signature
(`relando-agent-<version>.sig.json`) is verified against the published trust
store:

```powershell
go run ./scripts/selfupdate-sign -verify `
  -trust .\self-update-trust.json `
  -binary .\relando-agent.exe `
  -version 1.0.0 `
  -out .\relando-agent-1.0.0.sig.json
```

The Agent performs the same check against `AGENT_PACK_TRUST` before it stops its
service; see [docs/public/release.md](docs/public/release.md).

## Privacy

The Agent communicates only with the Engine URL configured by the operator. It
does not send telemetry to Relando or to third parties. See
[PRIVACY.md](PRIVACY.md).

## Installation and removal

Relando ships binaries, not an installer. Install the Agent as a service or run
it in the foreground.

### Windows

1. Create a directory for the Agent (for example
   `C:\ProgramData\Relando`) and copy `relando-agent.exe`,
   `relando-handler-host.exe`, and `relando-agent-updater.exe` into it.
2. Configure the service environment (`ENGINE_URL`, `HOST_ID`,
   `AGENT_KEY_FILE`, and the trust/capability settings you need) as system
   environment variables or in your service wrapper. The host key file contains
   a secret: restrict its ACL.
3. Create and start the service:

```powershell
sc.exe create relando-agent binPath= "C:\ProgramData\Relando\relando-agent.exe" start= auto
sc.exe start relando-agent
```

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
