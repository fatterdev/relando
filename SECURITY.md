# Security policy

## Supported versions

Security fixes are provided for the current public release line (`v1.x`). Older
pre-release tags are not supported; upgrade to the latest release.

## Reporting a vulnerability

**Do not open a public issue for a security vulnerability.**

Use GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Include the affected version/commit, a description, reproduction steps, and
   the potential impact.

You will receive an acknowledgement and a remediation plan. Please allow time
for a fix and a coordinated disclosure before publishing details.

## Release integrity

Official Windows binaries are Authenticode-signed only when a code-signing
provider is configured for the release (see [CODE_SIGNING.md](CODE_SIGNING.md)).
v1 releases ship the Windows PEs unsigned by default: `relando-agent-release.json`
records `signed: false` and `authenticode: NotSigned`. Every release is covered
by SHA-256 checksums (`SHA256SUMS`), GitHub artifact attestations, Sigstore
cosign bundles, and, for the Agent, a Relando Ed25519 self-update signature
verified against `AGENT_PACK_TRUST`. Container images are signed with cosign
keyless and pinned by digest.

Before installing a release, verify the checksums, attestation, and signatures;
see [docs/public/verify.md](docs/public/verify.md). For an Authenticode-signed
release (`signed: true`), verify each PE with:

```powershell
signtool verify /pa /all /v .\relando-agent.exe
```

and compare the signer subject with the publisher documented for that release.
For the v1 default (`NotSigned`), there is no Authenticode signature; rely on
the SHA-256, Ed25519, attestation, and cosign checks. Windows SmartScreen or
antivirus products may warn about unsigned binaries; do not disable security
controls to bypass the warning. Compare the file hashes with
`relando-agent-release.json` and `SHA256SUMS`.

## Security model

- **Pack trust.** Extension packs and executor assets are content-addressed.
  When `ENGINE_PACK_TRUST` / `AGENT_PACK_TRUST` is set, an Ed25519 detached
  signature over `relando.ext/v1\n<packId>@<rev>\n<contentHash>\n` is required.
  The Engine enforces trust at publish; the Agent enforces it at execution.
- **Vocabulary trust.** Signed catalog revisions use the same trust store with
  the `relando.vocabulary/v1` domain. The Agent verifies signature, digest,
  parse, and validation before use; a rejected document is rejected whole.
- **Self-update trust.** The Agent self-update uses the existing trust store
  with the `relando.agent/v1` domain and verifies the staged binary hash before
  stopping the service. Authenticode, when configured, is a separate OS-level
  layer; v1 Windows PEs are unsigned by default and covered by SHA-256, Ed25519,
  and GitHub artifact attestations.
- **Default deny.** The Agent's capability profile grants nothing by default.
  `tool_run`, `store_exec`, `net_http`, and `net_tcp` are high-risk and remain
  disabled in production until an owner sign-off for the exact pack/rev/host
  scope. The handler host applies the platform sandbox (AppContainer on
  Windows; namespaces/chroot/seccomp on Linux) and fails closed when the
  sandbox is unavailable.
- **Fail closed.** Unknown predicate dimensions, unsupported probe kinds,
  unknown contracts, unsigned/untrusted packs, and missing provider admission
  are explicit errors, never optimistic defaults.
- **Audit and identity.** Control-plane actions are authenticated (OIDC or the
  lab key), role-gated (`fleet`, `publish`, `ops`, `admin`), and audited with the
  server-derived actor. Per-host machine keys bind an Agent to its host and can
  be rotated/revoked.

## Operator responsibilities

- Protect the Engine API keys, per-host keys, `AGENT_PACK_TRUST` /
  `ENGINE_PACK_TRUST`, `ENGINE_VOCABULARY_SIGNING_KEY`, and the artifact store.
- Use TLS in front of the Portal and Engine; set
  `ENGINE_SESSION_COOKIE_SECURE=true` when terminating TLS.
- Keep the control-plane database and artifact store on trusted infrastructure.
- Review high-risk pack grants and complete the owner sign-off before enabling
  them.
- Monitor the Engine `/metrics`, audit trail, and host history.
