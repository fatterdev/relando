# Security

Relando is self-hosted. The security model assumes the operator controls the
Server, the artifact store, the network, and the hosts; it protects the
boundaries between those and the assets that cross them.

## Trust layers

| Layer | Mechanism | Verified by |
|---|---|---|
| Windows binaries | SHA-256 checksum, GitHub artifact attestation, cosign blob bundle; Agent self-update Ed25519 signature for `relando-agent.exe`; Authenticode when a code-signing provider is configured (`signing: none` is the v1 default, recorded as `NotSigned`) | `sha256sum`/`Get-FileHash`, `gh attestation verify`, `cosign verify-blob`, `selfupdate-sign -verify`; `signtool` when signed |
| Release blobs | SHA-256 (`SHA256SUMS`), GitHub artifact attestation, Sigstore cosign keyless blob bundle | `sha256sum -c`, `gh attestation verify`, `cosign verify-blob` |
| Container images | Sigstore cosign keyless signature (GitHub OIDC), SBOM and provenance attestations, digest-pinned deployment | `cosign verify`, `cosign verify-attestation` |
| Artifacts | SHA-256 content address; bytes never change for a revision (P4) | Engine + Agent |
| Extension packs | Ed25519 detached signature over the canonical bundle hash | Engine at publish, Agent at execution, `relando-agent pack verify` |
| Vocabulary documents | Ed25519 signature over the canonical document digest | Agent before use |
| Self-update payload | Ed25519 signature over the staged binary hash | Agent before stopping the service |
| Operator actions | OIDC session or lab key, role matrix, audit | Engine |
| Agent identity | Per-host machine key bound to the host | Engine |

v1 Windows PEs ship unsigned by default (`signing: none`); the release manifest
records `signed: false` and `authenticode: NotSigned`. They are covered by
SHA-256, the Ed25519 self-update signature, GitHub artifact attestations, and
cosign blob bundles. Sigstore, Ed25519, and attestations do not remove Windows
SmartScreen or antivirus warnings. Authenticode is an OS-level publisher
identity when configured; the Ed25519 layers are Relando's own supply-chain
trust. They are independent: an Authenticode-signed Agent still verifies pack
and self-update signatures. See [verify.md](verify.md) for verification
commands and the `trust/` public-key owner action.

## Signature domains

The Ed25519 trust store is a JSON map of key id → base64 public key, supplied by
`ENGINE_PACK_TRUST` (publish) and `AGENT_PACK_TRUST` (host). Each asset type has
its own domain-separated message:

```text
relando.ext/v1\n<packId>@<rev>\n<contentHash>\n
relando.vocabulary/v1\n<digest>\n
relando.agent/v1\n<contentHash>\n
```

When trust is configured, a missing, invalid, or legacy-format downgrade fails
closed. When `AGENT_PACK_TRUST` is unset, the Agent keeps legacy behavior with a
one-time warning; production deployments should set it.

## Artifact delivery

- Artifacts are content-addressed and immutable.
- `GET /api/rm/v1/artifacts/{contentHash}` (and `/blob`) streams bytes through
  the Engine by default.
- With `ENGINE_ARTIFACT_PRESIGN_REDIRECT=true` (or `?presign=true`) the Engine
  issues a short-lived SigV4 presigned S3 GET redirect instead.
- The Agent strips `Authorization` on cross-origin redirects, so the Engine
  credential is never sent to the object store.

## Agent capabilities

Pack handlers are opt-in (`AGENT_PACK_HANDLERS=1`) and **default deny**:

- `AGENT_HANDLER_PROFILE` grants capabilities per pack: `grant`, `fsRoots`,
  `tools`, `secrets`, `stores`, `net.http`, `net.tcp`. An unlisted pack is
  denied.
- `fs_read` is low risk. `store_read`/`os_read` are medium and host-only.
  `tool_run`, `store_exec`, `net_http`, and `net_tcp` are high risk and stay
  disabled in production until an explicit owner sign-off for the exact
  pack/rev/host scope.
- Network grants must pair the profile allowlist with host/network egress
  policy; the Agent does not provide egress filtering by itself.
- Secrets resolve on the Agent only (`AGENT_SECRETS`, `secretRef`). Secret
  values are never sent to the Engine.

## Handler isolation

With `AGENT_HANDLER_ISOLATION=subprocess|auto`, high-risk and unsigned packs run
in a short-lived child process (`relando-handler-host`) over framed stdio IPC.
The capability broker, secrets, and policy stay in the parent, and the parent
re-applies caps and redaction. The default `inprocess` mode is intended for
signed low/medium-risk lab use; `AGENT_REQUIRE_HANDLER_ISOLATION=1` refuses
startup when isolation is unavailable.

| Platform | Boundary |
|---|---|
| Windows | AppContainer profile (no capabilities), low-label pipes, SHA-256-verified child copy, job object (`ActiveProcessLimit=1`, kill-on-close, memory cap) |
| Linux | User/mount/net namespaces, minimal chroot, seccomp TSYNC denylist, process group + `Pdeathsig`, cgroup v2 `memory.max`/`pids.max`/`cpu.max`, `RLIMIT_CPU`/`RLIMIT_NOFILE` |

In child mode, high-risk/unsigned invocations **fail closed** when the sandbox
is unavailable.
The restricted-token (Windows) and `cgroup_only`/`process_group` (Linux)
fallbacks are containment, not privilege separation, and apply only to signed
low/medium-risk invocations under `AGENT_HANDLER_SANDBOX=auto`.

Guest logs travel as protocol frames, never raw stderr, so the parent redacts
before any host surface.

## Identity and authorization

- **Agents** authenticate with per-host machine keys (`rmk_…`) bound to the
  host id; keys can be rotated and revoked. Rotation is supported by
  `AGENT_KEY_FILE` + `AGENT_KEY_ROTATE_DAYS`.
- **Operators** authenticate through OIDC (authorization code + PKCE, HttpOnly
  session cookie, CSRF double-submit) or the lab key. OIDC roles come from
  verified ID-token claims; `X-Relando-Lab-Role` narrows lab-key roles only.
- **Roles** are `fleet`, `publish`, `ops`, `admin`; `admin` implies all.
  Operator control actions (confirmations, transitions, host keys, OpsJobs)
  require `ops` (or `admin`); publishing requires `publish`; revision
  activation requires `admin`.
- **Audit** records the server-derived actor, action, subject, and outcome.
  A request-body actor is never trusted.

## Fail-closed behavior

Explicit errors, never optimistic defaults:

- unknown predicate dimensions and malformed predicate trees;
- unsupported probe kinds and capabilities;
- unknown or unadmitted parameter contracts;
- revoked or unadmitted providers;
- unsigned/untrusted packs when trust is configured;
- plan divergence between Engine and Agent (P13);
- a gated plan without a matching `planDigest` confirmation (P14);
- an unavailable sandbox for a high-risk invocation.

## Operational responsibilities

- Protect Engine API keys, per-host keys, `AGENT_PACK_TRUST`,
  `ENGINE_PACK_TRUST`, `ENGINE_VOCABULARY_SIGNING_KEY`, and the artifact store.
- Terminate TLS in front of the Portal and Engine; set
  `ENGINE_SESSION_COOKIE_SECURE=true`.
- Keep the control-plane database and object store on trusted infrastructure.
- Review high-risk pack grants and complete the owner sign-off before enabling
  them.
- Monitor Engine `/metrics`, the audit trail, and host history.
- Run a secret scan before publishing any repository snapshot.

## Reporting

Do not open a public issue for a vulnerability. Use the repository's private
vulnerability reporting; see [SECURITY.md](../../SECURITY.md).
