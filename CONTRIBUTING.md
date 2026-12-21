# Contributing to Relando

Thanks for your interest. Relando is an open-source desired-state update
protocol with a Go Server/Engine and Agent and a React Portal.

## Where contributions go

The **public repository is the contribution surface**. Fork it, create a topic
branch, and open a pull request against `main`. Pull requests are
**squash-merged** (one public commit per change). The maintainer periodically
merges the public `main` back into the private development line, so your change
is not lost and the public history stays clean.

Do not force-push `main`, rewrite public history, or open a pull request that
contains secrets, customer data, or internal infrastructure details.

## Development setup

Prerequisites:

- Go (see `go.mod` for the pinned version);
- Node.js 22 and npm for the Portal;
- PostgreSQL 16 and an S3-compatible object store (MinIO is used in CI) for the
  Engine integration tests.

Build and test:

```bash
go test ./...
go vet ./...
gofmt -l .            # must print nothing
go build ./...
```

Portal:

```bash
cd server/portal
npm ci
npm run build         # tsc --noEmit && vite build
npm run gen:api       # regenerate types from contracts/openapi-v0.yaml
git diff --exit-code src/lib/api.gen.ts
```

The CI workflow (`.github/workflows/ci.yml`) runs the same checks, plus
`govulncheck`, `golangci-lint`, the OpenAPI codegen check, and the Portal build.

## Code guidelines

- Keep the core **platform-neutral**: executor IDs, op names, and capabilities
  must not name a vendor, tool, or device. Bindings belong in params, host
  handlers, extension packs, or examples.
- Keep one execution state: `InstallJob` state + reason + progress. Do not add
  duplicate state vocabularies.
- Fail closed: unknown predicates, contracts, providers, capabilities, and
  liveness states must produce an explicit reason, never an optimistic default.
- The fleet pass, `/parameters`, and `?release=` reads never write. State
  changes belong on the per-host `/due`/report/control path.
- Do not change `planDigest`, `supplyLockDigest`, collection/probe digests, or
  P14 confirmation semantics without a design discussion.
- Add tests for behavior changes; keep `go test ./...`, `go vet ./...`, and the
  Portal build green.
- Public product docs live in `docs/public/`; internal plans and specs stay out
  of the public repository.

## Community

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By
participating, you agree to uphold it. Use the issue templates for bug reports
and feature requests.

## Security

Do not report vulnerabilities in a public issue. Use the private reporting
channel in [SECURITY.md](SECURITY.md). Do not include secrets, tokens, DSNs,
customer data, or internal URLs in a pull request.

## Code signing

Official releases follow [CODE_SIGNING.md](CODE_SIGNING.md): v1 Windows
binaries ship unsigned by default with SHA-256, Ed25519 self-update signatures,
GitHub artifact attestations, and cosign bundles; Authenticode is used when a
code-signing provider is configured. Contributions do not need a signing key;
the maintainer signs releases.

## License

Relando is licensed under the Apache License, Version 2.0. By contributing, you
agree that your contribution is licensed under the same terms. See
[LICENSE](LICENSE) and [NOTICE](NOTICE). The Relando name, logo, and wordmark
are excluded from the license grant; do not use them beyond descriptive or
attributive fair use.
