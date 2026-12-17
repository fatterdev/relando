## What this changes

Describe the change and the problem it solves.

## Invariants

- [ ] The core stays platform-neutral (no vendor/tool/device names in core IDs or ops).
- [ ] Plan/lock/collection digests and P14 semantics are unchanged, or the change is explained below.
- [ ] The fleet/`/parameters`/`?release=` read paths still do not write.
- [ ] Tests cover the behavior change; `go test ./...`, `go vet ./...`, and the Portal build pass.
- [ ] No secrets, tokens, DSNs, customer data, or internal URLs are included.

## Digest or protocol impact

If this changes `planDigest`, `supplyLockDigest`, collection/probe digests, or
confirmation semantics, describe the migration and compatibility plan.

## Verification

Commands or environments used to verify the change.
