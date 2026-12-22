# Relando Marketplace

Static discovery site for the Relando extension packs. The control plane (Portal
Gallery + Engine) remains the authority for pinning and enabling packs; this site
is a public catalog, not a registry.

## Source of truth

- `data/packs.json` - reviewed pack metadata (id, rev, summary, capabilities,
  risk, status). This is the only hand-edited input.
- `gen/main.go` - validates the data and renders `public/catalog.json`
  deterministically (sorted packs and capabilities, no timestamps).
- `public/` - the static site served by Cloudflare Pages at
  `marketplace.relando.fatter.dev`.

## Regenerate the catalog

From the repository root:

```sh
go run ./marketplace/gen
```

The generator fails on a missing field, an unknown risk/status, a duplicate
`(id, rev)` or an empty pack list. Commit the regenerated
`public/catalog.json` with the data change.

## Signed bundles

The reference packs are listed with status `reference` until the v1.0.0 release
produces the signed bundles. The catalog schema will add `publisher`, `keyId`,
`contentHash`, `signature`, and `verified`; the generator verifies the Ed25519
signature against the public trust store before a pack is marked `signed`.

The marketplace is an index, not a signer: a listing does not make a pack
trusted. Operators trust a publisher key explicitly in `AGENT_PACK_TRUST`;
unknown keys fail closed. The project does not Authenticode-sign third-party
packs (they are ZIP/WASM, not PE) and a listing is not an endorsement.

High-risk capabilities (`tool_run`, `store_exec`, `net_http`, `net_tcp`) remain
not production-enabled pending the owner sign-off.

## Deploy

```sh
npx wrangler pages deploy marketplace/public --project-name relando-marketplace --branch main
```
