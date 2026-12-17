# DB scripts / logical schema

This folder documents the **logical** control-plane model. The contract is the
set of entities, edges, and constraints below — not any particular vendor DDL.

| Doc | Content |
|-----|---------|
| [logical-schema.md](logical-schema.md) | Entities, edges, volume tables, blob metadata |

The reference implementation ships PostgreSQL migrations under
`server/engine/migrations/` (schema `rm`, applied in lexical order, idempotent).
They map the logical names to snake_case columns; the Server DBMS stays an
operator choice as long as the logical names, keys, and constraints hold. See
[Architecture § Control-plane storage](../docs/public/architecture.md#control-plane-storage).

## Pattern

- **Blob / object store** — artifact bytes (`ContentHash` → URI). Bytes never
  live in the DBMS, and a revision's bytes never change (P4).
- **DBMS** — portable node/edge tables for catalog topology (requirements,
  replacements, release requirements) plus regular tables for hosts, jobs,
  observations, and audit.
- **Agent** — SQLite beside the Agent process, not defined here and never inside
  a customer product database (P15).

## Changing the schema

- Add numbered migrations next to the existing ones; keep them idempotent and
  forward-only, and never rewrite an applied migration.
- Keep the logical names unless a protocol change explicitly supersedes them;
  the logical schema is what other implementations may target.
- A migration that moves a digest (plan, supply lock, collection, or
  vocabulary) is a protocol change and must be called out in the release notes.
