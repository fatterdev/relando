# Relando Agent

On-host Go service: **observe → obtain and locally reconcile the plan → confirm upfront if gated (P14) → execute step by step → report**.

The Agent is the only writer of its local state and the only process that applies
changes on a host. It never applies a plan it could not reproduce locally; the
reconcile policy is in [RECONCILE.md](RECONCILE.md).

- **Local authoritative state:** SQLite beside the Agent (`AGENT_DB_PATH`) —
  dimensions journal, `journal_entries`, plan cache, confirmed `planDigest`,
  install lease, reboot checkpoint, probe observations, and verified vocabulary
  revisions.
- **Shared planner:** `pkg/matcher` builds the same ordered plan as the Engine.
- **Apply runtime:** the core engine is `exec.statement_batch`, a generic
  statement/op batch interpreter (`verify_digest`, `extract_archive`, atomic
  `patch_doc`, `service_stop`/`service_start`/`service_recycle`). Extension packs
  add ops, handlers, probes, and executor engines; they resolve lazily per step
  behind the enabled/pinned gate, so a disabled or unpinned `ext.*` asset fails
  closed without blocking unrelated core deliveries.
- **Isolation:** executor modules run in a fresh in-process WASM runtime
  (`AGENT_EXECUTOR_WASM=1`, wazero, ABI v1, `env.log`/`env.fail` allowlist,
  16 MiB memory cap per apply, bounded by `AGENT_EXECUTOR_WASM_TIMEOUT`). Pack
  handlers are opt-in (`AGENT_PACK_HANDLERS=1`), default deny, and can run in the
  subprocess handler host (`relando-handler-host`).
- **OpsJobs:** operator-dispatched work runs with a sanitized child environment
  and bounded evidence upload. Dispatch prefers an executor/pack apply;
  archive+entrypoint is an escape hatch. There is no arbitrary shell channel.

## Quick run

```powershell
$env:ENGINE_URL = "http://127.0.0.1:8080"
$env:ENGINE_API_KEY = "dev-key"
$env:HOST_ID = "lab-host-1"
$env:AGENT_DB_PATH = "agent.db"
$env:AGENT_DIMS = '{"sql.shared":51}'
$env:AGENT_ONCE = "true"
$env:AGENT_EXECUTOR_WASM = "1"
go run ./agent/cmd/agent
```

`AGENT_ONCE=true` runs one tick and exits; set it to `false` for the continuous
loop. The full Server + Agent setup from source is in the
[quick start](../docs/public/quickstart.md).

## Host credentials

Prefer a per-host machine key over the shared lab key. Issue one from the Portal
(Settings → Agent host keys, `ops` role) or the Engine API, then store it on the
host:

```json
{
  "keyId": "<key-id>",
  "token": "<machine-key-token>",
  "hostId": "lab-host-1",
  "createdAt": "2026-11-08T12:00:00Z"
}
```

```powershell
$env:AGENT_KEY_FILE = "C:\ProgramData\Relando\agent.key"
$env:AGENT_KEY_ROTATE_DAYS = "30"   # optional self-rotation
```

- `AGENT_KEY` (inline) takes precedence over the file; the shared
  `ENGINE_API_KEY` is the fallback when neither is set.
- Rotation uses the Engine grace window; the new token is written atomically and
  the old key keeps working until it retires.
- The file contains a secret: restrict its ACL and never commit it.
- `AGENT_AUTO_CONFIRM` remains a lab shared-key convenience. With per-host keys
  or OIDC, plan confirmation is an operator action (`ops` role, P14); the Agent
  leaves the plan in `pending-confirm` until confirmed.

## Health and observability

- `AGENT_HEALTH=0` disables the heartbeat and step-progress control path
  (kill-switch); progress reporting never blocks execution.
- `AGENT_METRICS_FILE` writes a JSON metrics snapshot for local collection.
- `SIGINT`/`SIGTERM` stop the Agent after the current tick; the SQLite journal,
  plan cache, and install lease are durable, so the next start resumes from
  them (a post-reboot resume keeps P6: one install per host).

## Where to read more

- [Architecture](../docs/public/architecture.md) — plan lifecycle, digests, and
  the P1–P16 properties.
- [Operations](../docs/public/operations.md) — what Fleet and Diagnosis show for
  a host, including collection and health.
- [Security](../docs/public/security.md) — capability grants, handler isolation,
  secrets, and machine keys.
- [Release and verification](../docs/public/release.md) — signed artifacts and
  the two-phase self-update.

## Tests

```powershell
go test ./agent/...
```
