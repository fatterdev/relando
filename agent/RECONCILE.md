# Agent plan reconcile

**Desire the state.** *(Etymology: `Release: Express.Laws AND Obtain_plan`)*

The Engine and the Agent must materialize the same ordered plan for a host (P13).
The Agent verifies that before it applies anything, so a stale catalog read, a
mid-tick publish race, or a version skew cannot turn into an unintended change.

## Policy (P13 / P14)

1. **Simulate locally.** Build the ordered host plan via the shared
   `pkg/matcher.BuildPlan` using the active catalog and `due.campaignEntryIds`
   (`AGENT_CAMPAIGN_ENTRY_IDS` adds an explicit override for lab and migration
   cases).
2. **Compare with the Engine.** Fetch `GET /api/rm/v1/hosts/{id}/due` and compare
   the step sequence (`stepId@rev`), `planDigest`, and `planNeedsConfirm` with the
   local simulation.
3. **Fail closed on divergence.** If the local simulation disagrees with
   `due.plan` in any way — including the mid-tick publish race, where the Agent
   fetches the catalog before `/due` in the same tick, so even a benign-looking
   subset is a mismatch — the Agent logs the mismatch and **refuses to execute**
   until the Engine and the local simulation converge. `AGENT_ALLOW_PLAN_MISMATCH=1`
   is a lab-only escape hatch and must not be set in production.
4. **Strict P14 upfront gate.** If the plan contains at least one gated step
   (`interactive` or `unattended_after_confirm`), the entire plan blocks before
   step 0 without holding the `installing` lease (P7) until it is confirmed
   against the canonical `planDigest` (`POST /hosts/{id}/plan/confirm`,
   `POST /fleet/confirm`, or `AGENT_AUTO_CONFIRM=true` in lab automation).
   After confirmation, `unattended_after_confirm` steps run with
   `InteractiveHost=false`, while `interactive` steps run with
   `InteractiveHost=true`.

The canonical digest covers the ordered `entryId@rev` sequence and the relevant
contract digests; identical inputs produce identical digests within a catalog
revision. See
[Architecture § Plan lifecycle](../docs/public/architecture.md#plan-lifecycle)
and [§ Determinism](../docs/public/architecture.md#determinism).

## Progressive-journal bridge (P1)

During the compatibility period the Agent can merge legacy progressive-journal
values into `ObservedState` dimensions before reporting. This is a bridge, not
part of the core protocol, and is expected to retire.

- Interface: `agent/internal/bridge.ProgressiveJournalBridge` (`ReadDims`,
  optional `DualWrite`).
- `NopBridge` — no-op default.
- `EnvBridge` — reads `AGENT_BRIDGE_DIMS` as a JSON object (lab and migration
  stub).
- Collect precedence (low → high): bridge → `AGENT_OBSERVED_JSON` / `AGENT_DIMS`
  → **SQLite journal** (authoritative for applied advances and `entryApplied`
  history).

A host that still carries progressive-journal values is otherwise a normal host:
it observes, plans, confirms, and reports through the same paths.

## Observing divergence

Divergence is diagnosable without reading Agent logs in most cases:

- **Diagnosis → Plan steps** shows the Engine-side ordered plan, per-step state,
  and the `planDigest` the Engine expects.
- **Diagnosis → Health** shows the last tick, queue depth, lease holder, and the
  last error reported by the Agent.
- The Agent logs the mismatching step ids and the local digest; a mismatch never
  produces a partial apply, because nothing executes until the plans agree.

If a host sits in `pending-confirm`, that is P14 working as designed, not
divergence — confirm the digest in Fleet or Diagnosis.

## Tests

```powershell
go test ./agent/... ./pkg/matcher/...
```
