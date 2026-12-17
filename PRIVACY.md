# Privacy policy

Relando is self-hosted: the Server (Engine + Portal) and the Agent communicate
with each other on infrastructure controlled by the operator. The Relando
project does not operate a telemetry service and does not receive data from your
deployment.

## Data the Agent reports

The Agent sends the following data to the **Engine URL configured by the
operator**:

- **ObservedState** — host dimensions, applied catalog entries, probe
  observations, platform, endpoint identities (endpoint IDs, kinds, scopes), and
  the Agent's known-parameter set.
- **Health heartbeat** — Agent version, tick lag, queue depth, lease state,
  current step, last error (capped and redacted), probe health summary, disk
  free space, SQLite health, clock skew, and a bounded capability document.
- **Progress** — plan step index, total steps, entry label, optional percentage,
  and timestamp.
- **InstallJob / OpsJob transitions** — state, exit code, error message, and
  bounded evidence references.
- **Self-update evidence** — the updater state file (phase, from/to version,
  hashes, result) and the signed artifact hash.

The Engine stores this data in the operator's control-plane database. The
Portal displays it to authenticated operators.

## Data the Agent does not send

- Secrets resolved on the host (`secretRef` values, store DSNs, tool
  credentials) stay local. The Agent never sends secret values to the Engine.
- The Agent does not send telemetry to Relando, SignPath, or any third party.
- The Agent does not read or transmit customer product databases except through
  the explicit, catalogued probe/store operations configured by the operator.

## Local state

The Agent keeps its authoritative state in a local SQLite database beside the
process (journal, plan cache, queue, lease, probe observations, verified
vocabulary revisions). Evidence files are stored locally or uploaded to the
operator's artifact store as content-addressed blobs. The operator controls
retention.

## Logs

The Agent logs operational messages. Sensitive values are redacted by the
capability broker and the handler-host protocol; guest logs travel as protocol
frames and are capped/redacted before reaching a host surface. The Engine audit
log records the authenticated actor, action, subject, and outcome.

## Retention

Retention is an operator decision: the control-plane database, artifact store,
and Agent SQLite files are owned by the deployment. Relando does not impose a
remote retention period.

## Contact

For privacy questions, open an issue in the public repository. For security
issues, use the private reporting channel in [SECURITY.md](SECURITY.md), not a
public issue.
