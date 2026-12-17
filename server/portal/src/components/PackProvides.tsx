import type { PackProvides } from "../lib/api";
import { isInertProvides, riskCapabilities } from "../lib/packProvides";

export function RiskBadges({ capabilities }: { capabilities: string[] }) {
  const risks = riskCapabilities(capabilities);
  if (risks.length === 0) return null;
  const high = risks.filter((risk) => risk.level === "high").map((risk) => risk.name);
  const veryHigh = risks
    .filter((risk) => risk.level === "very-high")
    .map((risk) => risk.name);

  return (
    <div
      className="provides-risk"
      role="group"
      aria-label="High-risk capabilities declared by this pack"
    >
      {high.length > 0 ? (
        <span
          className="chip warn"
          title="High risk. A host profile must grant these capabilities explicitly."
        >
          High risk: {high.join(", ")}
        </span>
      ) : null}
      {veryHigh.length > 0 ? (
        <span
          className="chip attn"
          title="Very high risk. net_tcp is not in the default Agent host profile."
        >
          Very high risk: {veryHigh.join(", ")}
        </span>
      ) : null}
    </div>
  );
}

function formatMatch(match: Record<string, string>): string {
  return Object.entries(match)
    .map(([key, value]) => `${key}=${value}`)
    .join(", ");
}

export function PackProvidesSummary({
  provides,
  rev,
  label,
  format,
}: {
  provides?: PackProvides;
  rev: number;
  label: string;
  format?: string;
}) {
  const legacy =
    format === "manifest" || format === "wasm" || format === "";

  if (!provides) {
    return (
      <div className="provides-block">
        <div className="provides-head">
          <span>
            {label} @{rev}
          </span>
          <span className="chip">Not indexed</span>
        </div>
        <p className="note">
          Provides are unknown for this rev — Agents inspect enabled bundles
          lazily.
        </p>
      </div>
    );
  }

  if (isInertProvides(provides)) {
    return (
      <div className="provides-block">
        <div className="provides-head">
          <span>
            {label} @{rev}
          </span>
          <span className="chip">Inert</span>
        </div>
        <p className="note">
          Inert — no handlers, ops, engines, or probes; enabling this rev has no
          runtime effect.
        </p>
      </div>
    );
  }

  const handlers = provides.handlers ?? [];
  const ops = provides.ops ?? [];
  const executors = provides.executors ?? [];
  const probes = provides.probes ?? [];

  return (
    <div className="provides-block">
      <div className="provides-head">
        <span>
          {label} @{rev}
        </span>
        {legacy ? (
          <span
            className="chip"
            title="Legacy manifest/wasm pack: the pack itself is the whole executor and declares no handler bindings."
          >
            whole executor
          </span>
        ) : null}
      </div>
      <ul className="provides-list">
        {handlers.length > 0 ? (
          <li>
            <span className="provides-kind">Handlers ({handlers.length})</span>
            <span className="provides-items">
              {handlers.map((handler, i) => (
                <span key={handler.id}>
                  {i > 0 ? ", " : null}
                  <code>{handler.op}</code>
                  <span className="provides-sub"> ({handler.id})</span>
                  {Object.keys(handler.match ?? {}).length > 0 ? (
                    <span className="provides-match">
                      {" "}
                      match {formatMatch(handler.match ?? {})}
                    </span>
                  ) : null}
                </span>
              ))}
            </span>
          </li>
        ) : null}
        {ops.length > 0 ? (
          <li>
            <span className="provides-kind">Ops ({ops.length})</span>
            <span className="provides-items">
              {ops.map((op, i) => (
                <span key={op.id}>
                  {i > 0 ? ", " : null}
                  <code>{op.id}</code>
                </span>
              ))}
            </span>
          </li>
        ) : null}
        {executors.length > 0 ? (
          <li>
            <span className="provides-kind">
              Executors ({executors.length})
            </span>
            <span className="provides-items">
              {executors.map((executor, i) => (
                <span key={executor.id}>
                  {i > 0 ? ", " : null}
                  <code>{executor.id}</code>
                </span>
              ))}
            </span>
          </li>
        ) : null}
        {probes.length > 0 ? (
          <li>
            <span className="provides-kind">Probes ({probes.length})</span>
            <span className="provides-items">
              {probes.map((probe, i) => (
                <span key={`${probe.parameter}:${probe.endpointKind}`}>
                  {i > 0 ? ", " : null}
                  <code>{probe.parameter}</code>
                  <span className="provides-sub">
                    {" "}
                    ({probe.kind} · {probe.endpointKind})
                  </span>
                </span>
              ))}
            </span>
          </li>
        ) : null}
      </ul>
    </div>
  );
}
