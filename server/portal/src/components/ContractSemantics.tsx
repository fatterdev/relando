import type {
  ConceptRef,
  Parameter,
  ParameterConstraints,
} from "../lib/api";

// The contract version is the digestVersion: 2 selects the v2 contract digest,
// which covers kind, unit and constraints; an absent digestVersion is the v1
// algorithm (SR-D7). The UI never infers a version from the parameter
// schemaVersion.
export function contractDigestVersion(contract: Parameter): 1 | 2 {
  return contract.digestVersion === 2 ? 2 : 1;
}

export function ContractVersionChip({ contract }: { contract: Parameter }) {
  const version = contractDigestVersion(contract);
  return (
    <span
      className={`chip ${version === 2 ? "live" : ""}`.trim()}
      style={{ marginLeft: 0 }}
      title={
        version === 2
          ? "digestVersion 2: the contract digest covers kind, unit and constraints"
          : "digestVersion 1 (legacy): kind, unit and constraints are not part of the contract digest"
      }
    >
      digest v{version}
    </span>
  );
}

// A v2 unit is a UCUM code validated against the curated catalog; a v1 unit is
// free text and must never be presented as UCUM.
function ContractUnit({ contract }: { contract: Parameter }) {
  if (!contract.unit) return <>—</>;
  const version = contractDigestVersion(contract);
  return (
    <>
      <code>{contract.unit}</code>
      <span
        className={`chip ${version === 2 ? "live" : "warn"}`}
        title={
          version === 2
            ? "UCUM code from the curated unit catalog; part of the v2 contract digest"
            : "v1 free-text unit (legacy); not a UCUM code and excluded from the v1 contract digest"
        }
      >
        {version === 2 ? "UCUM" : "legacy free text"}
      </span>
    </>
  );
}

const CONSTRAINT_KEYS: (keyof ParameterConstraints)[] = [
  "pattern",
  "min",
  "max",
  "minLength",
  "maxLength",
  "values",
  "format",
  "minDuration",
  "maxDuration",
];

function constraintEntries(
  constraints?: ParameterConstraints,
): [keyof ParameterConstraints, unknown][] {
  if (!constraints) return [];
  const entries: [keyof ParameterConstraints, unknown][] = [];
  for (const key of CONSTRAINT_KEYS) {
    const value = constraints[key];
    if (value === undefined || value === null) continue;
    if (Array.isArray(value) && value.length === 0) continue;
    entries.push([key, value]);
  }
  return entries;
}

export function contractConstraintCount(
  constraints?: ParameterConstraints,
): number {
  return constraintEntries(constraints).length;
}

function formatConstraintValue(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") {
    return String(value);
  }
  if (Array.isArray(value)) {
    return value
      .map((item) => (typeof item === "string" ? item : JSON.stringify(item)))
      .join(", ");
  }
  return JSON.stringify(value);
}

function ContractConstraints({
  constraints,
}: {
  constraints?: ParameterConstraints;
}) {
  const entries = constraintEntries(constraints);
  if (entries.length === 0) return <>—</>;
  return (
    <ul className="plain-list" style={{ margin: 0 }}>
      {entries.map(([key, value]) => (
        <li key={key}>
          <code>{key}</code> <code>{formatConstraintValue(value)}</code>
        </li>
      ))}
    </ul>
  );
}

function ContractConceptRefs({ refs }: { refs?: ConceptRef[] }) {
  if (!refs || refs.length === 0) return <>—</>;
  return (
    <ul className="plain-list" style={{ margin: 0 }}>
      {refs.map((ref) => (
        <li key={`${ref.system}/${ref.id}`}>
          <code>
            {ref.system}/{ref.id}
          </code>
          {ref.url ? (
            <>
              {" "}
              <a href={ref.url} target="_blank" rel="noreferrer">
                {ref.url}
              </a>
            </>
          ) : null}
        </li>
      ))}
    </ul>
  );
}

function ContractExamples({ examples }: { examples?: unknown[] }) {
  if (!examples || examples.length === 0) return <>—</>;
  return (
    <>
      {examples.map((example, index) => (
        <code
          key={index}
          className="chip"
          style={{ marginLeft: 0, marginRight: 6 }}
        >
          {JSON.stringify(example) ?? String(example)}
        </code>
      ))}
    </>
  );
}

// Contract semantics is the v2 read model shared by the serving catalog and the
// admission detail. It renders only fields the API already exposes; the
// quantity kind stays Go-only in this release.
export function ContractSemantics({
  contract,
  replacedBy,
  showGovernance = false,
}: {
  contract: Parameter;
  replacedBy?: number;
  showGovernance?: boolean;
}) {
  const version = contractDigestVersion(contract);
  return (
    <dl className="kv">
      <dt>Schema version</dt>
      <dd>{contract.schemaVersion}</dd>
      <dt>Digest version</dt>
      <dd>
        {version}{" "}
        <span className="note">
          ({version === 2 ? "v2 contract digest" : "v1 legacy digest"})
        </span>
      </dd>
      <dt>Unit</dt>
      <dd>
        <ContractUnit contract={contract} />
      </dd>
      <dt>Constraints</dt>
      <dd>
        <ContractConstraints constraints={contract.constraints} />
      </dd>
      <dt>Concept refs</dt>
      <dd>
        <ContractConceptRefs refs={contract.conceptRefs} />
      </dd>
      <dt>Examples</dt>
      <dd>
        <ContractExamples examples={contract.examples} />
      </dd>
      {contract.domain ? (
        <>
          <dt>Domain (v1)</dt>
          <dd>
            <code>{contract.domain}</code>
          </dd>
        </>
      ) : null}
      {showGovernance ? (
        <>
          <dt>Owner</dt>
          <dd>
            <code>{contract.owner}</code>
          </dd>
          <dt>Freshness</dt>
          <dd>{contract.freshness || "—"}</dd>
          <dt>Sensitivity</dt>
          <dd>{contract.sensitivity}</dd>
          <dt>Write authority</dt>
          <dd>{contract.writeAuthority}</dd>
        </>
      ) : null}
      {replacedBy ? (
        <>
          <dt>Replaced by</dt>
          <dd>schemaVersion {replacedBy}</dd>
        </>
      ) : null}
    </dl>
  );
}
