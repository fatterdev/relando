import { useEffect, useState, type FormEvent } from "react";
import {
  ApiError,
  proposeParameter,
  type ConceptRef,
  type Parameter,
  type ParameterAdmission,
  type ParameterConstraints,
} from "../lib/api";
import type { PortalSettings } from "../lib/settings";
import { AsyncButton } from "./AsyncButton";
import { Field } from "./Field";

const TYPE_OPTIONS: Parameter["type"][] = [
  "integer",
  "version",
  "string",
  "boolean",
  "enum",
  "duration",
  "json",
];
const SCOPE_OPTIONS: Parameter["scope"][] = [
  "host",
  "endpoint",
  "database",
  "tenant",
  "global",
];
const CARDINALITY_OPTIONS: Parameter["cardinality"][] = [
  "one",
  "many",
  "per-endpoint",
];
const KIND_OPTIONS: Parameter["kind"][] = [
  "observed",
  "derived",
  "manual",
  "expected",
  "internal",
];
const SENSITIVITY_OPTIONS: Parameter["sensitivity"][] = [
  "public",
  "internal",
  "sensitive",
  "secret-adjacent",
];
const WRITE_AUTHORITY_OPTIONS: Parameter["writeAuthority"][] = [
  "probe-only",
  "executor",
  "journal",
  "manual",
  "internal",
];
const DIGEST_VERSION_OPTIONS: { value: "1" | "2"; label: string }[] = [
  { value: "1", label: "1 — v1 legacy digest" },
  { value: "2", label: "2 — v2 contract digest" },
];

// The server names a contract field on a typed contract-invalid 422 (best
// effort). The form attaches the shared-validator detail to the matching input;
// constraints.pattern and the other constraint keys all live in the constraints
// JSON editor.
const CONTRACT_FIELD_IDS: Record<string, string> = {
  id: "proposal-id",
  schemaVersion: "proposal-version",
  displayName: "proposal-display",
  type: "proposal-type",
  scope: "proposal-scope",
  cardinality: "proposal-cardinality",
  kind: "proposal-kind",
  sensitivity: "proposal-sensitivity",
  writeAuthority: "proposal-write",
  owner: "proposal-owner",
  freshness: "proposal-freshness",
  unit: "proposal-unit",
  domain: "proposal-domain",
  endpointKinds: "proposal-endpoints",
  digestVersion: "proposal-digest-version",
  constraints: "proposal-constraints",
  conceptRefs: "proposal-concept-refs",
  examples: "proposal-examples",
};

function formFieldForContractField(field?: string): string | undefined {
  if (!field) return undefined;
  if (field.startsWith("constraints")) return "constraints";
  return Object.prototype.hasOwnProperty.call(CONTRACT_FIELD_IDS, field)
    ? field
    : undefined;
}

// A contract-invalid refusal can name a field inside the collapsed advanced
// section; open it before focusing so the error is actually visible.
const ADVANCED_CONTRACT_FIELDS = new Set([
  "digestVersion",
  "unit",
  "freshness",
  "domain",
  "endpointKinds",
  "constraints",
  "conceptRefs",
  "examples",
  "justification",
]);

function fieldDetail(detail: string, parameterId: string): string {
  const prefix = `parameter "${parameterId}": `;
  const index = detail.indexOf(prefix);
  return index >= 0 ? detail.slice(index + prefix.length) : detail;
}

// The shared validator names a field only on a best-effort basis. A
// constraint/unit/digest error can arrive without `field`; derive the editor
// from the detail so the refusal still lands next to the input the operator
// must fix.
function formFieldFromDetail(detail: string): string | undefined {
  const lower = detail.toLowerCase();
  if (lower.includes("constraint")) return "constraints";
  if (lower.includes("ucum") || lower.includes("unit")) return "unit";
  if (lower.includes("digestversion") || lower.includes("digest version")) {
    return "digestVersion";
  }
  if (lower.includes("concept")) return "conceptRefs";
  if (lower.includes("example")) return "examples";
  if (lower.includes("domain")) return "domain";
  if (lower.includes("endpoint")) return "endpointKinds";
  return undefined;
}

type JsonField = { value?: unknown; error?: string };

function parseJsonField(label: string, text: string): JsonField {
  const trimmed = text.trim();
  if (!trimmed) return {};
  try {
    return { value: JSON.parse(trimmed) };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { error: `${label} is not valid JSON: ${message}` };
  }
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

type Props = {
  settings: PortalSettings;
  onProposed: (row: ParameterAdmission) => void;
  onCancel: () => void;
};

// An operator proposal is the same document shape a pack proposes (C5/M3): the
// owner is an authorization subject, the lifecycle starts active, and the
// server validates every semantic field with the one catalog validator. The
// form never admits anything; it only enqueues a proposal.
export function ProposeParameterForm({ settings, onProposed, onCancel }: Props) {
  const [id, setId] = useState("");
  const [schemaVersion, setSchemaVersion] = useState("1");
  const [displayName, setDisplayName] = useState("");
  const [description, setDescription] = useState("");
  const [type, setType] = useState<Parameter["type"]>("string");
  const [scope, setScope] = useState<Parameter["scope"]>("host");
  const [cardinality, setCardinality] =
    useState<Parameter["cardinality"]>("one");
  const [kind, setKind] = useState<Parameter["kind"]>("manual");
  const [sensitivity, setSensitivity] =
    useState<Parameter["sensitivity"]>("internal");
  const [owner, setOwner] = useState("seat:catalog-owner");
  const [freshness, setFreshness] = useState("");
  const [domain, setDomain] = useState("");
  const [unit, setUnit] = useState("");
  const [digestVersion, setDigestVersion] = useState<"1" | "2">("1");
  const [constraintsJson, setConstraintsJson] = useState("");
  const [conceptRefsJson, setConceptRefsJson] = useState("");
  const [examplesJson, setExamplesJson] = useState("");
  const [endpointKinds, setEndpointKinds] = useState("");
  const [writeAuthority, setWriteAuthority] =
    useState<Parameter["writeAuthority"]>("manual");
  const [justification, setJustification] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [focusField, setFocusField] = useState<string | null>(null);

  useEffect(() => {
    if (!focusField) return;
    const target = document.getElementById(CONTRACT_FIELD_IDS[focusField]);
    if (target) {
      target.focus();
      setFocusField(null);
    }
  }, [focusField, advancedOpen]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    const next: Record<string, string> = {};
    const trimmedId = id.trim();
    if (!trimmedId) next.id = "Required — e.g. sql.engine.version.";
    else if (!/^[a-z0-9][a-z0-9._-]*$/.test(trimmedId)) {
      next.id = "Lowercase letters, digits, dot, underscore, or dash.";
    }
    const version = Number(schemaVersion);
    if (!Number.isInteger(version) || version < 1) {
      next.schemaVersion = "Enter an integer ≥ 1.";
    }
    if (!displayName.trim()) next.displayName = "Required.";
    if (!owner.trim()) next.owner = "Required — user:<subject> or seat:<name>.";

    const constraintsField = parseJsonField("Constraints", constraintsJson);
    const conceptRefsField = parseJsonField("Concept refs", conceptRefsJson);
    const examplesField = parseJsonField("Examples", examplesJson);
    if (constraintsField.error) {
      next.constraints = constraintsField.error;
    } else if (
      constraintsField.value !== undefined &&
      !isJsonObject(constraintsField.value)
    ) {
      next.constraints =
        'Constraints must be a JSON object, for example {"min": 0}.';
    }
    if (conceptRefsField.error) {
      next.conceptRefs = conceptRefsField.error;
    } else if (
      conceptRefsField.value !== undefined &&
      !Array.isArray(conceptRefsField.value)
    ) {
      next.conceptRefs =
        "Concept refs must be a JSON array of { system, id, url? } objects.";
    }
    if (examplesField.error) {
      next.examples = examplesField.error;
    } else if (
      examplesField.value !== undefined &&
      !Array.isArray(examplesField.value)
    ) {
      next.examples = "Examples must be a JSON array of values.";
    }

    const constraints =
      constraintsField.value !== undefined &&
      isJsonObject(constraintsField.value) &&
      Object.keys(constraintsField.value).length > 0
        ? (constraintsField.value as unknown as ParameterConstraints)
        : undefined;
    const conceptRefs =
      Array.isArray(conceptRefsField.value) &&
      conceptRefsField.value.length > 0
        ? (conceptRefsField.value as ConceptRef[])
        : undefined;
    const examples =
      Array.isArray(examplesField.value) && examplesField.value.length > 0
        ? examplesField.value
        : undefined;
    const trimmedUnit = unit.trim();
    if (digestVersion !== "2" && (constraints || trimmedUnit)) {
      next.digestVersion = "Constraints and a unit require digest version 2.";
    }
    if (type === "json" && (constraints || trimmedUnit)) {
      next.constraints =
        "A json contract cannot carry constraints or a unit until the JSON contract decision (SR6).";
    }

    setErrors(next);
    if (Object.keys(next).length > 0) return;

    const contract: Parameter = {
      id: trimmedId,
      displayName: displayName.trim(),
      description: description.trim() || undefined,
      schemaVersion: version,
      type,
      unit: trimmedUnit || undefined,
      domain: domain.trim() || undefined,
      constraints,
      conceptRefs,
      examples,
      digestVersion: digestVersion === "2" ? 2 : undefined,
      cardinality,
      scope,
      endpointKinds: endpointKinds
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean),
      kind,
      sensitivity,
      owner: owner.trim(),
      freshness: freshness.trim() || undefined,
      lifecycle: "active",
      writeAuthority,
    };

    setBusy(true);
    try {
      const row = await proposeParameter(settings, {
        contract,
        justification: justification.trim() || undefined,
      });
      onProposed(row);
    } catch (err) {
      if (err instanceof ApiError) {
        const code = err.payload?.code ? `${err.payload.code}: ` : "";
        setError(`${code}${err.message}`);
        if (err.payload?.code === "contract-invalid") {
          const detail = err.payload.detail || err.message;
          const named = formFieldForContractField(err.payload.field);
          const derived = formFieldFromDetail(detail);
          // The shared validator names the type for a constraint that is not
          // allowed for that type; the actionable editor is the constraint
          // itself, so prefer the detail-derived advanced field.
          const field =
            derived === "constraints" || derived === "unit"
              ? derived
              : (named ?? derived);
          if (field) {
            setErrors({ [field]: fieldDetail(detail, trimmedId) });
            if (ADVANCED_CONTRACT_FIELDS.has(field)) {
              setAdvancedOpen(true);
            }
            setFocusField(field);
          }
        }
      } else {
        setError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="settings-form form-panel" onSubmit={(event) => void submit(event)}>
      <h2 className="section-title">Propose a parameter contract</h2>
      <p className="note" style={{ marginTop: -4 }}>
        The proposal enters <code>proposed</code>. The catalog owner reviews and
        admits it; until then it is inert and no entry, release, pack, or probe
        may resolve it (fail-closed).
      </p>
      {error ? (
        <div className="banner error" role="alert">
          {error}
        </div>
      ) : null}
      <div className="field-pair">
        <Field
          label="Parameter id"
          htmlFor="proposal-id"
          hint="Immutable identifier; a semantic change requires a new schemaVersion."
          error={errors.id}
        >
          <input
            id="proposal-id"
            value={id}
            onChange={(event) => setId(event.target.value)}
            placeholder="sql.engine.version"
          />
        </Field>
        <Field
          label="Schema version"
          htmlFor="proposal-version"
          error={errors.schemaVersion}
        >
          <input
            id="proposal-version"
            type="number"
            min={1}
            value={schemaVersion}
            onChange={(event) => setSchemaVersion(event.target.value)}
          />
        </Field>
      </div>
      <Field
        label="Display name"
        htmlFor="proposal-display"
        error={errors.displayName}
      >
        <input
          id="proposal-display"
          value={displayName}
          onChange={(event) => setDisplayName(event.target.value)}
          placeholder="SQL engine version"
        />
      </Field>
      <Field label="Description" htmlFor="proposal-description">
        <textarea
          id="proposal-description"
          rows={2}
          value={description}
          onChange={(event) => setDescription(event.target.value)}
        />
      </Field>
      <div className="field-pair">
        <Field label="Type" htmlFor="proposal-type" error={errors.type}>
          <select
            id="proposal-type"
            value={type}
            onChange={(event) =>
              setType(event.target.value as Parameter["type"])
            }
          >
            {TYPE_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Scope" htmlFor="proposal-scope" error={errors.scope}>
          <select
            id="proposal-scope"
            value={scope}
            onChange={(event) =>
              setScope(event.target.value as Parameter["scope"])
            }
          >
            {SCOPE_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <div className="field-pair">
        <Field label="Cardinality" htmlFor="proposal-cardinality" error={errors.cardinality}>
          <select
            id="proposal-cardinality"
            value={cardinality}
            onChange={(event) =>
              setCardinality(
                event.target.value as Parameter["cardinality"],
              )
            }
          >
            {CARDINALITY_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Kind" htmlFor="proposal-kind" error={errors.kind}>
          <select
            id="proposal-kind"
            value={kind}
            onChange={(event) =>
              setKind(event.target.value as Parameter["kind"])
            }
          >
            {KIND_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <div className="field-pair">
        <Field label="Sensitivity" htmlFor="proposal-sensitivity" error={errors.sensitivity}>
          <select
            id="proposal-sensitivity"
            value={sensitivity}
            onChange={(event) =>
              setSensitivity(
                event.target.value as Parameter["sensitivity"],
              )
            }
          >
            {SENSITIVITY_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Write authority" htmlFor="proposal-write" error={errors.writeAuthority}>
          <select
            id="proposal-write"
            value={writeAuthority}
            onChange={(event) =>
              setWriteAuthority(
                event.target.value as Parameter["writeAuthority"],
              )
            }
          >
            {WRITE_AUTHORITY_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Field
        label="Owner"
        htmlFor="proposal-owner"
        hint="Authorization subject: user:<subject> or seat:catalog-owner."
        error={errors.owner}
      >
        <input
          id="proposal-owner"
          value={owner}
          onChange={(event) => setOwner(event.target.value)}
        />
      </Field>
      <details
        className="advanced"
        open={advancedOpen}
        onToggle={(event) => setAdvancedOpen(event.currentTarget.open)}
      >
        <summary>Advanced contract fields</summary>
        <p className="note" style={{ marginTop: 6 }}>
          A v2 contract sets digest version 2; constraints and a unit require
          it. Concept refs and examples are metadata and are legal on a v1
          contract too, but they raise the proposal to the v2 document shape.
        </p>
        <div className="field-pair">
          <Field
            label="Digest version"
            htmlFor="proposal-digest-version"
            hint="2 selects the v2 contract digest, which covers kind, unit and constraints. Immutable per (id, schemaVersion)."
            error={errors.digestVersion}
          >
            <select
              id="proposal-digest-version"
              value={digestVersion}
              onChange={(event) =>
                setDigestVersion(event.target.value as "1" | "2")
              }
            >
              {DIGEST_VERSION_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          </Field>
          <Field
            label="Unit"
            htmlFor="proposal-unit"
            hint={
              digestVersion === "2"
                ? "UCUM code, only on an integer contract (for example s, By, %). Part of the v2 contract digest."
                : "v1 free-text unit (legacy). It is not a UCUM code; a semantic unit requires digest version 2."
            }
            error={errors.unit}
          >
            <input
              id="proposal-unit"
              value={unit}
              onChange={(event) => setUnit(event.target.value)}
            />
          </Field>
        </div>
        <div className="field-pair">
          <Field
            label="Freshness"
            htmlFor="proposal-freshness"
            hint="Go duration, e.g. 1h; empty means no TTL."
            error={errors.freshness}
          >
            <input
              id="proposal-freshness"
              value={freshness}
              onChange={(event) => setFreshness(event.target.value)}
              placeholder="1h"
            />
          </Field>
          <Field label="Domain" htmlFor="proposal-domain" error={errors.domain}>
            <input
              id="proposal-domain"
              value={domain}
              onChange={(event) => setDomain(event.target.value)}
            />
          </Field>
        </div>
        <Field
          label="Endpoint kinds"
          htmlFor="proposal-endpoints"
          hint="Comma-separated; required for endpoint/database scope."
          error={errors.endpointKinds}
        >
          <input
            id="proposal-endpoints"
            value={endpointKinds}
            onChange={(event) => setEndpointKinds(event.target.value)}
            placeholder="sqlserver, postgres"
          />
        </Field>
        <Field
          label="Constraints (JSON)"
          htmlFor="proposal-constraints"
          hint={
            type === "json"
              ? "A json contract cannot carry constraints or a unit until the JSON contract decision (SR6)."
              : 'JSON object of type-specific constraints, for example {"min": 0}. Requires digest version 2.'
          }
          error={errors.constraints}
        >
          <textarea
            id="proposal-constraints"
            rows={3}
            value={constraintsJson}
            onChange={(event) => setConstraintsJson(event.target.value)}
            placeholder={'{"min": 0}'}
          />
        </Field>
        <Field
          label="Concept refs (JSON)"
          htmlFor="proposal-concept-refs"
          hint={
            digestVersion === "2"
              ? "JSON array of { system, id, url? } objects; metadata, not contract identity."
              : "JSON array of { system, id, url? } objects. Legal metadata on a v1 contract; the proposal is built with the v2 document shape."
          }
          error={errors.conceptRefs}
        >
          <textarea
            id="proposal-concept-refs"
            rows={3}
            value={conceptRefsJson}
            onChange={(event) => setConceptRefsJson(event.target.value)}
            placeholder={'[{"system": "product-docs", "id": "config.counter"}]'}
          />
        </Field>
        <Field
          label="Examples (JSON)"
          htmlFor="proposal-examples"
          hint={
            digestVersion === "2"
              ? "JSON array of values validated against the contract; metadata, not contract identity."
              : "JSON array of values validated against the contract. Legal metadata on a v1 contract; the proposal is built with the v2 document shape."
          }
          error={errors.examples}
        >
          <textarea
            id="proposal-examples"
            rows={2}
            value={examplesJson}
            onChange={(event) => setExamplesJson(event.target.value)}
            placeholder="[0, 42]"
          />
        </Field>
        <Field label="Justification" htmlFor="proposal-justification">
          <textarea
            id="proposal-justification"
            rows={2}
            value={justification}
            onChange={(event) => setJustification(event.target.value)}
            placeholder="Why this contract is needed."
          />
        </Field>
      </details>
      <p className="toolbar" style={{ marginTop: 16 }}>
        <AsyncButton type="submit" busy={busy} busyLabel="Proposing…">
          Propose contract
        </AsyncButton>
        <button type="button" className="btn secondary" onClick={onCancel}>
          Cancel
        </button>
      </p>
    </form>
  );
}
