import type { ReactNode } from "react";

export type WhenMode = "builder" | "json";
export type WhenGroupKind = "all" | "any";

export type PredicateNode =
  | { id: string; kind: "clause"; dim: string; op: string; value: string }
  | { id: string; kind: WhenGroupKind; children: PredicateNode[] }
  | { id: string; kind: "not"; child: PredicateNode };

export const WHEN_OPS = ["eq", "neq", "lt", "lte", "gt", "gte", "in"];

const MAX_PREDICATE_DEPTH = 16;
const MAX_PREDICATE_NODES = 256;

let nextNodeId = 1;
function nodeID(): string {
  return `when-${nextNodeId++}`;
}

export function newClauseNode(dim = "", op = "eq", value = ""): PredicateNode {
  return { id: nodeID(), kind: "clause", dim, op, value };
}

export function newGroupNode(
  kind: WhenGroupKind = "all",
  children: PredicateNode[] = [],
): PredicateNode {
  return { id: nodeID(), kind, children };
}

export function newNotNode(
  child: PredicateNode = newGroupNode("all", [newClauseNode()]),
): PredicateNode {
  return { id: nodeID(), kind: "not", child };
}

export function newPredicateTree(op = "lt"): PredicateNode {
  return newGroupNode("all", [newClauseNode("", op, "")]);
}

export function parseSmartValue(raw: string, op?: string): unknown {
  const trimmed = raw.trim();
  if (op === "in") {
    if (trimmed.startsWith("[")) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        if (Array.isArray(parsed)) return parsed;
      } catch {
        // fall through to CSV split
      }
    }
    return trimmed
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean)
      .map((item) => parseScalarValue(item));
  }
  return parseScalarValue(trimmed);
}

export function parseScalarValue(trimmed: string): unknown {
  if (trimmed === "true") return true;
  if (trimmed === "false") return false;
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1);
  }
  // Only coerce pure integers/floats (not dotted versions like 10.0.19041).
  if (/^-?\d+(\.\d+)?$/.test(trimmed)) {
    const num = Number(trimmed);
    if (Number.isFinite(num)) return num;
  }
  return trimmed;
}

export function treeToDoc(node: PredicateNode): Record<string, unknown> {
  switch (node.kind) {
    case "clause":
      return {
        dim: node.dim.trim(),
        op: node.op,
        value: parseSmartValue(node.value, node.op),
      };
    case "all":
    case "any":
      return { [node.kind]: node.children.map(treeToDoc) };
    case "not":
      return { not: treeToDoc(node.child) };
  }
}

export function docToTree(doc: unknown): PredicateNode | null {
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return null;
  const obj = doc as Record<string, unknown>;
  const keys = Object.keys(obj);

  if (keys.length === 1 && "not" in obj) {
    const child = docToTree(obj.not);
    return child ? newNotNode(child) : null;
  }

  const hasAll = "all" in obj;
  const hasAny = "any" in obj;
  if (hasAll || hasAny) {
    if (keys.some((k) => k !== "all" && k !== "any")) return null;
    const allChildren = hasAll ? parseChildren(obj.all) : [];
    const anyChildren = hasAny ? parseChildren(obj.any) : [];
    if (allChildren === null || anyChildren === null) return null;
    const parts: PredicateNode[] = [];
    if (allChildren.length > 0) parts.push(newGroupNode("all", allChildren));
    if (anyChildren.length > 0) parts.push(newGroupNode("any", anyChildren));
    if (parts.length === 0) return newGroupNode("all", []);
    if (parts.length === 1) return parts[0];
    // Legacy root {all, any} = (all) AND (at least one any).
    return newGroupNode("all", parts);
  }

  if (keys.some((k) => k !== "dim" && k !== "op" && k !== "value")) return null;
  const dim = typeof obj.dim === "string" ? obj.dim : null;
  const op = typeof obj.op === "string" ? obj.op : null;
  if (dim === null || op === null || !WHEN_OPS.includes(op)) return null;
  const valStr = Array.isArray(obj.value)
    ? obj.value.map((v) => String(v)).join(", ")
    : String(obj.value ?? "");
  return newClauseNode(dim, op, valStr);
}

function parseChildren(value: unknown): PredicateNode[] | null {
  if (!Array.isArray(value)) return null;
  const out: PredicateNode[] = [];
  for (const item of value) {
    const node = docToTree(item);
    if (!node) return null;
    out.push(node);
  }
  return out;
}

export function treeIsEmpty(node: PredicateNode, root = true): boolean {
  switch (node.kind) {
    case "not":
      return false;
    case "clause":
      return !(node.dim.trim() && node.value.trim());
    case "all":
    case "any":
      // A nested empty ANY is an unconditional false, not an empty constraint.
      if (!root && node.kind === "any" && node.children.length === 0) {
        return false;
      }
      return node.children.every((child) => treeIsEmpty(child, false));
  }
}

export function treeValidationError(
  node: PredicateNode,
  path = "Condition",
): string | null {
  let nodes = 0;
  const walk = (current: PredicateNode, depth: number, label: string): string | null => {
    nodes += 1;
    if (nodes > MAX_PREDICATE_NODES) {
      return `Predicate exceeds ${MAX_PREDICATE_NODES} nodes.`;
    }
    if (depth > MAX_PREDICATE_DEPTH) {
      return `Predicate exceeds depth ${MAX_PREDICATE_DEPTH}.`;
    }
    switch (current.kind) {
      case "clause":
        if (!current.dim.trim() || !current.value.trim()) {
          return `${label}: dimension and value must both be set.`;
        }
        if (!WHEN_OPS.includes(current.op)) {
          return `${label}: unknown operator ${current.op}.`;
        }
        return null;
      case "not":
        return walk(current.child, depth + 1, label);
      case "all":
      case "any": {
        for (let i = 0; i < current.children.length; i += 1) {
          const err = walk(
            current.children[i],
            depth + 1,
            `${current.kind.toUpperCase()} group ${i + 1}`,
          );
          if (err) return err;
        }
        return null;
      }
    }
  };
  return walk(node, 0, path);
}

function updateNode(
  root: PredicateNode,
  id: string,
  update: (node: PredicateNode) => PredicateNode,
): PredicateNode {
  if (root.id === id) return update(root);
  switch (root.kind) {
    case "clause":
      return root;
    case "not":
      return { ...root, child: updateNode(root.child, id, update) };
    case "all":
    case "any":
      return {
        ...root,
        children: root.children.map((child) => updateNode(child, id, update)),
      };
  }
}

function removeNode(root: PredicateNode, id: string): PredicateNode {
  switch (root.kind) {
    case "clause":
      return root;
    case "not":
      return root.child.id === id
        ? root.child
        : { ...root, child: removeNode(root.child, id) };
    case "all":
    case "any":
      return {
        ...root,
        children: root.children
          .filter((child) => child.id !== id)
          .map((child) => removeNode(child, id)),
      };
  }
}

function addChild(
  root: PredicateNode,
  parentId: string,
  child: PredicateNode,
): PredicateNode {
  return updateNode(root, parentId, (node) => {
    if (node.kind === "all" || node.kind === "any") {
      return { ...node, children: [...node.children, child] };
    }
    return node;
  });
}

function toggleNot(root: PredicateNode, id: string): PredicateNode {
  return updateNode(root, id, (node) =>
    node.kind === "not" ? node.child : newNotNode(node),
  );
}

function setGroupKind(
  root: PredicateNode,
  id: string,
  kind: WhenGroupKind,
): PredicateNode {
  return updateNode(root, id, (node) =>
    node.kind === "all" || node.kind === "any" ? { ...node, kind } : node,
  );
}

function updateClause(
  root: PredicateNode,
  id: string,
  patch: { dim?: string; op?: string; value?: string },
): PredicateNode {
  return updateNode(root, id, (node) =>
    node.kind === "clause" ? { ...node, ...patch } : node,
  );
}

export function WhenDocBuilder({
  label = "Eligibility conditions",
  mode,
  onModeChange,
  tree,
  onTreeChange,
  jsonText,
  onJsonTextChange,
  jsonError,
  jsonHint,
  dimSuggestionsId,
}: {
  label?: string;
  mode: WhenMode;
  onModeChange: (mode: WhenMode) => void;
  tree: PredicateNode;
  onTreeChange: (tree: PredicateNode) => void;
  jsonText: string;
  onJsonTextChange: (text: string) => void;
  jsonError?: string | null;
  jsonHint?: ReactNode;
  dimSuggestionsId?: string;
}) {
  const renderNode = (node: PredicateNode, negatedParent: boolean): ReactNode => {
    if (node.kind === "not") {
      return (
        <div className="when-not" key={node.id}>
          <div className="when-group-header">
            <span className="when-badge">NOT</span>
            <button
              type="button"
              className="btn secondary"
              onClick={() => onTreeChange(toggleNot(tree, node.id))}
            >
              Remove NOT
            </button>
          </div>
          {renderNode(node.child, true)}
        </div>
      );
    }

    if (node.kind === "clause") {
      return (
        <div className="when-row" key={node.id}>
          <input
            list={dimSuggestionsId}
            value={node.dim}
            onChange={(e) =>
              onTreeChange(updateClause(tree, node.id, { dim: e.target.value }))
            }
            placeholder="dim (e.g. sql.shared, windowsVersion, entryApplied)"
            aria-label="condition dimension"
          />
          <select
            value={node.op}
            onChange={(e) =>
              onTreeChange(updateClause(tree, node.id, { op: e.target.value }))
            }
            aria-label="condition operator"
          >
            {WHEN_OPS.map((op) => (
              <option key={op} value={op}>
                {op}
              </option>
            ))}
          </select>
          <input
            value={node.value}
            onChange={(e) =>
              onTreeChange(updateClause(tree, node.id, { value: e.target.value }))
            }
            placeholder={
              node.op === "in"
                ? "comma list, e.g. prod, canary"
                : "number, string or version"
            }
            aria-label="condition value"
          />
          <button
            type="button"
            className="btn secondary"
            onClick={() => onTreeChange(removeNode(tree, node.id))}
            aria-label="remove condition"
          >
            ×
          </button>
        </div>
      );
    }

    return (
      <div className="when-group" key={node.id}>
        <div className="when-group-header">
          <div
            className="combinator-toggle"
            role="group"
            aria-label="Condition group combinator"
          >
            <button
              type="button"
              className={`mini-tab${node.kind === "all" ? " active" : ""}`}
              onClick={() => onTreeChange(setGroupKind(tree, node.id, "all"))}
            >
              ALL (AND)
            </button>
            <button
              type="button"
              className={`mini-tab${node.kind === "any" ? " active" : ""}`}
              onClick={() => onTreeChange(setGroupKind(tree, node.id, "any"))}
            >
              ANY (OR)
            </button>
          </div>
          {!negatedParent ? (
            <button
              type="button"
              className="btn secondary"
              onClick={() => onTreeChange(toggleNot(tree, node.id))}
            >
              Negate (NOT)
            </button>
          ) : null}
          <button
            type="button"
            className="btn secondary"
            onClick={() =>
              onTreeChange(addChild(tree, node.id, newClauseNode()))
            }
          >
            + condition
          </button>
          <button
            type="button"
            className="btn secondary"
            onClick={() =>
              onTreeChange(
                addChild(
                  tree,
                  node.id,
                  newGroupNode("all", [newClauseNode()]),
                ),
              )
            }
          >
            + group
          </button>
          {node.id !== tree.id ? (
            <button
              type="button"
              className="btn secondary"
              onClick={() => onTreeChange(removeNode(tree, node.id))}
              aria-label="remove group"
            >
              ×
            </button>
          ) : null}
        </div>
        <div className="when-group-body">
          {node.children.length === 0 ? (
            <p className="field-hint">Empty group.</p>
          ) : (
            node.children.map((child) => renderNode(child, false))
          )}
        </div>
      </div>
    );
  };

  const preview = treeToDoc(tree);
  const previewError = treeValidationError(tree);

  return (
    <div className="field">
      <div className="when-header-row">
        <span className="field-label" style={{ margin: 0 }}>
          {label}
        </span>
        <span className="field-hint">
          Recursive boolean groups: ALL / ANY / NOT, with comparison clauses.
        </span>
      </div>
      {mode === "builder" ? (
        <>
          <div className="when-tree">{renderNode(tree, false)}</div>
          <p className="field-hint">
            Supports numbers (<code>52</code>), strings/versions (
            <code>10.0.19041</code>), booleans, <code>entryApplied</code>{" "}
            membership, <code>in</code> lists, and nested groups. Missing
            dimensions fail closed; <code>not</code> never turns absence into
            eligibility.
          </p>
          <p className="when-actions">
            <button
              type="button"
              className="btn secondary"
              onClick={() => onModeChange("json")}
            >
              Edit as JSON
            </button>
          </p>
          <details className="when-preview">
            <summary>Preview JSON (schema v2)</summary>
            {previewError ? (
              <p className="field-error" role="alert">
                {previewError}
              </p>
            ) : null}
            <pre>{JSON.stringify(preview, null, 2)}</pre>
          </details>
        </>
      ) : (
        <>
          <textarea
            rows={6}
            value={jsonText}
            onChange={(e) => onJsonTextChange(e.target.value)}
            spellCheck={false}
            aria-label="Predicate JSON"
          />
          {jsonError ? (
            <p className="field-error" role="alert">
              {jsonError}
            </p>
          ) : jsonHint ? (
            <p className="field-hint">{jsonHint}</p>
          ) : null}
          <p className="when-actions">
            <button
              type="button"
              className="btn secondary"
              onClick={() => onModeChange("builder")}
            >
              Back to builder
            </button>
          </p>
        </>
      )}
    </div>
  );
}
