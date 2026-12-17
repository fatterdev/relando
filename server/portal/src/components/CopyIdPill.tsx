import { useState } from "react";
import { headTailId } from "../lib/format";

export function CopyIdPill({
  value,
  head = 6,
  tail = 4,
}: {
  value?: string | null;
  head?: number;
  tail?: number;
}) {
  const [copied, setCopied] = useState(false);
  if (!value) {
    return <span>—</span>;
  }

  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch {
      // Clipboard API unavailable in restricted contexts; title still exposes full value.
    }
  };

  return (
    <span className="copy-pill" title={value}>
      <code>{headTailId(value, head, tail)}</code>
      <button
        type="button"
        className="copy-btn"
        onClick={() => void onCopy()}
        aria-label={`Copy ${value}`}
        title={copied ? "Copied!" : `Copy full value: ${value}`}
      >
        {copied ? "✓" : "⧉"}
      </button>
    </span>
  );
}
