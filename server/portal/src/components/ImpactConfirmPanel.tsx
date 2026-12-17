import { useEffect, useId, useRef, type KeyboardEvent, type ReactNode } from "react";

const FOCUSABLE =
  'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])';

type Props = {
  title: string;
  confirmLabel: string;
  busy?: boolean;
  busyLabel?: string;
  tone?: "warn" | "error";
  returnFocusId?: string;
  onConfirm: () => void;
  onCancel: () => void;
  children: ReactNode;
};

// A blocking confirmation panel for irreversible or fleet-wide admission
// actions (retire, provider revoke). It traps focus, Escape cancels, and the
// trigger regains focus on close (C5/M5.6). The action itself stays
// server-authoritative: the panel only confirms what the server already
// computed.
export function ImpactConfirmPanel({
  title,
  confirmLabel,
  busy = false,
  busyLabel = "Working…",
  tone = "warn",
  returnFocusId,
  onConfirm,
  onCancel,
  children,
}: Props) {
  const id = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  const confirmRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    confirmRef.current?.focus();
  }, []);

  useEffect(() => {
    return () => {
      if (returnFocusId) {
        document.getElementById(returnFocusId)?.focus();
      }
    };
  }, [returnFocusId]);

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.stopPropagation();
      onCancel();
      return;
    }
    if (event.key !== "Tab") return;
    const nodes = panelRef.current?.querySelectorAll<HTMLElement>(FOCUSABLE);
    if (!nodes || nodes.length === 0) return;
    const focusable = Array.from(nodes).filter(
      (node) => !node.hasAttribute("disabled"),
    );
    if (focusable.length === 0) return;
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  };

  return (
    <div
      ref={panelRef}
      className={`banner ${tone} pin-confirm`}
      role="group"
      aria-labelledby={`${id}-title`}
      onKeyDown={onKeyDown}
    >
      <strong id={`${id}-title`}>{title}</strong>
      <div>{children}</div>
      <div className="toolbar" style={{ marginBottom: 0 }}>
        <button
          ref={confirmRef}
          type="button"
          className="btn"
          disabled={busy}
          aria-busy={busy || undefined}
          onClick={onConfirm}
        >
          {busy ? busyLabel : confirmLabel}
        </button>
        <button type="button" className="btn secondary" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}
