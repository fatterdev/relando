import { useEffect, useRef, useState, type ReactNode } from "react";

type Props = {
  children: ReactNode;
  confirmLabel?: string;
  busyLabel?: string;
  busy?: boolean;
  disabled?: boolean;
  className?: string;
  onConfirm: () => void;
};

export function ConfirmButton({
  children,
  confirmLabel = "Confirm?",
  busyLabel = "Working…",
  busy = false,
  disabled = false,
  className = "btn secondary",
  onConfirm,
}: Props) {
  const [armed, setArmed] = useState(false);
  const timer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(timer.current), []);

  const disarm = () => {
    window.clearTimeout(timer.current);
    setArmed(false);
  };

  return (
    <button
      type="button"
      className={armed ? `${className} danger-arm` : className}
      disabled={disabled || busy}
      aria-busy={busy || undefined}
      onClick={() => {
        if (!armed) {
          setArmed(true);
          timer.current = window.setTimeout(disarm, 4000);
          return;
        }
        disarm();
        onConfirm();
      }}
      onBlur={disarm}
    >
      {busy ? busyLabel : armed ? confirmLabel : children}
    </button>
  );
}
