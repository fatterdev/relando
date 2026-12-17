import { admissionChipClass, lifecycleChipClass } from "../lib/admission";

export function LifecycleChip({ lifecycle }: { lifecycle?: string }) {
  if (!lifecycle) return null;
  return (
    <span className={lifecycleChipClass(lifecycle)} style={{ marginLeft: 0 }}>
      {lifecycle}
    </span>
  );
}

export function AdmissionStateChip({ state }: { state?: string }) {
  if (!state) return null;
  return (
    <span className={admissionChipClass(state)} style={{ marginLeft: 0 }}>
      {state}
    </span>
  );
}
