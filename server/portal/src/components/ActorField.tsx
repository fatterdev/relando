export function ActorField({
  value,
  onChange,
  hint,
}: {
  value: string;
  onChange: (value: string) => void;
  hint?: string;
}) {
  return (
    <div className="actor-row">
      <label htmlFor="portalActor">Acting as</label>
      <input
        id="portalActor"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete="off"
        spellCheck={false}
      />
      {hint ? <span className="note">{hint}</span> : null}
    </div>
  );
}
