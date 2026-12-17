import { Link } from "react-router-dom";

export function SignInNotice({ hint }: { hint?: string }) {
  return (
    <div className="banner warn">
      Not signed in — Engine calls need a Portal session.{" "}
      <Link to="/login">Sign in</Link> to continue.
      {hint ? <span className="note"> {hint}</span> : null}
    </div>
  );
}
