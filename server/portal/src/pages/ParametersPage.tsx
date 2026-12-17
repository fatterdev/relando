import { Navigate } from "react-router-dom";

// C5/M5: the parameter catalog and the admission queue moved under
// Publish → Parameters. Keep this route as a redirect for one release cycle so
// bookmarks and the old Shell nav do not dead-end (C5/M5 decision 1). The
// machine API `GET /hosts/{id}/parameters` is unchanged.
export function ParametersPage() {
  return <Navigate to="/publish?tab=parameters" replace />;
}
