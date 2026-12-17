import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Shell } from "./layout/Shell";
import { AuthProvider, RequireRole } from "./lib/auth";
import { DiagnosisPage } from "./pages/DiagnosisPage";
import { FleetPage } from "./pages/FleetPage";
import { GalleryPage } from "./pages/GalleryPage";
import { LoginPage } from "./pages/LoginPage";
import { OpsPage } from "./pages/OpsPage";
import { ParametersPage } from "./pages/ParametersPage";
import { PublishPage } from "./pages/PublishPage";
import { SettingsPage } from "./pages/SettingsPage";

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="login" element={<LoginPage />} />
          <Route element={<Shell />}>
            <Route index element={<FleetPage />} />
            <Route path="diagnosis" element={<DiagnosisPage />} />
            <Route path="parameters" element={<ParametersPage />} />
            <Route
              path="publish"
              element={
                <RequireRole role="publish">
                  <PublishPage />
                </RequireRole>
              }
            />
            <Route
              path="gallery"
              element={
                <RequireRole role="publish">
                  <GalleryPage />
                </RequireRole>
              }
            />
            <Route
              path="ops"
              element={
                <RequireRole role="ops">
                  <OpsPage />
                </RequireRole>
              }
            />
            <Route path="settings" element={<SettingsPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
