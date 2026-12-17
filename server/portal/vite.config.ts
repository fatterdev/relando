import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Engine target for the dev proxy. Override for labs on other ports, e.g.
// $env:VITE_ENGINE_PROXY = "http://127.0.0.1:18080"; npm run dev
const engineProxy = process.env.VITE_ENGINE_PROXY || "http://127.0.0.1:8080";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: engineProxy,
        changeOrigin: true,
      },
      "/healthz": {
        target: engineProxy,
        changeOrigin: true,
      },
    },
  },
});
