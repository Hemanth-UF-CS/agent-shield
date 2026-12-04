import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The gateway serves the built dashboard under /dashboard/. In dev, Vite
// proxies the admin API to a gateway on :8080.
export default defineConfig({
  base: "/dashboard/",
  plugins: [react()],
  server: { proxy: { "/admin": "http://127.0.0.1:8080" } },
  test: { environment: "node" },
});
