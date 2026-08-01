import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "path";

// Offset-aware dev server so multiple domain stacks can run at once. DEMO_OFFSET
// shifts the dev-server port and every proxy target in lockstep, matching the
// launcher (scripts/run_demo_stack.sh). Explicit *_URL / FRONTEND_PORT env vars
// win over the derived defaults. Offset 0 reproduces the original standalone
// ports, so a plain `npm run dev` is unchanged.
const offset = Number(process.env.DEMO_OFFSET ?? 0);
const reasoningUrl = process.env.REASONING_URL ?? `http://localhost:${8090 + offset}`;
const fleetUrl = process.env.REASONING_FLEET_URL ?? `http://localhost:${8091 + offset}`;
const monitoringUrl = process.env.MONITORING_URL ?? `http://localhost:${8081 + offset}`;
const frontendPort = Number(process.env.FRONTEND_PORT ?? 5173 + offset);

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "src"),
    },
  },
  server: {
    port: frontendPort,
    // Fail loudly if the port is taken rather than silently drifting to another
    // one the proxy story / docs don't expect — the point of the offset is a
    // predictable URL per stack.
    strictPort: true,
    proxy: {
      "/reasoning-api-fleet/": {
        target: fleetUrl,
        changeOrigin: true,
        rewrite: (requestPath) => requestPath.replace(/^\/reasoning-api-fleet/, ""),
      },
      "/reasoning-api/": {
        target: reasoningUrl,
        changeOrigin: true,
        rewrite: (requestPath) => requestPath.replace(/^\/reasoning-api/, ""),
      },
      "/monitoring-api/": {
        target: monitoringUrl,
        changeOrigin: true,
        rewrite: (requestPath) => requestPath.replace(/^\/monitoring-api/, ""),
      },
    },
  },
});
