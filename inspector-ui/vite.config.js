import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The built Inspector is served by Python at / with assets under /dashboard/.
// In development, only forward the local Inspector's read-only routes.
const upstream = "http://127.0.0.1:8765";
export default defineConfig(({ command }) => ({
  base: command === "build" ? "/dashboard/" : "/",
  plugins: [react()],
  build: {
    outDir: "../src/discovery_net/inspector/static/dashboard",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    license: { fileName: "THIRD-PARTY.md" },
  },
  server: { host: "127.0.0.1", proxy: { "/api/": upstream, "/vendor/": upstream, "/classic/": upstream } },
}));
