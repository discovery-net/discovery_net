import { defineConfig } from "@playwright/test";

const port = Number(process.env.INSPECTOR_TEST_PORT || 18765);
const baseURL = "http://127.0.0.1:" + port;
export default defineConfig({
  testDir: "./browser",
  workers: 1,
  use: {
    baseURL,
    channel: process.env.INSPECTOR_BROWSER || undefined,
    reducedMotion: "reduce",
  },
  webServer: {
    command:
      "discovery-inspector --demo-lean --listen-port " +
      port +
      (process.env.INSPECTOR_TEST_LEAN === "1" ? " --verify-lean" : ""),
    url: baseURL + "/api/lean",
    reuseExistingServer: false,
  },
});
