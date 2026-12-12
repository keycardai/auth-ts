import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

// Workspace packages export only ./dist, which is gitignored — without
// aliases a clean checkout cannot run the suite at all, and a stale
// build silently tests yesterday's code (it has, twice). Tests resolve
// the workspace packages to source instead.
export default defineConfig({
  resolve: {
    alias: {
      "@keycardai/auth-core": fileURLToPath(new URL("packages/core/src/index.ts", import.meta.url)),
    },
  },
});
