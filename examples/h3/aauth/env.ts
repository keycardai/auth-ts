/**
 * Loads this example's `.env`, as a side effect of being imported.
 *
 * Two reasons this is its own module rather than a
 * `process.loadEnvFile()` at the top of `server.ts`, which is what the
 * other examples in this repo do.
 *
 * **Import evaluation order.** `demo-ap.ts` reads `AP_ISSUER` into a
 * top-level `const`, and ES modules evaluate their dependencies before
 * the importing module's own body. A `loadEnvFile()` call in
 * `server.ts` therefore runs *after* `demo-ap.ts` has already captured
 * the default, and the `.env` is silently ignored — no error, just the
 * wrong issuer and a confusing failure downstream. Putting the call
 * here and importing this module *from `demo-ap.ts`* makes it a
 * dependency of the thing that reads the variable, so it cannot lose
 * the race. It also survives an import sorter reordering `server.ts`,
 * which a bare side-effect import at the top of that file would not.
 *
 * **A missing `.env` is not an error.** `process.loadEnvFile()` throws
 * `ENOENT` when the file is absent, but configuration is just as
 * validly supplied by the shell or the process environment
 * (`AP_ISSUER=... npm start`). Only the missing-file case is
 * swallowed; anything else — a malformed file, a permissions problem —
 * still throws, because those are real misconfigurations worth
 * surfacing.
 *
 * Values already present in the environment win: `loadEnvFile` does not
 * overwrite them, so `AP_ISSUER=... npm start` overrides the file.
 */

import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

// Resolve `.env` next to this file rather than relative to the process
// working directory, so `npm start` works from the repo root as well as
// from the example directory.
const envPath = fileURLToPath(new URL(".env", import.meta.url));

if (existsSync(envPath)) {
  process.loadEnvFile(envPath);
}
