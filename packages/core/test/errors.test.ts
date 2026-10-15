/**
 * The structured-refusal contract: `requires` states what would
 * satisfy a refused request, scheme-neutrally, and `authRequirement`
 * reads it structurally — the same cross-package/realm stance as
 * `isAuthError`, so schemes can render requirements thrown by code
 * that never imported this module.
 */

import { describe, expect, it } from "vitest";
import { AuthError, ForbiddenError, authRequirement } from "../src/index.js";

describe("authRequirement", () => {
  it("reads a requirement off a ForbiddenError", () => {
    const err = new ForbiddenError("insufficient scope", {
      requires: { scope: ["admin.write"] },
    });
    expect(authRequirement(err)).toEqual({ scope: ["admin.write"] });
  });

  it("reads structurally — no AuthError class required", () => {
    const foreign = { status: 403, requires: { scope: ["admin"] } };
    expect(authRequirement(foreign)).toEqual({ scope: ["admin"] });
  });

  it("is status-independent: a 401 can carry a requirement", () => {
    // The status a requirement renders at belongs to the scheme —
    // Bearer answers a scope shortfall with 403, a scheme whose
    // protocol can say "fetch this credential and retry" with 401.
    const err = new AuthError("needs more", { status: 401, requires: { scope: ["a"] } });
    expect(authRequirement(err)).toEqual({ scope: ["a"] });
  });

  it("returns undefined for errors without a requirement", () => {
    expect(authRequirement(new ForbiddenError())).toBeUndefined();
    expect(authRequirement(undefined)).toBeUndefined();
    expect(authRequirement("nope")).toBeUndefined();
  });

  it("rejects a malformed scope facet rather than passing it through", () => {
    expect(authRequirement({ requires: { scope: "admin" } })).toBeUndefined();
    expect(authRequirement({ requires: { scope: [1, 2] } })).toBeUndefined();
  });
});
