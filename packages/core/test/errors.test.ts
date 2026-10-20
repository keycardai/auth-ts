/**
 * The structured-refusal contract: `scope` states what would satisfy
 * a refused request, scheme-neutrally — the throw site declares the
 * fact, and the winning scheme's `challenge()` renders it in its own
 * wire vocabulary.
 */

import { describe, expect, it } from "vitest";
import { AuthError, ForbiddenError } from "../src/index.js";

describe("AuthError scope", () => {
  it("carries a declared scope on a ForbiddenError", () => {
    const err = new ForbiddenError("insufficient scope", { scope: ["admin.write"] });
    expect(err.scope).toEqual(["admin.write"]);
    expect(err.status).toBe(403);
  });

  it("is status-independent: a 401 can carry a requirement", () => {
    // The status a requirement renders at belongs to the scheme —
    // Bearer answers a scope shortfall with 403, a scheme whose
    // protocol can say "fetch this credential and retry" with 401.
    const err = new AuthError("needs more", { status: 401, scope: ["a"] });
    expect(err.scope).toEqual(["a"]);
  });

  it("leaves scope absent when not declared", () => {
    expect(new ForbiddenError().scope).toBeUndefined();
  });
});
