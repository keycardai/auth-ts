import { describe, expect, it } from "vitest";
import { composeChallenges, formatChallenge, quoteString } from "../src/challenge.js";

describe("quoteString", () => {
  it("wraps a plain value in double quotes", () => {
    expect(quoteString("api")).toBe('"api"');
  });

  it("escapes embedded double quotes", () => {
    expect(quoteString('he said "hi"')).toBe('"he said \\"hi\\""');
  });

  it("escapes embedded backslashes", () => {
    expect(quoteString("a\\b")).toBe('"a\\\\b"');
  });

  it("preserves spaces and commas inside quotes", () => {
    expect(quoteString("read write, admin")).toBe('"read write, admin"');
  });
});

describe("formatChallenge", () => {
  it("emits scheme name alone when no params or token68", () => {
    expect(formatChallenge({ scheme: "Bearer" })).toBe("Bearer");
  });

  it("emits scheme + quoted params", () => {
    expect(formatChallenge({ scheme: "Bearer", params: { realm: "api" } })).toBe(
      'Bearer realm="api"',
    );
  });

  it("emits multiple params comma-separated", () => {
    expect(
      formatChallenge({
        scheme: "Bearer",
        params: { realm: "api", error: "invalid_token" },
      }),
    ).toBe('Bearer realm="api", error="invalid_token"');
  });

  it("preserves param insertion order", () => {
    expect(
      formatChallenge({
        scheme: "Bearer",
        params: {
          error: "insufficient_scope",
          scope: "read write",
          realm: "api",
        },
      }),
    ).toBe('Bearer error="insufficient_scope", scope="read write", realm="api"');
  });

  it("emits scheme + token68 when token68 is present", () => {
    expect(formatChallenge({ scheme: "Digest", token68: "abc123==" })).toBe("Digest abc123==");
  });

  it("prefers token68 over params when both are set", () => {
    expect(
      formatChallenge({
        scheme: "Digest",
        token68: "abc",
        params: { realm: "ignored" },
      }),
    ).toBe("Digest abc");
  });

  it("escapes quotes in param values", () => {
    expect(formatChallenge({ scheme: "Bearer", params: { realm: 'my "api"' } })).toBe(
      'Bearer realm="my \\"api\\""',
    );
  });
});

describe("composeChallenges", () => {
  it("joins multiple challenges with comma-space", () => {
    expect(
      composeChallenges([
        { scheme: "Bearer", params: { realm: "api" } },
        { scheme: "Basic", params: { realm: "admin" } },
      ]),
    ).toBe('Bearer realm="api", Basic realm="admin"');
  });

  it("preserves caller order", () => {
    expect(
      composeChallenges([
        { scheme: "Basic", params: { realm: "a" } },
        { scheme: "Bearer", params: { realm: "b" } },
      ]),
    ).toBe('Basic realm="a", Bearer realm="b"');
  });

  it("returns empty string for empty input", () => {
    expect(composeChallenges([])).toBe("");
  });

  it("handles single challenge", () => {
    expect(composeChallenges([{ scheme: "Bearer" }])).toBe("Bearer");
  });
});
