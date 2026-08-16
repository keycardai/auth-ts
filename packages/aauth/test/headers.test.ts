import { describe, expect, it } from "vitest";
import { isValidSessionToken, parseSessionToken } from "../src/access.js";
import { hasCapability, parseCapabilities } from "../src/capabilities.js";
import { isAgentIdentifier, isServerIdentifier, isSubAgentIdentifier } from "../src/identifiers.js";
import {
  agentTokenRequired,
  authTokenRequired,
  formatRequirement,
  interactionRequired,
  parseRequirement,
  personTokenRequired,
} from "../src/requirement.js";

describe("isServerIdentifier", () => {
  it.each(["https://agent.example", "https://xn--nxasmq6b.example", "https://a.b.c.example"])(
    "accepts %s",
    (value) => expect(isServerIdentifier(value)).toBe(true),
  );

  // Each of these is a value that URL normalization would silently
  // repair, which is exactly why the check runs on the raw string.
  it.each([
    ["http, not https", "http://agent.example"],
    ["uppercase", "https://Agent.Example"],
    ["a port", "https://agent.example:8443"],
    ["a path", "https://agent.example/v1"],
    ["a trailing slash", "https://agent.example/"],
    ["a query", "https://agent.example?a=b"],
    ["a fragment", "https://agent.example#x"],
    ["userinfo", "https://user@agent.example"],
    ["a U-label rather than an A-label", "https://日本.example"],
    ["a single label", "https://localhost"],
  ])("rejects %s", (_label, value) => expect(isServerIdentifier(value)).toBe(false));
});

describe("isAgentIdentifier", () => {
  it.each([
    "aauth:assistant-v2@agent.example",
    "aauth:planner.7f3c@vendor.example",
    "aauth:planner.7f3c+search1@vendor.example",
  ])("accepts %s", (value) => expect(isAgentIdentifier(value)).toBe(true));

  it.each([
    ["uppercase and a space in the local part", "My Agent@agent.example"],
    ["an empty local part", "aauth:@agent.example"],
    ["a scheme in the domain", "aauth:agent@http://agent.example"],
    ["no aauth scheme", "agent@agent.example"],
  ])("rejects %s", (_label, value) => expect(isAgentIdentifier(value)).toBe(false));

  it("rejects a local part over 255 characters", () => {
    expect(isAgentIdentifier(`aauth:${"a".repeat(256)}@agent.example`)).toBe(false);
    expect(isAgentIdentifier(`aauth:${"a".repeat(255)}@agent.example`)).toBe(true);
  });

  it("recognizes the sub-agent shape by its + delimiter", () => {
    expect(isSubAgentIdentifier("aauth:planner.7f3c+search1@vendor.example")).toBe(true);
    expect(isSubAgentIdentifier("aauth:planner.7f3c@vendor.example")).toBe(false);
  });
});

describe("AAuth-Requirement", () => {
  it("serializes a bare requirement as a Token, not a String", () => {
    // `requirement=agent-token` and `requirement="agent-token"` are
    // different structured-field values.
    expect(formatRequirement(agentTokenRequired())).toBe("requirement=agent-token");
    expect(formatRequirement(personTokenRequired())).toBe("requirement=person-token");
  });

  it("serializes the resource-token parameter as a quoted String", () => {
    expect(formatRequirement(authTokenRequired("eyJhbGc.abc.def"))).toBe(
      'requirement=auth-token;resource-token="eyJhbGc.abc.def"',
    );
  });

  it("round-trips an interaction requirement", () => {
    const requirement = interactionRequired("https://example.com/interact", "A1B2-C3D4");
    expect(parseRequirement(formatRequirement(requirement))).toEqual(requirement);
  });

  it("parses the specification's auth-token example", () => {
    expect(parseRequirement('requirement=auth-token; resource-token="eyJ..."')).toEqual({
      requirement: "auth-token",
      params: { "resource-token": "eyJ..." },
    });
  });

  // The reason this goes through a structured-field implementation
  // rather than string splitting: a `;` inside a quoted value is
  // ordinary content, and a naive parameter split mangles it.
  it("parses a parameter value containing a semicolon", () => {
    const requirement = interactionRequired("https://example.com/i?a=1;b=2", "A1B2C3D4");
    const parsed = parseRequirement(formatRequirement(requirement));
    expect(parsed?.params?.["url"]).toBe("https://example.com/i?a=1;b=2");
  });

  it("accepts an unquoted parameter value", () => {
    expect(parseRequirement("requirement=auth-token;resource-token=abc")?.params).toEqual({
      "resource-token": "abc",
    });
  });

  it("preserves an unrecognized requirement value from a future extension", () => {
    expect(parseRequirement("requirement=quantum-token")).toEqual({
      requirement: "quantum-token",
    });
  });

  it.each([
    ["an absent header", null],
    ["an empty header", ""],
    ["a header with no requirement member", "something=else"],
    ["an unparseable header", "requirement=@@@"],
  ])("returns undefined for %s", (_label, header) =>
    expect(parseRequirement(header)).toBeUndefined(),
  );
});

describe("Authorization: AAuth session tokens", () => {
  const signed = ["@method", "@authority", "@path", "authorization", "signature-key"];

  function headers(value?: string): Headers {
    return new Headers(value === undefined ? {} : { authorization: value });
  }

  it("returns the token when the signature covers authorization", () => {
    expect(parseSessionToken(headers("AAuth abc123"), signed)).toEqual({
      present: true,
      token: "abc123",
    });
  });

  it("accepts the scheme name case-insensitively", () => {
    expect(parseSessionToken(headers("aauth abc123"), signed)).toEqual({
      present: true,
      token: "abc123",
    });
  });

  // This is what makes the session token not a bearer token. Accepting
  // it unsigned would leave it replayable by anyone who captured it.
  it("rejects a token the signature did not cover", () => {
    expect(parseSessionToken(headers("AAuth abc123"), ["@method", "@path"])).toEqual({
      present: true,
      rejected: "unsigned",
    });
  });

  it("reports absent for no Authorization header", () => {
    expect(parseSessionToken(headers(), signed)).toEqual({ present: false });
  });

  // AAuth credentials travel in Signature-Key, so another scheme's
  // Authorization header is not an AAuth error.
  it("reports absent for another scheme's credential", () => {
    expect(parseSessionToken(headers("Bearer abc123"), signed)).toEqual({ present: false });
  });

  it.each([
    ["an empty credential", "AAuth "],
    ["a bare scheme name", "AAuth"],
    ["embedded whitespace", "AAuth ab c"],
    ["a control character", "AAuth ab\u0001c"],
  ])("rejects %s as malformed", (_label, value) => {
    expect(parseSessionToken(headers(value), signed)).toEqual({
      present: true,
      rejected: "malformed",
    });
  });

  it("rejects more than one credential", () => {
    // Two Authorization headers arrive joined by the Headers API.
    const h = new Headers();
    h.append("authorization", "AAuth one");
    h.append("authorization", "AAuth two");
    expect(parseSessionToken(h, signed)).toEqual({ present: true, rejected: "multiple" });
  });

  it("validates a token a resource is about to emit", () => {
    expect(isValidSessionToken("abc123-_.~+/")).toBe(true);
    expect(isValidSessionToken("YWJj==")).toBe(true);
    expect(isValidSessionToken("has space")).toBe(false);
    expect(isValidSessionToken("")).toBe(false);
  });
});

describe("AAuth-Capabilities", () => {
  it("parses the specification's example", () => {
    expect([...parseCapabilities("interaction, clarification, payment")]).toEqual([
      "interaction",
      "clarification",
      "payment",
    ]);
  });

  // Absent means "assume nothing", not "assume the defaults" — a
  // server must not send a flow the agent never claimed it can finish.
  it("assumes no capabilities when the header is absent", () => {
    const capabilities = parseCapabilities(null);
    expect(capabilities.size).toBe(0);
    expect(hasCapability(capabilities, "interaction")).toBe(false);
  });

  it("assumes no capabilities when the header is unparseable", () => {
    expect(parseCapabilities("!!!").size).toBe(0);
  });

  it("preserves values it does not recognize", () => {
    expect(hasCapability(parseCapabilities("interaction, teleport"), "teleport")).toBe(true);
  });

  it("ignores parameters on a capability item rather than rejecting the header", () => {
    expect(hasCapability(parseCapabilities("interaction;v=2, payment"), "interaction")).toBe(true);
    expect(hasCapability(parseCapabilities("interaction;v=2, payment"), "payment")).toBe(true);
  });
});
