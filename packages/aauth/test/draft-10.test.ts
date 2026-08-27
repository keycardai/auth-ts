/**
 * `draft-10` behaviour, and the points where it diverges from the
 * editor's draft.
 *
 * Each test names the difference it pins from the registry in
 * `src/draft.ts`, so a future revision that changes one of them fails
 * here with a pointer to what it was meant to do.
 */

import { generateKeyPair } from "@hellocoop/httpsig";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { JwksKeyResolver } from "../src/discovery.js";
import { AAuthTokenError } from "../src/errors.js";
import { parseMission } from "../src/mission.js";
import {
  createResourceSigner,
  issueResourceToken,
  type ResourceSigner,
} from "../src/resource-token.js";
import { personIdentity, verifyAuthToken } from "../src/tokens.js";
import type { AgentKey, Issuer } from "./harness.js";
import { createAgentKey, createIssuer, DWK, installFetchStub, mintToken } from "./harness.js";

const RESOURCE = "https://api.example";

let ps: Issuer;
let as: Issuer;
let agent: AgentKey;
let signer: ResourceSigner;
let restore: () => void;
let resolver: JwksKeyResolver;

beforeEach(async () => {
  ps = await createIssuer("https://ps.example", DWK.person);
  as = await createIssuer("https://as.example", DWK.access);
  agent = await createAgentKey();
  const kp = await generateKeyPair({ algorithm: "Ed25519" });
  signer = createResourceSigner({
    kid: "resource-1",
    privateKey: kp.privateKey,
    publicJwk: kp.publicKey,
  });
  restore = installFetchStub([ps, as]);
  resolver = new JwksKeyResolver();
});

afterEach(() => restore());

function decode(jwt: string): Record<string, unknown> {
  const payload = jwt.split(".")[1]!;
  return JSON.parse(
    Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString(),
  );
}

/** An auth token in the shape `-10` defines: `agent`, no `ps`. */
const draft10Auth = (claims: Record<string, unknown> = {}) =>
  mintToken(as, {
    typ: "aa-auth+jwt",
    claims: {
      aud: RESOURCE,
      agent: "aauth:bot@ap.example",
      scope: "data.read",
      cnf: { jwk: agent.publicJwk },
      ...claims,
    },
  });

describe("difference 7 — auth token `ps`", () => {
  it("accepts a -10 auth token that carries no ps", async () => {
    const claims = await verifyAuthToken(await draft10Auth(), {
      resource: RESOURCE,
      resolver,
      draft: "10",
    });
    expect(claims.ps).toBeUndefined();
    expect(claims.agent).toBe("aauth:bot@ap.example");
  });

  // The failure that bites silently: the same token, judged by the
  // editor's rules, is rejected on claim shape before any flow logic.
  it("rejects that same token under the editor's draft", async () => {
    const err = await verifyAuthToken(await draft10Auth(), {
      resource: RESOURCE,
      resolver,
      draft: "editor",
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AAuthTokenError);
    expect((err as AAuthTokenError).code).toBe("missing-claim");
  });

  it("still rejects a malformed ps when one is present", async () => {
    const token = await draft10Auth({ ps: "not-a-url" });
    await expect(
      verifyAuthToken(token, { resource: RESOURCE, resolver, draft: "10" }),
    ).rejects.toBeInstanceOf(AAuthTokenError);
  });
});

describe("difference 8 — auth token `sub` is conditional in -10", () => {
  it("accepts scope with no sub", async () => {
    const claims = await verifyAuthToken(await draft10Auth(), {
      resource: RESOURCE,
      resolver,
      draft: "10",
    });
    expect(claims.sub).toBeUndefined();
    expect(claims.scope).toBe("data.read");
  });

  it("accepts sub with no scope", async () => {
    const token = await draft10Auth({ scope: undefined, sub: "person-42" });
    const claims = await verifyAuthToken(token, { resource: RESOURCE, resolver, draft: "10" });
    expect(claims.sub).toBe("person-42");
  });

  // Neither authorizes anything nor names anyone, so both drafts refuse
  // — for different stated reasons.
  it("rejects a token carrying neither", async () => {
    const token = await draft10Auth({ scope: undefined });
    const err = await verifyAuthToken(token, {
      resource: RESOURCE,
      resolver,
      draft: "10",
    }).catch((e: unknown) => e);
    expect((err as AAuthTokenError).code).toBe("missing-claim");
    expect((err as AAuthTokenError).message).toMatch(/sub or scope/);
  });

  it("reports no person identity for a scope-only token", async () => {
    const claims = await verifyAuthToken(await draft10Auth(), {
      resource: RESOURCE,
      resolver,
      draft: "10",
    });
    expect(personIdentity(claims)).toBeUndefined();
  });

  it("namespaces a -10 sub by iss, since there is no ps to namespace it by", async () => {
    const token = await draft10Auth({ sub: "person-42" });
    const claims = await verifyAuthToken(token, { resource: RESOURCE, resolver, draft: "10" });
    expect(personIdentity(claims)).toEqual({ issuer: as.url, subject: "person-42" });
  });
});

describe("differences 5, 6, 11, 12 — resource token shape", () => {
  const base = () => ({
    signer,
    issuer: RESOURCE,
    agentJkt: "agent-thumbprint",
    scope: "data.read",
  });

  it("names the agent and no person", async () => {
    const jwt = await issueResourceToken({
      ...base(),
      draft: "10",
      audience: ps.url,
      agent: { agent: "aauth:bot@ap.example" },
    });
    const payload = decode(jwt);
    expect(payload["agent"]).toBe("aauth:bot@ap.example");
    for (const absent of ["ps", "sub", "presented_jti", "tenant"]) {
      expect(payload).not.toHaveProperty(absent);
    }
  });

  it("carries the mission as an object, not a flat hash", async () => {
    const jwt = await issueResourceToken({
      ...base(),
      draft: "10",
      audience: ps.url,
      agent: {
        agent: "aauth:bot@ap.example",
        mission: { approver: "https://ps.example", s256: "dBjftJeZ4CVP" },
      },
    });
    const payload = decode(jwt);
    expect(payload["mission"]).toEqual({
      approver: "https://ps.example",
      s256: "dBjftJeZ4CVP",
    });
    expect(payload).not.toHaveProperty("mission_s256");
  });

  it("requires an explicit audience, having no person token to derive one from", async () => {
    await expect(
      issueResourceToken({
        ...base(),
        draft: "10",
        agent: { agent: "aauth:bot@ap.example" },
      } as never),
    ).rejects.toBeInstanceOf(AAuthTokenError);
  });

  it("requires the agent identifier", async () => {
    await expect(
      issueResourceToken({
        ...base(),
        draft: "10",
        audience: ps.url,
        agent: { agent: "" },
      }),
    ).rejects.toBeInstanceOf(AAuthTokenError);
  });

  it("still emits the shared claims both drafts define", async () => {
    const jwt = await issueResourceToken({
      ...base(),
      draft: "10",
      audience: as.url,
      agent: { agent: "aauth:bot@ap.example" },
    });
    expect(decode(jwt)).toMatchObject({
      iss: RESOURCE,
      dwk: "aauth-resource.json",
      aud: as.url,
      agent_jkt: "agent-thumbprint",
      scope: "data.read",
    });
  });
});

describe("difference 10 — the AAuth-Mission header", () => {
  const reference = {
    approver: "https://ps.example",
    s256: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
  };

  // The form the IANA registration implies: a Dictionary, comma-separated.
  it("parses the registered Dictionary form", () => {
    expect(parseMission(`approver="${reference.approver}", s256="${reference.s256}"`)).toEqual(
      reference,
    );
  });

  // The form every example in -10 actually shows. Under RFC 8941 the
  // semicolon makes s256 a *parameter of* approver, which is a
  // different structure — accepted because implementations copy
  // examples, and flagged as a likely editorial defect.
  it("parses the semicolon form the draft's examples use", () => {
    expect(parseMission(`approver="${reference.approver}"; s256="${reference.s256}"`)).toEqual(
      reference,
    );
  });

  it.each([
    ["an absent header", null],
    ["an empty header", ""],
    ["only an approver", 'approver="https://ps.example"'],
    ["only an s256", 's256="dBjftJeZ4CVP"'],
    ["a non-https approver", 'approver="http://ps.example", s256="dBj"'],
    ["an unparseable value", "@@@"],
  ])("returns undefined for %s", (_label, header) => {
    expect(parseMission(header)).toBeUndefined();
  });
});
