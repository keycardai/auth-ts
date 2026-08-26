import { generateKeyPair } from "@hellocoop/httpsig";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { JwksKeyResolver } from "../src/discovery.js";
import { AAuthTokenError } from "../src/errors.js";
import { publishJwks, resourceMetadata } from "../src/metadata.js";
import {
  createResourceSigner,
  issueResourceToken,
  personReference,
  type ResourceSigner,
} from "../src/resource-token.js";
import { verifyAuthToken, verifyPersonToken } from "../src/tokens.js";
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

/** A verified person token, the only lawful basis for a resource token. */
async function person(extra: Record<string, unknown> = {}) {
  const raw = await mintToken(ps, {
    typ: "aa-person+jwt",
    claims: { aud: RESOURCE, sub: "person-42", cnf: { jwk: agent.publicJwk }, ...extra },
  });
  return verifyPersonToken(raw, { resource: RESOURCE, resolver });
}

/** Decode without verifying — these tests assert on what we emitted. */
function decode(jwt: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
} {
  const [h, p] = jwt.split(".") as [string, string];
  const json = (seg: string) =>
    JSON.parse(Buffer.from(seg.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString());
  return { header: json(h), payload: json(p) };
}

describe("issueResourceToken — structure", () => {
  it("emits the claims a resource token is defined by", async () => {
    const claims = await person();
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(claims),
      agentJkt: "agent-thumbprint",
      scope: ["data.read", "data.write"],
    });

    const { header, payload } = decode(jwt);
    expect(header).toMatchObject({ typ: "aa-resource+jwt", alg: "Ed25519", kid: "resource-1" });
    expect(payload).toMatchObject({
      iss: RESOURCE,
      dwk: "aauth-resource.json",
      ps: "https://ps.example",
      sub: "person-42",
      presented_jti: claims.jti,
      agent_jkt: "agent-thumbprint",
      scope: "data.read data.write",
    });
    expect(typeof payload["jti"]).toBe("string");
  });

  it("accepts a scope already joined into a string", async () => {
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(await person()),
      agentJkt: "jkt",
      scope: "data.read",
    });
    expect(decode(jwt).payload["scope"]).toBe("data.read");
  });

  // Three-party: the audience is the person server that issued the
  // person token, which is the only party that can act on the token.
  it("audiences the person server when no access server is configured", async () => {
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(await person()),
      agentJkt: "jkt",
      scope: "data.read",
    });
    expect(decode(jwt).payload["aud"]).toBe("https://ps.example");
  });

  // Four-party: the resource has its own access server.
  it("audiences the access server when one is configured", async () => {
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      audience: "https://as.example",
      person: personReference(await person()),
      agentJkt: "jkt",
      scope: "data.read",
    });
    const { payload } = decode(jwt);
    expect(payload["aud"]).toBe("https://as.example");
    // `ps` still names the person server, whatever the audience is —
    // it is the namespace `sub` belongs to, not the recipient.
    expect(payload["ps"]).toBe("https://ps.example");
  });

  it("carries account and interaction when supplied", async () => {
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(await person()),
      agentJkt: "jkt",
      scope: "data.read",
      account: "workspace-7",
      interaction: { url: "https://api.example/interact", code: "A1B2C3D4" },
    });
    const { payload } = decode(jwt);
    expect(payload["account"]).toBe("workspace-7");
    expect(payload["interaction"]).toEqual({
      url: "https://api.example/interact",
      code: "A1B2C3D4",
    });
  });

  it("defaults to a five-minute lifetime", async () => {
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(await person()),
      agentJkt: "jkt",
      scope: "data.read",
    });
    const { payload } = decode(jwt);
    expect((payload["exp"] as number) - (payload["iat"] as number)).toBe(300);
  });

  it("refuses a lifetime beyond the five minutes the spec allows", async () => {
    await expect(
      issueResourceToken({
        signer,
        issuer: RESOURCE,
        person: personReference(await person()),
        agentJkt: "jkt",
        scope: "data.read",
        lifetimeSeconds: 3600,
      }),
    ).rejects.toBeInstanceOf(AAuthTokenError);
  });
});

describe("issueResourceToken — mission and tenant", () => {
  // Dropping `mission_s256` is mission stripping: presenting the
  // request as unscoped when the person approved something narrower.
  it("copies mission_s256 from the person token", async () => {
    const claims = await person({ mission_s256: "dBjftJeZ4CVP" });
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(claims),
      agentJkt: "jkt",
      scope: "data.read",
    });
    expect(decode(jwt).payload["mission_s256"]).toBe("dBjftJeZ4CVP");
  });

  it("copies tenant from the person token", async () => {
    const claims = await person({ tenant: "acme" });
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(claims),
      agentJkt: "jkt",
      scope: "data.read",
    });
    expect(decode(jwt).payload["tenant"]).toBe("acme");
  });

  it("omits both when the person token carried neither", async () => {
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(await person()),
      agentJkt: "jkt",
      scope: "data.read",
    });
    const { payload } = decode(jwt);
    expect(payload).not.toHaveProperty("mission_s256");
    expect(payload).not.toHaveProperty("tenant");
  });
});

describe("issueResourceToken — refusals", () => {
  it.each([
    ["a non-identifier issuer", { issuer: "https://api.example/v1" }],
    ["a non-identifier audience", { audience: "http://as.example" }],
    ["an empty scope", { scope: "" }],
    ["no agent thumbprint", { agentJkt: "" }],
  ])("rejects %s", async (_label, override) => {
    await expect(
      issueResourceToken({
        signer,
        issuer: RESOURCE,
        person: personReference(await person()),
        agentJkt: "jkt",
        scope: "data.read",
        ...override,
      } as Parameters<typeof issueResourceToken>[0]),
    ).rejects.toBeInstanceOf(AAuthTokenError);
  });

  it("rejects a signing key with no fully-specified alg", async () => {
    const kp = await generateKeyPair({ algorithm: "Ed25519" });
    const { alg, ...withoutAlg } = kp.publicKey as Record<string, unknown>;
    void alg;
    expect(() =>
      createResourceSigner({ kid: "k", privateKey: kp.privateKey, publicJwk: withoutAlg }),
    ).toThrow();
  });
});

describe("personReference", () => {
  it("narrows a person token, using its own jti as presented_jti", async () => {
    const claims = await person({ mission_s256: "m1", tenant: "acme" });
    expect(personReference(claims)).toEqual({
      iss: "https://ps.example",
      sub: "person-42",
      jti: claims.jti,
      mission_s256: "m1",
      tenant: "acme",
    });
  });

  // Step-up: the request carries an auth token, so `presented_jti` has
  // to come from the resource's record of the earlier person token —
  // an auth token's own jti says nothing about it.
  it("takes presented_jti separately for an auth token", async () => {
    const raw = await mintToken(as, {
      typ: "aa-auth+jwt",
      claims: {
        aud: RESOURCE,
        sub: "person-42",
        ps: ps.url,
        scope: "data.read",
        cnf: { jwk: agent.publicJwk },
      },
    });
    const claims = await verifyAuthToken(raw, { resource: RESOURCE, resolver });
    const reference = personReference(claims, "remembered-person-jti");

    expect(reference.jti).toBe("remembered-person-jti");
    expect(reference.jti).not.toBe(claims.jti);
    // `ps`, not `iss` — the access server issued the auth token, but
    // the person belongs to the person server's namespace.
    expect(reference.iss).toBe("https://ps.example");
  });
});

describe("verifiability by a person server", () => {
  // The point of publishing: a PS resolves the token's `iss` to
  // metadata, follows `jwks_uri`, and verifies against the key matching
  // the header's `kid`. Without both documents the token is inert.
  it("signs with a key the published JWKS exposes under the header kid", async () => {
    const jwt = await issueResourceToken({
      signer,
      issuer: RESOURCE,
      person: personReference(await person()),
      agentJkt: "jkt",
      scope: "data.read",
    });

    const { keys } = publishJwks([signer]);
    const published = keys.find((k) => k.kid === decode(jwt).header["kid"]);
    expect(published).toBeDefined();
    expect(published).not.toHaveProperty("d");

    // And it actually verifies under that published key.
    const [h, p, sig] = jwt.split(".") as [string, string, string];
    const key = await crypto.subtle.importKey(
      "jwk",
      { ...published, ext: true },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const bytes = Uint8Array.from(
      atob(
        sig
          .replace(/-/g, "+")
          .replace(/_/g, "/")
          .padEnd(sig.length + ((4 - (sig.length % 4)) % 4), "="),
      ),
      (c) => c.charCodeAt(0),
    );
    const ok = await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      bytes,
      new TextEncoder().encode(`${h}.${p}`),
    );
    expect(ok).toBe(true);
  });

  it("builds metadata pointing at the JWKS", () => {
    const document = resourceMetadata({
      issuer: RESOURCE,
      jwksUri: `${RESOURCE}/.well-known/jwks.json`,
      accessMode: "auth-token",
      scopeDescriptions: { "data.read": "Read your documents" },
    });
    expect(document).toEqual({
      issuer: RESOURCE,
      jwks_uri: `${RESOURCE}/.well-known/jwks.json`,
      access_mode: "auth-token",
      scope_descriptions: { "data.read": "Read your documents" },
    });
  });

  // A document whose issuer does not match where it is served is
  // rejected by every verifier, so building one is a mistake worth
  // catching at startup.
  it("refuses an issuer that is not a server identifier", () => {
    expect(() => resourceMetadata({ issuer: "https://api.example/" })).toThrow(AAuthTokenError);
  });

  it("omits unset members rather than emitting null", () => {
    expect(resourceMetadata({ issuer: RESOURCE })).toEqual({ issuer: RESOURCE });
  });
});
