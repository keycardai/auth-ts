/**
 * Tests for the AAuth via plugin — `aauthVia` mapping verified
 * credentials onto via's `Entity` / `AuthContext` pair.
 *
 * The cases drive genuinely signed requests through the core
 * middleware using the harness `@keycardai/aauth` shares: the mapping
 * from a verified credential to an `Entity` is the part this module
 * owns, and mapping the wrong claim is exactly the kind of bug a
 * stubbed verifier would hide. (Scheme *selection* — how plugins ride
 * `via`'s `schemes` array — is `@keycardai/auth-via`'s own test
 * surface.)
 */

import { createAuth } from "@keycardai/auth-core";
import { via } from "@keycardai/auth-via";
import type { AuthContext, Entity } from "@keycardai/auth-via";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { AgentKey, Issuer } from "../../aauth/test/harness.js";
import {
  createAgentKey,
  createIssuer,
  DWK,
  installFetchStub,
  mintToken,
  signRequest,
} from "../../aauth/test/harness.js";
import { aauthVia } from "../src/index.js";
import type { ViaAAuthOptions } from "../src/index.js";

const RESOURCE = "https://api.example";
const URL_UNDER_TEST = "https://api.example/v1/things";

let ap: Issuer;
let ps: Issuer;
let as: Issuer;
let agent: AgentKey;
let restore: () => void;

beforeEach(async () => {
  ap = await createIssuer("https://ap.example", DWK.agent);
  ps = await createIssuer("https://ps.example", DWK.person);
  as = await createIssuer("https://as.example", DWK.access);
  agent = await createAgentKey();
  restore = installFetchStub([ap, ps, as]);
});

afterEach(() => restore());

/**
 * Run a request through the middleware with the plugin mounted and
 * hand back what landed on the store — the whole observable surface
 * of the mapping.
 */
async function resolve(
  request: Request,
  options: ViaAAuthOptions = {},
): Promise<{ status: number; subject?: Entity; context?: AuthContext }> {
  const auth = createAuth<Entity, AuthContext>();
  let captured: { subject: Entity; context: AuthContext | undefined } | undefined;
  const res = await auth.authenticate(
    via({ resource: RESOURCE, schemes: [aauthVia(options)] }),
    async () => {
      captured = { subject: auth.subject(), context: auth.context() };
      return new Response("ok");
    },
  )(request);
  return {
    status: res.status,
    ...(captured && {
      subject: captured.subject,
      ...(captured.context && { context: captured.context }),
    }),
  };
}

describe("AAuth credentials map onto Entity and AuthContext", () => {
  const agentToken = (claims: Record<string, unknown> = {}) =>
    mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: { sub: "aauth:bot@ap.example", cnf: { jwk: agent.publicJwk }, ...claims },
    });

  const personToken = (claims: Record<string, unknown> = {}) =>
    mintToken(ps, {
      typ: "aa-person+jwt",
      claims: { aud: RESOURCE, sub: "person-42", cnf: { jwk: agent.publicJwk }, ...claims },
    });

  const authToken = (issuer: Issuer, claims: Record<string, unknown> = {}) =>
    mintToken(issuer, {
      typ: "aa-auth+jwt",
      claims: {
        aud: RESOURCE,
        sub: "person-42",
        ps: ps.url,
        cnf: { jwk: agent.publicJwk },
        ...claims,
      },
    });

  it("resolves an agent token to an agent Entity", async () => {
    const token = await agentToken();
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token,
      headers: { "aauth-capabilities": "interaction, payment" },
    });
    const { status, subject, context } = await resolve(request);

    expect(status).toBe(200);
    // The id is the agent identifier verbatim — stable across the
    // agent's key rotations, never decomposed into its local part —
    // and the structured form rides on `identifiers`.
    expect(subject).toEqual({
      type: "agent",
      id: "aauth:bot@ap.example",
      identifiers: [{ format: "aauth", uri: "aauth:bot@ap.example" }],
    });
    // The mechanism, not the profile: an RFC 9421 signature whose key
    // arrived via the `jwt` Signature-Key scheme — AAuth is the trust
    // profile on top, a scheme in neither registry.
    expect(context?.protocol).toBe("signature");
    expect(context?.scheme).toBe("jwt");
    // Possession: the key that actually signed this request.
    expect(context?.proof?.jwkThumbprint).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(context?.proof?.publicKey).toMatchObject({ kty: "OKP" });
    expect(context?.proof?.createdAt).toBeInstanceOf(Date);
    // The presented token, verbatim — what a delegation chain forwards.
    expect(context?.token).toBe(token);
    expect(context?.issuer).toBe(ap.url);
    // An agent acts on its own behalf, so the client IS the subject.
    expect(context?.client).toEqual(subject);
    // Identity, never authorization.
    expect(context?.scope).toEqual([]);
    // Declared, not granted — carried for what it is.
    expect(context?.capabilities).toEqual(new Set(["interaction", "payment"]));
    expect(context?.expiresAt).toBeInstanceOf(Date);
  });

  // §Person Token Verification: `sub` is unique only within its
  // issuer, so the `iss_sub` identifier carries both halves.
  it("resolves a person token to a user Entity with an iss_sub identifier", async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await personToken() });
    const { status, subject, context } = await resolve(request, { accept: ["person-token"] });

    expect(status).toBe(200);
    expect(subject).toEqual({
      type: "user",
      // The id is `sub` as the person server minted it; the issuer
      // qualification lives on the identifier.
      id: "person-42",
      identifiers: [{ format: "iss_sub", iss: ps.url, sub: "person-42" }],
    });
    expect(context?.scope).toEqual([]);
    // AAuth keeps the agent identifier out of person and auth tokens,
    // so there is nothing to report.
    expect(context?.client).toBeUndefined();
  });

  it("resolves an auth token to a user Entity and surfaces its scope", async () => {
    const token = await authToken(as, { scope: "data.read data.write" });
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token });
    const { status, subject, context } = await resolve(request, { accept: ["auth-token"] });

    expect(status).toBe(200);
    // Four-party: the access server vouches, but the person belongs
    // to the person server's namespace — the identifier's `iss` is
    // the `ps` claim, not the token's `iss`.
    expect(context?.issuer).toBe(as.url);
    expect(subject?.id).toBe("person-42");
    expect(subject?.identifiers).toEqual([{ format: "iss_sub", iss: ps.url, sub: "person-42" }]);
    expect(context?.scope).toEqual(["data.read", "data.write"]);
    expect(context?.token).toBe(token);
  });
});
