/**
 * Integration tests for the AAuth scheme.
 *
 * Every request here is signed by `@hellocoop/httpsig`'s own signer and
 * verified through the real discovery chain, so these exercise the wire
 * format the library actually emits rather than a hand-built imitation.
 *
 * The harness is shared with `@keycardai/aauth` rather than duplicated:
 * the token-minting and key-generation code is the part where a subtle
 * divergence between the two suites would let a bug hide.
 */

import { JwksKeyResolver, parseRequirement } from "@keycardai/aauth";
import { createAuth, ForbiddenError, UnauthorizedError } from "@keycardai/auth-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AgentKey, Issuer } from "../../aauth/test/harness.js";
import {
  createAgentKey,
  createIssuer,
  DWK,
  installFetchStub,
  mintToken,
  signRequest,
} from "../../aauth/test/harness.js";
import { aauth } from "../src/aauth.js";
import type { AAuthCredential } from "../src/aauth.js";

const RESOURCE = "https://api.example";
const URL_UNDER_TEST = "https://api.example/v1/things";

type Subject = { id: string };

let ap: Issuer;
let ps: Issuer;
let as: Issuer;
let agent: AgentKey;
let restore: () => void;
let resolver: JwksKeyResolver;

beforeEach(async () => {
  ap = await createIssuer("https://ap.example", DWK.agent);
  ps = await createIssuer("https://ps.example", DWK.person);
  as = await createIssuer("https://as.example", DWK.access);
  agent = await createAgentKey();
  restore = installFetchStub([ap, ps, as]);
  resolver = new JwksKeyResolver();
});

afterEach(() => restore());

function scheme(options: Partial<Parameters<typeof aauth<Subject, AAuthCredential>>[0]> = {}) {
  return aauth<Subject, AAuthCredential>({
    resource: RESOURCE,
    resolver,
    verify: async (credential) => ({ subject: { id: credential.claims.sub }, context: credential }),
    ...options,
  });
}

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

/** Run a request through the core middleware with this scheme mounted. */
async function run(
  s: ReturnType<typeof scheme>,
  request: Request,
  handler: () => Response = () => new Response("ok"),
): Promise<Response> {
  const auth = createAuth<Subject>({ onError: () => undefined });
  return auth.authenticate([s], async () => handler())(request);
}

async function thrownFrom(request: Request, s: ReturnType<typeof scheme>): Promise<unknown> {
  try {
    await s.authenticate(request);
  } catch (err) {
    return err;
  }
  throw new Error("expected authenticate to throw");
}

describe("agent identity access", () => {
  it("authenticates a signed request presenting an agent token", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
    });
    const res = await run(scheme(), request);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("ok");
  });

  it("hands the verified credential to verify, discriminated by token type", async () => {
    const verify = vi.fn(async (c: AAuthCredential) => ({ subject: { id: c.claims.sub } }));
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() });
    await run(scheme({ verify }), request);

    const credential = verify.mock.calls[0]![0];
    expect(credential.type).toBe("agent");
    expect(credential.claims.sub).toBe("aauth:bot@ap.example");
    // The thumbprint of the key that actually signed the request.
    expect(credential.jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it("surfaces the subject downstream through the auth context", async () => {
    const auth = createAuth<Subject>();
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() });
    const res = await auth.authenticate([scheme()], async () => Response.json(auth.getSubject()))(
      request,
    );
    expect(await res.json()).toEqual({ id: "aauth:bot@ap.example" });
  });
});

describe("no credentials", () => {
  // The fast path: a caller not speaking AAuth is not an error, and the
  // scheme abstains rather than allocating a throw.
  it("abstains when the request carries no signature headers", async () => {
    const result = await scheme().authenticate(new Request(URL_UNDER_TEST));
    expect(result).toBeUndefined();
  });

  it("challenges with the required token type when nothing was presented", async () => {
    const res = await run(scheme(), new Request(URL_UNDER_TEST));
    expect(res.status).toBe(401);
    expect(parseRequirement(res.headers.get("aauth-requirement"))).toEqual({
      requirement: "agent-token",
    });
  });

  it("challenges with person-token when that is what the resource requires", async () => {
    const res = await run(scheme({ accept: ["person-token"] }), new Request(URL_UNDER_TEST));
    expect(parseRequirement(res.headers.get("aauth-requirement"))).toEqual({
      requirement: "person-token",
    });
  });

  it("challenges with auth-token when accept and require differ", async () => {
    const res = await run(
      scheme({ accept: ["agent-token", "auth-token"], require: "auth-token" }),
      new Request(URL_UNDER_TEST),
    );
    expect(parseRequirement(res.headers.get("aauth-requirement"))).toEqual({
      requirement: "auth-token",
    });
  });

  // §Requirement Responses: AAuth never conveys its own requirements
  // via WWW-Authenticate.
  it("never emits WWW-Authenticate", async () => {
    const res = await run(scheme(), new Request(URL_UNDER_TEST));
    expect(res.headers.get("www-authenticate")).toBeNull();
  });

  it("treats a partial set of signature headers as a failure, not an abstention", async () => {
    const request = new Request(URL_UNDER_TEST, {
      headers: { "signature-input": 'sig=("@method");created=1' },
    });
    const res = await run(scheme(), request);
    expect(res.status).toBe(401);
    expect(res.headers.get("signature-error")).toContain("invalid_request");
  });
});

describe("covered components", () => {
  // §Verification step 2 runs before key resolution, so a signature
  // missing a mandated component costs us no outbound fetch.
  it("rejects a signature that omits a mandated component, before any fetch", async () => {
    const log: string[] = [];
    restore();
    restore = installFetchStub([ap], { log });

    // `signature-key` stays covered so the header is actually emitted —
    // omitting it would trip the missing-header check at step 1 and
    // never reach the component check this test is about.
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
      components: ["@method", "@authority", "signature-key"],
    });
    const res = await run(scheme(), request);

    expect(res.status).toBe(401);
    const error = res.headers.get("signature-error") ?? "";
    expect(error).toContain("invalid_input");
    // The error names what went wrong; required_input names what would work.
    expect(error).toContain("@path");
    expect(error).toContain("signature-key");
    expect(log).toHaveLength(0);
  });

  it("enforces additionalComponents on top of the mandated four", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
    });
    const res = await run(scheme({ additionalComponents: ["content-digest"] }), request);
    expect(res.headers.get("signature-error")).toContain("invalid_input");
  });

  it("accepts a body-carrying request whose signature covers content-digest", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
      method: "POST",
      body: JSON.stringify({ hello: "world" }),
      headers: { "content-type": "application/json" },
      components: [
        "@method",
        "@authority",
        "@path",
        "content-type",
        "content-digest",
        "signature-key",
      ],
    });
    const res = await run(scheme({ additionalComponents: ["content-digest"] }), request);
    expect(res.status).toBe(200);
  });

  // The core middleware passes the original Request downstream, so the
  // scheme must not drain a body it reads to validate the digest.
  it("leaves the body readable for the downstream handler", async () => {
    const body = JSON.stringify({ hello: "world" });
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
      method: "POST",
      body,
      headers: { "content-type": "application/json" },
      components: [
        "@method",
        "@authority",
        "@path",
        "content-type",
        "content-digest",
        "signature-key",
      ],
    });

    const auth = createAuth<Subject>();
    const res = await auth.authenticate(
      [scheme({ additionalComponents: ["content-digest"] })],
      async (req) => new Response(await req.text()),
    )(request);
    expect(await res.text()).toBe(body);
  });
});

describe("signature verification", () => {
  it("rejects a request signed by a key other than the token's cnf.jwk", async () => {
    const other = await createAgentKey();
    const request = await signRequest(URL_UNDER_TEST, {
      key: other,
      token: await agentToken(),
    });
    const res = await run(scheme(), request);
    expect(res.status).toBe(401);
    expect(res.headers.get("signature-error")).toContain("invalid_signature");
  });

  it("rejects a tampered request", async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() });
    // Same signature, different path — @path is a mandated covered
    // component precisely so this fails.
    const moved = new Request("https://api.example/v1/other", { headers: request.headers });
    const res = await run(scheme(), moved);
    expect(res.status).toBe(401);
    expect(res.headers.get("signature-error")).toContain("invalid_signature");
  });

  it("declines an algorithm outside the accepted set and says what would work", async () => {
    const es256Agent = await createAgentKey("ES256");
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: { sub: "aauth:bot@ap.example", cnf: { jwk: es256Agent.publicJwk } },
    });
    const request = await signRequest(URL_UNDER_TEST, { key: es256Agent, token });

    const res = await run(scheme({ algorithms: ["Ed25519"] }), request);
    expect(res.status).toBe(401);
    expect(res.headers.get("signature-error")).toContain("unsupported_algorithm");
    expect(res.headers.get("accept-signature-alg")).toBe("Ed25519");
  });

  it("accepts ES256 when the resource allows it", async () => {
    const es256Agent = await createAgentKey("ES256");
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: { sub: "aauth:bot@ap.example", cnf: { jwk: es256Agent.publicJwk } },
    });
    const request = await signRequest(URL_UNDER_TEST, { key: es256Agent, token });
    expect((await run(scheme(), request)).status).toBe(200);
  });
});

describe("issuer trust", () => {
  // The division of labour that motivates this package. httpsig
  // verifies the request against cnf.jwk and explicitly does not check
  // the issuer's signature over the token, so a forged token produces a
  // perfectly valid HTTP signature and must be caught here.
  it("rejects a token whose issuer signature is forged", async () => {
    const forged = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: { sub: "aauth:bot@ap.example", cnf: { jwk: agent.publicJwk } },
      tamper: true,
    });
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: forged });
    const res = await run(scheme(), request);
    expect(res.status).toBe(401);
    expect(await res.text()).toBe("");
  });

  it("rejects a self-minted token from an issuer that publishes no matching key", async () => {
    const impostor = await createIssuer("https://evil.example", DWK.agent);
    restore();
    restore = installFetchStub([ap, impostor]);
    const token = await mintToken(impostor, {
      typ: "aa-agent+jwt",
      claims: { sub: "aauth:bot@evil.example", cnf: { jwk: agent.publicJwk } },
    });
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token });
    // It verifies — evil.example really does publish this key. The
    // point is that the resource now knows the agent's provider is
    // evil.example and can refuse on identity.
    const verify = vi.fn(async (c: AAuthCredential) =>
      c.claims.iss === "https://ap.example" ? { subject: { id: c.claims.sub } } : null,
    );
    expect((await run(scheme({ verify }), request)).status).toBe(401);
  });
});

describe("token type selection", () => {
  it("accepts a person token when the resource is in person-identity mode", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await personToken({ tenant: "acme" }),
    });
    const verify = vi.fn(async (c: AAuthCredential) => ({ subject: { id: c.claims.sub } }));
    expect((await run(scheme({ accept: ["person-token"], verify }), request)).status).toBe(200);
    expect(verify.mock.calls[0]![0].type).toBe("person");
  });

  it("accepts an auth token and surfaces its scope", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await authToken(as, { scope: "data.read data.write" }),
    });
    const verify = vi.fn(async (c: AAuthCredential) => ({ subject: { id: c.claims.sub } }));
    await run(scheme({ accept: ["auth-token"], verify }), request);

    const credential = verify.mock.calls[0]![0];
    expect(credential.type).toBe("auth");
    if (credential.type === "auth") expect(credential.claims.scope).toBe("data.read data.write");
  });

  // §Person Token Is Not Authorization. Only typ distinguishes the two,
  // and treating identity as authorization would make every person
  // token a universal grant.
  it("refuses a person token where the resource requires an auth token", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await personToken(),
    });
    const res = await run(scheme({ accept: ["auth-token"] }), request);
    expect(res.status).toBe(401);
    expect(parseRequirement(res.headers.get("aauth-requirement"))).toEqual({
      requirement: "auth-token",
    });
  });

  it("refuses an agent token at a resource that accepts only auth tokens", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
    });
    expect((await run(scheme({ accept: ["auth-token"] }), request)).status).toBe(401);
  });

  it("accepts more than one token type on the same endpoint", async () => {
    const s = scheme({ accept: ["agent-token", "auth-token"] });
    for (const token of [await agentToken(), await authToken(ps)]) {
      const request = await signRequest(URL_UNDER_TEST, { key: agent, token });
      expect((await run(s, request)).status).toBe(200);
    }
  });

  it("rejects a token whose aud names another resource", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await personToken({ aud: "https://other.example" }),
    });
    expect((await run(scheme({ accept: ["person-token"] }), request)).status).toBe(401);
  });
});

describe("session tokens", () => {
  it("surfaces a signature-bound session token to verify", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
      headers: { authorization: "AAuth session-abc123" },
      components: ["@method", "@authority", "@path", "authorization", "signature-key"],
    });
    const verify = vi.fn(async (c: AAuthCredential) => ({ subject: { id: c.claims.sub } }));
    await run(scheme({ verify }), request);
    expect(verify.mock.calls[0]![0].session).toBe("session-abc123");
  });

  // Without this the session token is a plain bearer token: anyone who
  // captured it could replay it.
  it("rejects a session token the signature did not cover", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
      headers: { authorization: "AAuth session-abc123" },
    });
    const res = await run(scheme(), request);
    expect(res.status).toBe(401);
    expect(res.headers.get("signature-error")).toContain("invalid_request");
  });

  it("ignores another scheme's Authorization header", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
      headers: { authorization: "Bearer unrelated" },
    });
    const verify = vi.fn(async (c: AAuthCredential) => ({ subject: { id: c.claims.sub } }));
    expect((await run(scheme({ verify }), request)).status).toBe(200);
    expect(verify.mock.calls[0]![0].session).toBeUndefined();
  });
});

describe("capabilities", () => {
  it("passes declared capabilities to verify", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
      headers: { "aauth-capabilities": "interaction, payment" },
    });
    const verify = vi.fn(async (c: AAuthCredential) => ({ subject: { id: c.claims.sub } }));
    await run(scheme({ verify }), request);
    expect([...verify.mock.calls[0]![0].capabilities]).toEqual(["interaction", "payment"]);
  });

  it("assumes none when the header is absent", async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() });
    const verify = vi.fn(async (c: AAuthCredential) => ({ subject: { id: c.claims.sub } }));
    await run(scheme({ verify }), request);
    expect(verify.mock.calls[0]![0].capabilities.size).toBe(0);
  });
});

describe("verify callback outcomes", () => {
  it("challenges when verify returns null", async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() });
    const res = await run(scheme({ verify: async () => null }), request);
    expect(res.status).toBe(401);
    expect(res.headers.get("aauth-requirement")).toBe("requirement=agent-token");
  });

  it("propagates an UnauthorizedError thrown by verify", async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() });
    const err = await thrownFrom(
      request,
      scheme({
        verify: async () => {
          throw new UnauthorizedError("agent is not enrolled");
        },
      }),
    );
    expect(err).toBeInstanceOf(UnauthorizedError);
  });

  // §Verification: a 403 denies access after the signature verified.
  // Authentication succeeded, so none of the signature-error or
  // negotiation headers belong on it — and no requirement either, since
  // no credential the agent could fetch would change the answer.
  it("emits a bare 403 with no signature or requirement headers", async () => {
    const auth = createAuth<Subject>();
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() });
    const res = await auth.authenticate([scheme()], async () => {
      throw new ForbiddenError("not permitted");
    })(request);

    expect(res.status).toBe(403);
    for (const header of [
      "signature-error",
      "accept-signature-scheme",
      "accept-signature-alg",
      "aauth-requirement",
    ]) {
      expect(res.headers.get(header)).toBeNull();
    }
  });
});

describe("composition with other schemes", () => {
  it("contributes AAuth-Requirement alongside another scheme's WWW-Authenticate", async () => {
    const bearerLike = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, { status: 401, headers: { "WWW-Authenticate": 'Bearer realm="api"' } }),
    };
    const auth = createAuth<Subject>();
    const res = await auth.authenticate(
      [bearerLike, scheme()],
      async () => new Response("ok"),
    )(new Request(URL_UNDER_TEST));

    expect(res.status).toBe(401);
    expect(res.headers.get("www-authenticate")).toBe('Bearer realm="api"');
    expect(res.headers.get("aauth-requirement")).toBe("requirement=agent-token");
  });
});

describe("configuration", () => {
  it("rejects an empty accept list at construction", () => {
    expect(() => scheme({ accept: [] })).toThrow(/at least one token type/);
  });
});

describe("resource token issuance", () => {
  let signer: Awaited<ReturnType<typeof makeSigner>>;

  async function makeSigner() {
    const { generateKeyPair } = await import("@hellocoop/httpsig");
    const { createResourceSigner } = await import("@keycardai/aauth");
    const kp = await generateKeyPair({ algorithm: "Ed25519" });
    return createResourceSigner({
      kid: "resource-1",
      privateKey: kp.privateKey,
      publicJwk: kp.publicKey,
    });
  }

  beforeEach(async () => {
    signer = await makeSigner();
  });

  const issuing = (overrides: Record<string, unknown> = {}) =>
    scheme({
      accept: ["auth-token"],
      require: "auth-token",
      resourceToken: { signer, scope: ["data.read"], ...overrides },
    } as never);

  function resourceTokenFrom(res: Response): Record<string, unknown> {
    const requirement = parseRequirement(res.headers.get("aauth-requirement"));
    expect(requirement?.requirement).toBe("auth-token");
    const raw = requirement?.params?.["resource-token"];
    expect(typeof raw).toBe("string");
    const payload = (raw as string).split(".")[1]!;
    return JSON.parse(
      Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString(),
    );
  }

  // The flow the protocol is built around: identity in, authorization
  // request out.
  it("answers a person token with an auth-token challenge carrying a resource token", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await personToken(),
    });
    const res = await run(issuing(), request);

    expect(res.status).toBe(401);
    expect(resourceTokenFrom(res)).toMatchObject({
      iss: RESOURCE,
      dwk: "aauth-resource.json",
      aud: "https://ps.example",
      ps: "https://ps.example",
      sub: "person-42",
      scope: "data.read",
    });
  });

  it("binds the resource token to the key that signed the request", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await personToken(),
    });
    const claims = resourceTokenFrom(await run(issuing(), request));
    const { calculateThumbprint } = await import("@hellocoop/httpsig");
    expect(claims["agent_jkt"]).toBe(await calculateThumbprint(agent.publicJwk));
  });

  it("names the person token it verified in presented_jti", async () => {
    const token = await personToken();
    const presented = JSON.parse(
      Buffer.from(token.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString(),
    );
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token });
    const claims = resourceTokenFrom(await run(issuing(), request));
    expect(claims["presented_jti"]).toBe(presented.jti);
  });

  it("carries the mission forward so the PS can detect stripping", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await personToken({ mission_s256: "dBjftJeZ4CVP", tenant: "acme" }),
    });
    const claims = resourceTokenFrom(await run(issuing(), request));
    expect(claims["mission_s256"]).toBe("dBjftJeZ4CVP");
    expect(claims["tenant"]).toBe("acme");
  });

  it("scopes per request when scope is a function", async () => {
    const request = await signRequest("https://api.example/v1/things", {
      key: agent,
      token: await personToken(),
    });
    const claims = resourceTokenFrom(
      await run(
        issuing({ scope: (req: Request) => new URL(req.url).pathname.slice(1).split("/") }),
        request,
      ),
    );
    expect(claims["scope"]).toBe("v1 things");
  });

  it("audiences the access server in four-party mode", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await personToken(),
    });
    const claims = resourceTokenFrom(
      await run(issuing({ audience: "https://as.example" }), request),
    );
    expect(claims["aud"]).toBe("https://as.example");
    expect(claims["ps"]).toBe("https://ps.example");
  });

  // §Resource Access and Resource Tokens: a resource MUST have verified
  // a person token before issuing one, and MUST challenge for a person
  // token when it has not. An agent token cannot name a person, so
  // there is nothing to issue against.
  it("challenges for a person token when none has been verified", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
    });
    const res = await run(issuing(), request);
    expect(parseRequirement(res.headers.get("aauth-requirement"))).toEqual({
      requirement: "person-token",
    });
  });

  it("challenges for a person token when no credentials were sent at all", async () => {
    const res = await run(issuing(), new Request(URL_UNDER_TEST));
    expect(parseRequirement(res.headers.get("aauth-requirement"))).toEqual({
      requirement: "person-token",
    });
  });

  // Without a signer there is no token to enclose, so the old degraded
  // behaviour stands rather than silently pretending.
  it("emits a bare auth-token requirement when issuance is not configured", async () => {
    const res = await run(
      scheme({ accept: ["auth-token"], require: "auth-token" }),
      new Request(URL_UNDER_TEST),
    );
    expect(parseRequirement(res.headers.get("aauth-requirement"))).toEqual({
      requirement: "auth-token",
    });
  });

  it("serves an auth token normally once the agent returns with one", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await authToken(ps, { scope: "data.read" }),
    });
    expect((await run(issuing(), request)).status).toBe(200);
  });

  it("refuses to configure issuance without accepting auth tokens", async () => {
    expect(() =>
      scheme({ accept: ["person-token"], resourceToken: { signer, scope: "data.read" } } as never),
    ).toThrow(/accept.*auth-token/);
  });
});

describe("draft-10 challenge ladder", () => {
  let signer: Awaited<ReturnType<typeof mkSigner>>;

  async function mkSigner() {
    const { generateKeyPair } = await import("@hellocoop/httpsig");
    const { createResourceSigner } = await import("@keycardai/aauth");
    const kp = await generateKeyPair({ algorithm: "Ed25519" });
    return createResourceSigner({
      kid: "resource-1",
      privateKey: kp.privateKey,
      publicJwk: kp.publicKey,
    });
  }

  beforeEach(async () => {
    signer = await mkSigner();
  });

  const d10 = (overrides: Record<string, unknown> = {}) =>
    scheme({
      draft: "10",
      accept: ["auth-token"],
      require: "auth-token",
      resourceToken: { signer, scope: ["data.read"], ...overrides },
    } as never);

  function resourceTokenFrom(res: Response): Record<string, unknown> {
    const raw = parseRequirement(res.headers.get("aauth-requirement"))?.params?.["resource-token"];
    expect(typeof raw).toBe("string");
    return JSON.parse(Buffer.from((raw as string).split(".")[1]!, "base64url").toString());
  }

  // Difference 3, the headline. The same request that the editor's
  // draft answers with `person-token` is answered here with the
  // resource token itself — one round trip shorter.
  it("issues a resource token straight off an agent token", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken({ ps: "https://ps.example" }),
    });
    const res = await run(d10(), request);

    expect(res.status).toBe(401);
    const claims = resourceTokenFrom(res);
    expect(claims["agent"]).toBe("aauth:bot@ap.example");
    expect(claims["aud"]).toBe("https://ps.example");
    expect(claims).not.toHaveProperty("ps");
    expect(claims).not.toHaveProperty("sub");
  });

  it("takes the audience from the agent token's ps claim", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken({ ps: "https://other-ps.example" }),
    });
    expect(resourceTokenFrom(await run(d10(), request))["aud"]).toBe("https://other-ps.example");
  });

  it("prefers a configured access server over the agent's ps", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken({ ps: "https://ps.example" }),
    });
    const claims = resourceTokenFrom(await run(d10({ audience: "https://as.example" }), request));
    expect(claims["aud"]).toBe("https://as.example");
  });

  // Difference 10: agent-asserted, straight off a request header.
  it("copies the mission from the AAuth-Mission request header", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken({ ps: "https://ps.example" }),
      headers: { "aauth-mission": 'approver="https://ps.example", s256="dBjftJeZ4CVP"' },
    });
    expect(resourceTokenFrom(await run(d10(), request))["mission"]).toEqual({
      approver: "https://ps.example",
      s256: "dBjftJeZ4CVP",
    });
  });

  it("cannot issue when the agent names no ps and no access server is configured", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken(),
    });
    // No audience to address the token to, so no resource token — but
    // still a 401 rather than a 500.
    const res = await run(d10(), request);
    expect(res.status).toBe(401);
  });

  it("serves a -10 auth token that carries scope and no sub", async () => {
    const raw = await mintToken(as, {
      typ: "aa-auth+jwt",
      claims: {
        aud: RESOURCE,
        agent: "aauth:bot@ap.example",
        scope: "data.read",
        cnf: { jwk: agent.publicJwk },
      },
    });
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: raw });
    const verify = vi.fn(async () => ({ id: "anon" }));
    const s = scheme({
      draft: "10",
      accept: ["auth-token"],
      resourceToken: { signer, scope: ["data.read"] },
      verify,
    } as never);

    expect((await run(s, request)).status).toBe(200);
    const credential = verify.mock.calls[0]![0] as AAuthCredential;
    expect(credential.draft).toBe("10");
    expect(credential.type === "auth" && credential.claims.sub).toBeUndefined();
  });

  // The same agent token under the editor's draft takes the longer
  // route, because a resource must learn the person from a party that
  // verified them rather than from the agent.
  it("differs from the editor's draft on the same request", async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await agentToken({ ps: "https://ps.example" }),
    });
    const editor = scheme({
      accept: ["auth-token"],
      require: "auth-token",
      resourceToken: { signer, scope: ["data.read"] },
    } as never);
    expect(parseRequirement((await run(editor, request)).headers.get("aauth-requirement"))).toEqual(
      { requirement: "person-token" },
    );
  });

  it("credentials report the draft they were verified under", async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() });
    const verify = vi.fn(async (c: AAuthCredential) => ({ id: c.claims.sub ?? "anon" }));
    await run(scheme({ verify }), request);
    expect(verify.mock.calls[0]![0].draft).toBe("editor");
  });
});
