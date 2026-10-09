import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { JwksKeyResolver } from "../src/discovery.js";
import { AAuthTokenError } from "../src/errors.js";
import {
  personIdentity,
  verifyAgentToken,
  verifyAuthToken,
  verifyPersonToken,
} from "../src/tokens.js";
import type { AgentKey, Issuer } from "./harness.js";
import { createAgentKey, createIssuer, DWK, installFetchStub, mintToken } from "./harness.js";

const RESOURCE = "https://api.example";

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

const opts = () => ({ resource: RESOURCE, resolver });

function agentClaims(extra: Record<string, unknown> = {}) {
  return { sub: "aauth:bot@ap.example", cnf: { jwk: agent.publicJwk }, ...extra };
}
function personClaims(extra: Record<string, unknown> = {}) {
  return { aud: RESOURCE, sub: "person-42", cnf: { jwk: agent.publicJwk }, ...extra };
}
function authClaims(extra: Record<string, unknown> = {}) {
  return {
    aud: RESOURCE,
    sub: "person-42",
    ps: ps.url,
    cnf: { jwk: agent.publicJwk },
    ...extra,
  };
}

async function rejects(promise: Promise<unknown>): Promise<AAuthTokenError> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(AAuthTokenError);
    return err as AAuthTokenError;
  }
  throw new Error("expected verification to reject");
}

describe("verifyAgentToken", () => {
  it("accepts a well-formed agent token", async () => {
    const token = await mintToken(ap, { typ: "aa-agent+jwt", claims: agentClaims() });
    const claims = await verifyAgentToken(token, opts());
    expect(claims.sub).toBe("aauth:bot@ap.example");
    expect(claims.iss).toBe(ap.url);
  });

  it("surfaces the optional ps claim, which tells a resource the agent has a person server", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ ps: "https://ps.example" }),
    });
    expect((await verifyAgentToken(token, opts())).ps).toBe("https://ps.example");
  });

  it("preserves unrecognized claims — recipients must ignore, not strip, them", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ attestation_level: "hardware" }),
    });
    expect((await verifyAgentToken(token, opts()))["attestation_level"]).toBe("hardware");
  });

  it("rejects a sub that is not a valid agent identifier", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ sub: "Bot@AP.Example" }),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-claim");
  });

  it("rejects a ps claim that is not a valid server identifier", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ ps: "https://ps.example/" }),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-claim");
  });

  // §Agent Identifiers: "domain is the AP's domain". The domain is what
  // namespaces agent identifiers, so a trusted-but-hostile issuer must
  // not be able to mint identifiers under another provider's name — the
  // token verifies under its own issuer's key, so nothing downstream
  // would catch it.
  it("rejects a sub outside the issuer's namespace", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ sub: "aauth:bot@other-provider.example" }),
    });
    const err = await rejects(verifyAgentToken(token, opts()));
    expect(err.reason).toBe("invalid-claim");
    expect(err.message).toContain("issuer's domain");
  });

  // §Agent Identifiers allows A-Za-z in the local part, case-sensitive:
  // aauth:Agent@x and aauth:agent@x are different agents, and a
  // verifier MUST NOT case-fold — so the mixed-case form is preserved
  // exactly, not repaired.
  it("accepts a mixed-case local part, preserved exactly", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ sub: "aauth:Bot.V2@ap.example" }),
    });
    expect((await verifyAgentToken(token, opts())).sub).toBe("aauth:Bot.V2@ap.example");
  });
});

describe("the wire answer", () => {
  // §Verification step 5: the token in Signature-Key has no body
  // codes — when it fails, the response is 401 with Signature-Error.
  // The error is thrown ready for that wire: code is the
  // Signature-Error value, status is 401, and the finer-grained
  // reason deliberately does not reach the caller.
  it("answers an expired token with expired_jwt at 401", async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ iat: now - 7200, exp: now - 3600 }),
    });
    const err = await rejects(verifyAgentToken(token, opts()));
    expect(err.code).toBe("expired_jwt");
    expect(err.status).toBe(401);
    expect(err.namespace).toBe("urn:ietf:params:sig-error");
  });

  it("collapses claim-level refusals to invalid_jwt", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ sub: "not-an-identifier" }),
    });
    const err = await rejects(verifyAgentToken(token, opts()));
    expect(err.reason).toBe("invalid-claim");
    expect(err.code).toBe("invalid_jwt");
  });
});

describe("verifyPersonToken", () => {
  it("accepts a well-formed person token", async () => {
    const token = await mintToken(ps, { typ: "aa-person+jwt", claims: personClaims() });
    const claims = await verifyPersonToken(token, opts());
    expect(claims.sub).toBe("person-42");
    expect(claims.iss).toBe(ps.url);
  });

  it("carries mission_s256 and tenant when present", async () => {
    const token = await mintToken(ps, {
      typ: "aa-person+jwt",
      claims: personClaims({ mission_s256: "dBjftJeZ4CVP", tenant: "acme" }),
    });
    const claims = await verifyPersonToken(token, opts());
    expect(claims.mission_s256).toBe("dBjftJeZ4CVP");
    expect(claims.tenant).toBe("acme");
  });

  // §Person Token Structure: a person token MUST NOT carry either.
  // Honouring one would be honouring authorization no party granted.
  it.each(["scope", "account"])("rejects a person token carrying %s", async (claim) => {
    const token = await mintToken(ps, {
      typ: "aa-person+jwt",
      claims: personClaims({ [claim]: "data.read" }),
    });
    const err = await rejects(verifyPersonToken(token, opts()));
    expect(err.reason).toBe("invalid-claim");
    expect(err.message).toContain(claim);
  });

  it("rejects a token whose aud names another resource", async () => {
    const token = await mintToken(ps, {
      typ: "aa-person+jwt",
      claims: personClaims({ aud: "https://other.example" }),
    });
    expect((await rejects(verifyPersonToken(token, opts()))).reason).toBe("aud-mismatch");
  });
});

describe("verifyAuthToken", () => {
  it("accepts an auth token from an access server (four-party)", async () => {
    const token = await mintToken(as, {
      typ: "aa-auth+jwt",
      claims: authClaims({ scope: "data.read data.write" }),
    });
    const claims = await verifyAuthToken(token, opts());
    expect(claims.iss).toBe(as.url);
    expect(claims.scope).toBe("data.read data.write");
  });

  it("accepts an auth token from a person server (three-party)", async () => {
    const token = await mintToken(ps, {
      typ: "aa-auth+jwt",
      claims: authClaims({ scope: "data.read" }),
    });
    expect((await verifyAuthToken(token, opts())).iss).toBe(ps.url);
  });

  // The rule this package exists to enforce. A person token and an auth
  // token are otherwise near-identical: same issuer, same audience,
  // same confirmation key. Only `typ` says whether the PS meant to
  // convey identity or authorization.
  it("rejects a person token presented where an auth token is required", async () => {
    const token = await mintToken(ps, { typ: "aa-person+jwt", claims: authClaims() });
    const err = await rejects(verifyAuthToken(token, opts()));
    expect(err.reason).toBe("person-token-as-auth-token");
  });

  it("rejects an auth token with no ps claim", async () => {
    const claims = authClaims();
    delete (claims as Record<string, unknown>)["ps"];
    const token = await mintToken(as, { typ: "aa-auth+jwt", claims });
    expect((await rejects(verifyAuthToken(token, opts()))).reason).toBe("missing-claim");
  });
});

describe("issuer trust", () => {
  // The whole reason this layer exists. `@hellocoop/httpsig` verifies
  // the request signature against `cnf.jwk` and explicitly does not
  // check the issuer's signature over the token — so a token with a
  // forged issuer signature reaches us looking otherwise perfect.
  it("rejects a token whose issuer signature does not verify", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims(),
      tamper: true,
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-signature");
  });

  it("rejects a token signed by a key the issuer does not publish", async () => {
    const impostor = await createIssuer(ap.url, DWK.agent, { kid: ap.kid });
    const token = await mintToken(impostor, { typ: "aa-agent+jwt", claims: agentClaims() });
    // The stub still serves the real AP's JWKS for this issuer, so the
    // impostor's signature cannot verify against the published key.
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-signature");
  });

  it("rejects a token naming a kid the issuer does not publish", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims(),
      kid: "rotated-away",
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("unknown-key");
  });

  it("rejects metadata with no issuer member", async () => {
    restore();
    restore = installFetchStub([ap], {
      overrides: {
        [`${ap.url}/.well-known/${DWK.agent}`]: () =>
          new Response(JSON.stringify({ jwks_uri: `${ap.url}/jwks.json` }), { status: 200 }),
      },
    });
    const token = await mintToken(ap, { typ: "aa-agent+jwt", claims: agentClaims() });
    const err = await rejects(
      verifyAgentToken(token, { resource: RESOURCE, resolver: new JwksKeyResolver() }),
    );
    expect(err.reason).toBe("issuer-missing");
    expect(err.code).toBe("issuer_missing");
    expect(err.message).toContain("missing issuer");
  });

  // Host-poisoned metadata: a document served at one domain claiming to
  // be another's. Without the binding check, its jwks_uri could point
  // at attacker-controlled keys for an impersonated issuer.
  it("rejects metadata whose issuer names a different server", async () => {
    restore();
    restore = installFetchStub([ap], {
      overrides: {
        [`${ap.url}/.well-known/${DWK.agent}`]: () =>
          new Response(
            JSON.stringify({ issuer: "https://evil.example", jwks_uri: `${ap.url}/jwks.json` }),
            { status: 200 },
          ),
      },
    });
    const token = await mintToken(ap, { typ: "aa-agent+jwt", claims: agentClaims() });
    const err = await rejects(
      verifyAgentToken(token, { resource: RESOURCE, resolver: new JwksKeyResolver() }),
    );
    expect(err.reason).toBe("issuer-mismatch");
    expect(err.code).toBe("issuer_mismatch");
    expect(err.message).toContain("evil.example");
  });

  it("rejects an iss that is not a valid server identifier, before fetching anything", async () => {
    const log: string[] = [];
    restore();
    restore = installFetchStub([ap], { log });
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ iss: "https://ap.example/tenant" }),
    });
    const err = await rejects(
      verifyAgentToken(token, { resource: RESOURCE, resolver: new JwksKeyResolver() }),
    );
    expect(err.reason).toBe("invalid-issuer");
    expect(log).toHaveLength(0);
  });
});

describe("typ and dwk binding", () => {
  it("rejects a token whose dwk does not match its typ", async () => {
    // An agent token pointing key discovery at the person-server
    // document would resolve keys from the wrong role entirely.
    const misdirected = await createIssuer(ap.url, DWK.person);
    const token = await mintToken(misdirected, {
      typ: "aa-agent+jwt",
      claims: agentClaims(),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("dwk-mismatch");
  });

  it("accepts either dwk on an auth token, since a PS or an AS may issue one", async () => {
    for (const issuer of [ps, as]) {
      const token = await mintToken(issuer, { typ: "aa-auth+jwt", claims: authClaims() });
      await expect(verifyAuthToken(token, opts())).resolves.toBeDefined();
    }
  });

  it("rejects an agent token presented as a person token", async () => {
    const token = await mintToken(ap, { typ: "aa-agent+jwt", claims: personClaims() });
    expect((await rejects(verifyPersonToken(token, opts()))).reason).toBe("unexpected-type");
  });
});

describe("lifetime", () => {
  it("rejects an expired token", async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ iat: now - 7200, exp: now - 3600 }),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("expired");
  });

  // §Token Endpoint Error Codes: a fast issuer clock is its own code,
  // because the remedy is waiting, not refreshing.
  it("rejects a token issued in the future as clock skew", async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ iat: now + 3600, exp: now + 7200 }),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("clock-skew");
  });

  it("tolerates an iat ahead of our clock within the window", async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ iat: now + 30, exp: now + 3600 }),
    });
    await expect(verifyAgentToken(token, { ...opts(), clockSkewSec: 60 })).resolves.toBeDefined();
  });

  // §Common JWT Verification defines no clock-skew tolerance for exp:
  // a token expired by one second is expired, whatever the window.
  it("gives exp no skew tolerance", async () => {
    const now = Math.floor(Date.now() / 1000);
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ iat: now - 3620, exp: now - 20 }),
    });
    expect((await rejects(verifyAgentToken(token, { ...opts(), clockSkewSec: 60 }))).reason).toBe(
      "expired",
    );
  });
});

describe("cnf.jwk", () => {
  it("rejects a token with no cnf claim", async () => {
    const claims = agentClaims();
    delete (claims as Record<string, unknown>)["cnf"];
    const token = await mintToken(ap, { typ: "aa-agent+jwt", claims });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-confirmation");
  });

  // §Request-Context Binding: a JWK missing the members its kty
  // requires is rejected as structurally incomplete, before any attempt
  // to decode it as key material.
  it("rejects an OKP confirmation key missing x", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ cnf: { jwk: { kty: "OKP", crv: "Ed25519", alg: "Ed25519" } } }),
    });
    const err = await rejects(verifyAgentToken(token, opts()));
    expect(err.reason).toBe("invalid-confirmation");
    expect(err.message).toContain("x");
  });

  it("rejects an EC confirmation key missing y", async () => {
    const { y, ...withoutY } = (await createAgentKey("ES256")).publicJwk as Record<string, unknown>;
    void y;
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ cnf: { jwk: withoutY } }),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-confirmation");
  });

  // §Signature Algorithms forbids the polymorphic identifier: a
  // verifier reading only `alg` cannot tell Ed25519 from Ed448.
  it("rejects a confirmation key using the polymorphic EdDSA identifier", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ cnf: { jwk: { ...agent.publicJwk, alg: "EdDSA" } } }),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-confirmation");
  });

  it("rejects a confirmation key with no alg", async () => {
    const { alg, ...withoutAlg } = agent.publicJwk as Record<string, unknown>;
    void alg;
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ cnf: { jwk: withoutAlg } }),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-confirmation");
  });

  it("rejects a symmetric confirmation key", async () => {
    const token = await mintToken(ap, {
      typ: "aa-agent+jwt",
      claims: agentClaims({ cnf: { jwk: { kty: "oct", k: "c2VjcmV0", alg: "HS256" } } }),
    });
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("invalid-confirmation");
  });
});

describe("malformed input", () => {
  it.each([
    ["not a JWT", "nope"],
    ["two segments", "aaa.bbb"],
    ["non-base64url header", "!!!.eyJ9.sig"],
  ])("rejects %s", async (_label, token) => {
    expect((await rejects(verifyAgentToken(token, opts()))).reason).toBe("malformed");
  });
});

describe("personIdentity", () => {
  // §Person Token Verification: `sub` is unique within the issuer, not
  // globally, so a resource must key records by the pair.
  it("returns the (iss, sub) pair a resource must key records by", async () => {
    const token = await mintToken(ps, { typ: "aa-person+jwt", claims: personClaims() });
    expect(personIdentity(await verifyPersonToken(token, opts()))).toEqual({
      issuer: "https://ps.example",
      subject: "person-42",
    });
  });
});
