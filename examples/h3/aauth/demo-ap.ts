/**
 * Agent-side configuration for the example.
 *
 * The agent provider is a separate service: the agent enrolls with it,
 * proves itself by some platform-specific mechanism, and receives an
 * agent token binding its signing key to an `aauth:local@domain`
 * identifier. The resource never asks the agent about keys — it
 * discovers them at `{iss}/.well-known/aauth-agent.json` over HTTPS.
 *
 * That discovery is now a real network fetch. This file used to export
 * an `apFetch` that answered it from memory, which made the example
 * self-contained at the cost of a nasty failure mode: any URL the stub
 * did not recognize came back as a synthetic `404`, indistinguishable
 * from a real one and pointing at a URL that was perfectly correct. It
 * is gone.
 *
 * What remains is the self-hosted-agent-provider case: an agent that
 * signs its own agent tokens, which is a legitimate AAuth deployment
 * shape (see the bootstrapping draft). {@link mintAgentToken} does that
 * signing, and it only verifies if `AP_ISSUER` publishes the key below.
 *
 * ⚠️ The key pair below is a fixed, published, throwaway demo key,
 * committed so the server and the agent script agree without a
 * key-exchange step. It is public in this repository. Never use it for
 * anything.
 */

// Side-effect import: loads `.env` before `AP_ISSUER` below is read.
// It lives here, not in `server.ts`, because a dependency is evaluated
// before its importer's body — see env.ts.
import "./env.ts";

const AP_PUBLIC_JWK = {
  kty: "OKP",
  crv: "Ed25519",
  x: "Y3pPduRTwV9z2ChHbsLsSUUrfCshkf7_9GhWFiKS5P8",
  alg: "Ed25519",
  kid: "demo-ap-1",
} as const;

const AP_PRIVATE_JWK = {
  kty: "OKP",
  crv: "Ed25519",
  x: "Y3pPduRTwV9z2ChHbsLsSUUrfCshkf7_9GhWFiKS5P8",
  d: "LEeEuCTteX-r4res7PCSJEVGzeXoGEayLlExgtzmzLE",
  alg: "Ed25519",
  kid: "demo-ap-1",
} as const;

/**
 * The agent provider's identifier.
 *
 * This is fetched for real: the resource resolves
 * `{AP_ISSUER}/.well-known/aauth-agent.json` over HTTPS and follows its
 * `jwks_uri`. So it has to be a host that actually answers — set
 * `AP_ISSUER` in `.env`, or in the environment to override the file.
 *
 * The default is the reserved `ap.example`, which resolves nowhere. The
 * example therefore does not run out of the box; that is the cost of
 * dropping the in-process stub, and the failure is a DNS error naming
 * the host rather than a misleading 404.
 *
 * AAuth server identifiers must be a bare https origin — no port, no
 * path, no trailing slash — so `http://localhost:3000` cannot be one.
 * A locally-hosted AP needs real DNS and a certificate the resource
 * trusts.
 */
export const AP_ISSUER = process.env["AP_ISSUER"] ?? "https://ap.example";

/**
 * This resource's own identifier.
 *
 * Every person and auth token must name it in `aud`, and — once the
 * resource issues resource tokens — a person server resolves
 * `{RESOURCE}/.well-known/aauth-resource.json` over HTTPS to find the
 * key that signed them. So under `ACCESS_MODE=auth-token` this must be
 * a host the PS can actually reach, not just a label: set `RESOURCE` to
 * wherever this server is publicly served from.
 *
 * Under `ACCESS_MODE=agent-token` it is inert — agent tokens carry no
 * `aud` and the resource signs nothing — which is why the unreachable
 * default is harmless there and fatal here.
 */
export const RESOURCE = process.env["RESOURCE"] ?? "https://api.example";

/**
 * The agent's person server, declared in the agent token's `ps` claim.
 *
 * Load-bearing under `AAUTH_DRAFT=10` and nearly inert otherwise. A
 * `-10` resource has no person token to read an issuer from, so the
 * audience of every resource token it issues comes from this claim; an
 * agent that declares none, meeting a resource with no access server,
 * leaves nothing to address the token to and gets challenged for an
 * agent token instead.
 *
 * The editor's draft does not use it for that. It acts on the `iss` of
 * a person token it verified, treating this as the agent's unverified
 * assertion that it *has* a person server — enough to decide whether
 * challenging for one is worthwhile, and nothing more.
 */
export const PS_ISSUER = process.env["PS_ISSUER"];

/**
 * Mint an agent token binding `agentKey` to `subject`.
 *
 * This is the agent provider's job. It is reproduced here for the
 * self-hosted case — an agent that signs its own agent tokens is its
 * own agent provider, which is a real AAuth deployment shape — and it
 * only works if `AP_ISSUER` actually publishes `demo-ap-1` in its JWKS.
 * Against someone else's agent provider, you enroll and receive a token
 * from them instead, and this function is not the path.
 *
 * Note `cnf.jwk`: it is what ties the token to the agent's signing key,
 * and it is why a stolen token is useless — the resource verifies the
 * request's HTTP signature against this key.
 */
export async function mintAgentToken(
  subject: string,
  agentPublicJwk: JsonWebKey,
  lifetimeSeconds = 3600,
): Promise<string> {
  const header = { alg: "Ed25519", typ: "aa-agent+jwt", kid: AP_PUBLIC_JWK.kid };
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: AP_ISSUER,
    dwk: "aauth-agent.json",
    sub: subject,
    jti: crypto.randomUUID(),
    cnf: { jwk: agentPublicJwk },
    iat: now,
    exp: now + lifetimeSeconds,
    // Omitted when unset, which is the ordinary case for an agent doing
    // identity-only access — it has no person server to name.
    ...(PS_ISSUER !== undefined && { ps: PS_ISSUER }),
  };

  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  const key = await crypto.subtle.importKey("jwk", AP_PRIVATE_JWK, { name: "Ed25519" }, false, [
    "sign",
  ]);
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, key, new TextEncoder().encode(signingInput)),
  );
  return `${signingInput}.${b64uBytes(signature)}`;
}


function b64u(text: string): string {
  return b64uBytes(new TextEncoder().encode(text));
}

function b64uBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
