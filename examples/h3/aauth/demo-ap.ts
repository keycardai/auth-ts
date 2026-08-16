/**
 * A stand-in agent provider, so the example runs with no external
 * dependencies.
 *
 * In a real deployment the agent provider is a separate service: the
 * agent enrolls with it, proves itself by some platform-specific
 * mechanism, and receives an agent token binding its signing key to an
 * `aauth:local@domain` identifier. The resource never talks to the
 * agent directly about keys — it discovers them at
 * `{iss}/.well-known/aauth-agent.json`.
 *
 * Here both halves live in this file: the resource serves the AP's
 * metadata from memory (see `apFetch`), and the agent mints its own
 * token with the AP's private key. That is a demo shortcut and nothing
 * else — an agent that can sign its own agent tokens is its own agent
 * provider, which is a real AAuth deployment shape (see the
 * bootstrapping draft) but not the one being illustrated.
 *
 * ⚠️ The key pair below is a fixed, published, throwaway demo key,
 * committed so the server and the agent script agree without a
 * key-exchange step. It is public in this repository. Never use it for
 * anything.
 */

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
 * AAuth server identifiers must be a bare https origin — no port, no
 * path, no trailing slash — so `http://localhost:3000` could not be
 * one even if we wanted to host the AP alongside the resource. That
 * constraint is why this example serves the AP's documents through an
 * in-process `fetch` rather than over the wire.
 */
export const AP_ISSUER = "https://ap.example";

/** The resource's own identifier, as it would appear in a token's `aud`. */
export const RESOURCE = "https://api.example";

/**
 * A `fetch` that answers for the demo agent provider and refuses
 * everything else.
 *
 * Pass it to `JwksKeyResolver` in place of the global. A real resource
 * omits this entirely and lets the resolver make ordinary HTTPS
 * requests — though supplying a `fetch` remains the hook for enforcing
 * an egress policy, which is the other reason the option exists.
 */
export const apFetch: typeof globalThis.fetch = async (input) => {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;

  if (url === `${AP_ISSUER}/.well-known/aauth-agent.json`) {
    // `issuer` is REQUIRED and must match the URL the document was
    // fetched from. The resolver rejects a document without it, which
    // is what stops an attacker serving metadata for a domain they do
    // not control.
    return json({ issuer: AP_ISSUER, jwks_uri: `${AP_ISSUER}/jwks.json` });
  }
  if (url === `${AP_ISSUER}/jwks.json`) {
    return json({ keys: [AP_PUBLIC_JWK] });
  }
  return new Response(null, { status: 404 });
};

/**
 * Mint an agent token binding `agentKey` to `subject`.
 *
 * This is the agent provider's job, reproduced here so the example is
 * self-contained. Note `cnf.jwk`: it is what ties the token to the
 * agent's signing key, and it is why a stolen token is useless — the
 * resource verifies the request's HTTP signature against this key.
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

function json(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    headers: { "content-type": "application/json" },
  });
}

function b64u(text: string): string {
  return b64uBytes(new TextEncoder().encode(text));
}

function b64uBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
