/**
 * Test harness for AAuth.
 *
 * Two decisions here shape every test that uses it.
 *
 * **Tokens are really signed.** Rather than stubbing verification, the
 * harness generates issuer key pairs and mints genuine JWTs against
 * them, then serves the matching metadata and JWKS through a stubbed
 * `fetch`. A test asserting that a bad signature is rejected is
 * therefore asserting about real cryptography, and one asserting a
 * good token is accepted has exercised the whole discovery chain.
 *
 * **Signed requests come from `@hellocoop/httpsig`'s own signer.**
 * `signRequest` drives the package's `fetch({ dryRun: true })`, which
 * produces the signature headers without touching the network. That
 * means the wire format under test is the one the library actually
 * emits — if a future version changes how it serializes
 * `Signature-Input`, these tests fail rather than passing against a
 * format nobody speaks.
 */

import { determineAlgorithm, generateKeyPair, fetch as sigFetch } from "@hellocoop/httpsig";
import type { GeneratableAlgorithm } from "@hellocoop/httpsig";

/** A signing party: an agent provider, person server, or access server. */
export type Issuer = {
  /** The server identifier — bare https origin, no trailing slash. */
  url: string;
  /** The well-known document that locates this issuer's keys. */
  dwk: string;
  kid: string;
  privateKey: CryptoKey;
  /** Public JWK as published, carrying `kid` and a fully-specified `alg`. */
  publicJwk: JsonWebKey & { kid: string };
};

/** An agent's signing key pair. Its public JWK goes in a token's `cnf`. */
export type AgentKey = {
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
};

export async function createIssuer(
  url: string,
  dwk: string,
  options: { kid?: string; algorithm?: GeneratableAlgorithm } = {},
): Promise<Issuer> {
  const kid = options.kid ?? "key-1";
  const { privateKey, publicKey } = await generateKeyPair({
    algorithm: options.algorithm ?? "Ed25519",
  });
  return { url, dwk, kid, privateKey, publicJwk: { ...publicKey, kid } };
}

export async function createAgentKey(
  algorithm: GeneratableAlgorithm = "Ed25519",
): Promise<AgentKey> {
  const { privateKey, publicKey } = await generateKeyPair({ algorithm });
  return { privateKey, publicJwk: publicKey };
}

export type MintOptions = {
  /** JWT `typ`. */
  typ: string;
  /** Payload claims. `iss` and `dwk` default to the issuer's own values. */
  claims: Record<string, unknown>;
  /** Override the header `kid`, to exercise the unknown-key path. */
  kid?: string;
  /**
   * Corrupt the signature after signing, to exercise rejection of a
   * token whose issuer signature does not verify. This is the case
   * `@hellocoop/httpsig` does not catch and this package must.
   */
  tamper?: boolean;
};

/** Mint a signed JWT from `issuer`. */
export async function mintToken(issuer: Issuer, options: MintOptions): Promise<string> {
  const header = {
    alg: issuer.publicJwk.alg,
    typ: options.typ,
    kid: options.kid ?? issuer.kid,
  };
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: issuer.url,
    dwk: issuer.dwk,
    jti: `jti-${now}-${Math.trunc(now % 9973)}`,
    iat: now,
    exp: now + 3600,
    ...options.claims,
  };

  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;
  const algorithm = determineAlgorithm(issuer.publicJwk);
  const signature = new Uint8Array(
    await crypto.subtle.sign(algorithm, issuer.privateKey, new TextEncoder().encode(signingInput)),
  );
  if (options.tamper) {
    // Flip a bit rather than replacing the signature wholesale, so the
    // value stays the right length and encoding — the rejection has to
    // come from the cryptography, not from a structural check.
    signature[0] = (signature[0] ?? 0) ^ 0xff;
  }

  return `${signingInput}.${base64urlBytes(signature)}`;
}

/**
 * Install a `fetch` that serves each issuer's `.well-known` metadata
 * and JWKS, returning a restore function.
 *
 * `overrides` replaces the response for an exact URL, which is how
 * tests exercise the metadata binding rules — a document with no
 * `issuer`, or one naming a different issuer.
 *
 * Any URL the stub does not recognize yields a 404 rather than
 * reaching the network, so a test that accidentally points discovery
 * somewhere real fails loudly instead of hanging.
 */
export function installFetchStub(
  issuers: readonly Issuer[],
  options: {
    overrides?: Record<string, () => Response>;
    /** Records every URL fetched, for asserting on caching behaviour. */
    log?: string[];
  } = {},
): () => void {
  const original = globalThis.fetch;
  const routes = new Map<string, () => Response>();

  for (const issuer of issuers) {
    routes.set(`${issuer.url}/.well-known/${issuer.dwk}`, () =>
      json({ issuer: issuer.url, jwks_uri: `${issuer.url}/jwks.json` }),
    );
    routes.set(`${issuer.url}/jwks.json`, () => json({ keys: [issuer.publicJwk] }));
  }
  for (const [url, handler] of Object.entries(options.overrides ?? {})) {
    routes.set(url, handler);
  }

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    options.log?.push(url);
    const handler = routes.get(url);
    if (!handler) return new Response(null, { status: 404 });
    return handler();
  }) as typeof globalThis.fetch;

  return () => {
    globalThis.fetch = original;
  };
}

/**
 * Produce a signed `Request` the way an AAuth agent would.
 *
 * `token` goes in `Signature-Key` under `scheme=jwt`, and the request
 * is signed with `key`, whose public JWK must be the token's `cnf.jwk`
 * for verification to succeed.
 */
export async function signRequest(
  url: string,
  options: {
    key: AgentKey;
    token: string;
    method?: string;
    /** Covered components. Defaults to the four AAuth mandates. */
    components?: string[];
    /** Extra headers merged onto the signed request. */
    headers?: Record<string, string>;
    body?: string;
  },
): Promise<Request> {
  const { headers } = await sigFetch(url, {
    method: options.method ?? "GET",
    signingKey: options.key.publicJwk,
    signingCryptoKey: options.key.privateKey,
    signatureKey: { type: "jwt", jwt: options.token },
    ...(options.components && { components: options.components }),
    ...(options.headers && { headers: options.headers }),
    ...(options.body !== undefined && { body: options.body }),
    dryRun: true,
  });

  const merged = new Headers(headers);
  for (const [name, value] of Object.entries(options.headers ?? {})) {
    merged.set(name, value);
  }

  return new Request(url, {
    method: options.method ?? "GET",
    headers: merged,
    ...(options.body !== undefined && { body: options.body }),
  });
}

/** Standard AAuth well-known document names, for readability at call sites. */
export const DWK = {
  agent: "aauth-agent.json",
  person: "aauth-person.json",
  access: "aauth-access.json",
  resource: "aauth-resource.json",
} as const;

function json(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

function base64url(text: string): string {
  return base64urlBytes(new TextEncoder().encode(text));
}

function base64urlBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
