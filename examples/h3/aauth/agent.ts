/**
 * An AAuth agent calling the resource in `server.ts`.
 *
 * The three steps every AAuth agent takes:
 *
 * 1. Generate a signing key pair. The private key never leaves this
 *    process, and nothing that does leave is worth stealing.
 * 2. Obtain an agent token from an agent provider, binding that key to
 *    an `aauth:local@domain` identifier. (Here the token is minted
 *    locally — see demo-ap.ts.)
 * 3. Sign each request, presenting the token in `Signature-Key`.
 *
 * The signature covers `@method`, `@authority`, `@path`, and
 * `signature-key`, which AAuth mandates. Each closes a substitution
 * attack: a captured signature cannot be replayed with a different
 * method, against a different host or path, or with different key
 * material.
 */

import "./env.ts";
import { fetch as sigFetch, generateKeyPair } from "@hellocoop/httpsig";
import { AP_ISSUER, mintAgentToken } from "./demo-ap.ts";

const BASE = process.env["RESOURCE_URL"] ?? "http://localhost:3000";

// An agent identifier is `aauth:local@domain`, where `domain` is the
// agent provider's domain — so the default has to follow AP_ISSUER
// rather than being pinned to `ap.example`. Hardcoding it would emit an
// identifier naming a provider that did not issue the token, which the
// resource is right to distrust.
const AGENT = process.env["AGENT_ID"] ?? `aauth:dice-roller@${new URL(AP_ISSUER).host}`;

const { privateKey, publicKey } = await generateKeyPair({ algorithm: "Ed25519" });
const agentToken = await mintAgentToken(AGENT, publicKey);

console.log(`agent:  ${AGENT}`);
console.log(`key:    ${publicKey.crv} (private key never leaves this process)\n`);

async function call(path: string): Promise<void> {
  const response = await sigFetch(`${BASE}${path}`, {
    method: "GET",
    signingKey: publicKey,
    signingCryptoKey: privateKey,
    // `scheme=jwt`: the key is conveyed by the token that carries it in
    // `cnf`, so the resource learns who is calling and which key to
    // verify against from one header.
    signatureKey: { type: "jwt", jwt: agentToken },
  });

  const body = await response.text();
  console.log(`GET ${path} → ${response.status}`);
  if (response.status === 401) {
    console.log(`  AAuth-Requirement: ${response.headers.get("aauth-requirement")}`);
    console.log(`  Signature-Error:   ${response.headers.get("signature-error") ?? "(none)"}`);
  }
  if (body) console.log(`  ${body}`);
  console.log();
}

// Signed and permitted.
await call("/roll/20");

// Signed, recognized, but not permitted: a 403 that deliberately
// carries no requirement, because no further credential would help.
await call("/roll/7");

// Unsigned, for contrast — the resource says what it needs.
const bare = await fetch(`${BASE}/roll/20`);
console.log(`GET /roll/20 (unsigned) → ${bare.status}`);
console.log(`  AAuth-Requirement: ${bare.headers.get("aauth-requirement")}`);
