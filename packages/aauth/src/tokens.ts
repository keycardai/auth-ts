/**
 * AAuth token verification (§Agent Token Verification, §Person Token
 * Verification, §Auth Token Verification).
 *
 * This is the layer `@hellocoop/httpsig` deliberately leaves to the
 * caller. Under `scheme=jwt` it decodes the presented token, takes
 * `cnf.jwk`, and verifies the HTTP Message Signature against that key —
 * proving the sender holds the corresponding private key. It does not
 * check the *issuer's* signature over the token, because it has no way
 * to know which well-known document locates that issuer's keys.
 *
 * The distinction matters enormously. A request signed with a token
 * whose issuer signature is pure garbage still passes HTTP Message
 * Signature verification, because the signature is over the request
 * using a key the token merely *asserts*. Anyone can mint such a token
 * for any `iss` and `sub`. Everything that makes the token trustworthy
 * — that a real agent provider vouched for this agent identifier, that
 * a real person server vouched for this person — is established here
 * and nowhere else.
 *
 * Each verifier runs the same spine:
 *
 * 1. Decode the JWT; check `typ` names the expected token type.
 * 2. Check `dwk` is the well-known document required for that `typ`.
 * 3. Check `iss` is a valid server identifier.
 * 4. Discover `{iss}/.well-known/{dwk}`, locate the key matching the
 *    header's `kid`, and verify the issuer's signature.
 * 5. Check `exp` is in the future and `iat` is not in the future.
 * 6. Check `aud` names this resource (person and auth tokens; agent
 *    tokens have no audience).
 * 7. Check `cnf.jwk` is present and structurally complete.
 * 8. Check the type-specific claims.
 *
 * Steps 1–3 run before any network I/O, so a token that was never
 * going to be acceptable cannot make us fetch anything.
 */

import { determineAlgorithm } from "@hellocoop/httpsig";
import { DEFAULT_DRAFT, type AAuthDraft } from "./draft.js";
import type { KeyResolver } from "./discovery.js";
import { AAuthTokenError } from "./errors.js";
import { isAgentIdentifier, isServerIdentifier } from "./identifiers.js";

/**
 * Claims common to every AAuth token, with the members this package
 * reads named explicitly and the rest left open.
 *
 * The index signature is not laziness: §Agent Token Structure permits
 * agent providers to add claims, and companion specifications define
 * further ones for policy evaluation (attestation, platform integrity,
 * workload identity). Recipients MUST ignore unrecognized claims, so
 * they must survive verification rather than be stripped — an
 * application reading a claim this package has never heard of is the
 * intended path.
 */
type BaseClaims = {
  iss: string;
  dwk: string;
  jti: string;
  iat: number;
  exp: number;
  cnf: { jwk: JsonWebKey };
  [claim: string]: unknown;
};

/**
 * An agent token (`typ: aa-agent+jwt`), issued by an agent provider to
 * establish which agent is calling. This is the credential behind
 * agent identity access — the drop-in replacement for an API key.
 */
export type AgentTokenClaims = BaseClaims & {
  /** The agent provider's URL. */
  iss: string;
  /** The agent identifier, `aauth:local@domain`. Stable across key rotations. */
  sub: string;
  /**
   * The agent's person server, when it has one.
   *
   * Its presence is what tells a resource it is worth challenging for
   * a person token at all. It is not, however, the person server a
   * resource acts on: that is the `iss` of a person token the resource
   * has actually verified. This claim is the agent's unverified
   * assertion about its own configuration.
   */
  ps?: string;
  /**
   * The parent agent's identifier, when this is a sub-agent.
   *
   * This claim, not the `+` in the identifier, is the authoritative
   * sub-agent marker. A sub-agent MUST NOT request authorization
   * directly — its parent obtains auth tokens on its behalf.
   */
  parent_agent?: string;
};

/**
 * A person token (`typ: aa-person+jwt`), issued by a person server to
 * identify the person an agent acts for, to exactly one resource.
 *
 * **Editor's draft only.** `-10` has no such token type, and a resource
 * speaking `-10` never sees one (difference 1).
 *
 * It carries identity and no authorization: no scope, no account, no
 * permission. Whether identity alone suffices to serve a request is
 * the resource's decision. What it guarantees is continuity — the same
 * `(iss, sub)` is the same person at this resource over time — and
 * explicitly *not* identity proofing, legal identity, or any assurance
 * level.
 */
export type PersonTokenClaims = BaseClaims & {
  /** The person server's URL. */
  iss: string;
  /** The resource this token identifies the person to. */
  aud: string;
  /**
   * Directed user identifier, opaque and unique only within `iss`.
   *
   * Use {@link personIdentity} rather than this value alone: the same
   * `sub` from a different issuer is a different person.
   */
  sub: string;
  /** The mission the agent is operating under, when the request named one. */
  mission_s256?: string;
  /** The organization the person belongs to. Not part of the identifier. */
  tenant?: string;
};

/**
 * An auth token (`typ: aa-auth+jwt`), issued by a person server
 * (three-party) or an access server (four-party) to grant an agent
 * access to a resource.
 *
 * Unlike a person token this one carries authorization — `scope`, and
 * optionally the `account` it applies to.
 */
export type AuthTokenClaims = BaseClaims & {
  /** The issuing AS or PS. */
  iss: string;
  /** The resource the agent is authorized to access. */
  aud: string;
  /**
   * The person server the person is represented by. Equals `iss` when a
   * PS issued this.
   *
   * REQUIRED in the editor's draft; **absent in `-10`**, which has no
   * such claim (difference 7). Optional here so one type serves both;
   * {@link verifyAuthToken} enforces presence for the editor's draft.
   */
  ps?: string;
  /**
   * Directed user identifier, copied from the resource token.
   *
   * REQUIRED in the editor's draft. In `-10` it is *conditional*: an
   * auth token must carry `sub` or `scope`, and one bearing only a
   * scope authorizes an action without naming anyone (difference 8).
   * Application code reading this under `draft: '10'` must handle its
   * absence.
   */
  sub?: string;
  /** Authorized scopes, space-separated. */
  scope?: string;
  /**
   * The agent this token was issued to. **`-10` only** — the editor's
   * draft removed the agent identifier from every token a resource
   * reads, because it is the same at every resource and so correlates
   * the person across all of them (difference 9).
   */
  agent?: string;
  /**
   * Delegation chain (RFC 8693 §4.1). **`-10` only**, removed in the
   * editor's draft (difference 9).
   */
  act?: unknown;
  /** The account this authorization is for. */
  account?: string;
  /** The mission this token was issued under, when there was one. */
  mission_s256?: string;
  /** The organization the person belongs to. */
  tenant?: string;
};

export type VerifyTokenOptions = {
  /**
   * Which draft the issuing party speaks. Defaults to
   * {@link DEFAULT_DRAFT}.
   *
   * Governs which claims are required rather than merely which are
   * understood, so this is not a leniency dial: a `-10` auth token has
   * no `ps` and may have no `sub`, and validating it under the editor's
   * rules rejects a perfectly conformant token.
   */
  draft?: AAuthDraft;

  /**
   * This resource's own identifier — the value `aud` must equal on a
   * person or auth token. A bare https host, per §Server Identifiers.
   *
   * Not used when verifying an agent token, which has no audience.
   */
  resource?: string;
  /** Resolves issuer signing keys. Share one instance across the process. */
  resolver: KeyResolver;
  /**
   * Tolerance in seconds applied to `exp` and `iat`, absorbing clock
   * skew between us and the issuer. Default 60, matching the default
   * signature validity window.
   */
  clockSkewSec?: number;
};

const DEFAULT_CLOCK_SKEW_SEC = 60;

/**
 * The well-known metadata document that locates each token type's
 * issuer keys.
 *
 * Checking `dwk` against the token's `typ` — rather than trusting
 * whatever `dwk` the token carries — is what stops a token from
 * pointing key discovery at a document of the wrong role. An auth
 * token accepts two, because a PS asserting identity (three-party) and
 * an AS issuing on the resource's behalf (four-party) both mint auth
 * tokens and publish under different names.
 */
const DWK_FOR_TYP: Record<string, readonly string[]> = {
  "aa-agent+jwt": ["aauth-agent.json"],
  "aa-person+jwt": ["aauth-person.json"],
  "aa-auth+jwt": ["aauth-access.json", "aauth-person.json"],
};

/**
 * Verify an agent token and return its claims.
 *
 * Establishes which agent is calling. It says nothing about a person:
 * an agent token authenticates the agent and nothing else, so a
 * resource acting on it is applying policy to an agent identity, the
 * way it would to an API key — except that the identity is
 * cryptographic, per-instance, and cannot be copied.
 */
export async function verifyAgentToken(
  token: string,
  options: VerifyTokenOptions,
): Promise<AgentTokenClaims> {
  const claims = await verifyToken(token, "aa-agent+jwt", options);

  const sub = claims["sub"];
  if (typeof sub !== "string") {
    throw new AAuthTokenError("missing-claim", "Agent token has no sub claim", {
      issuer: claims.iss,
    });
  }
  if (!isAgentIdentifier(sub)) {
    throw new AAuthTokenError(
      "invalid-claim",
      `Agent token sub "${sub}" is not a valid agent identifier`,
      { issuer: claims.iss },
    );
  }

  // `ps` steers whether the resource challenges for a person token,
  // and would become a discovery target if the resource acted on it,
  // so it is validated whenever present rather than on use.
  const ps = claims["ps"];
  if (ps !== undefined && (typeof ps !== "string" || !isServerIdentifier(ps))) {
    throw new AAuthTokenError("invalid-claim", "Agent token ps is not a valid server identifier", {
      issuer: claims.iss,
    });
  }

  const parent = claims["parent_agent"];
  if (parent !== undefined && (typeof parent !== "string" || !isAgentIdentifier(parent))) {
    throw new AAuthTokenError(
      "invalid-claim",
      "Agent token parent_agent is not a valid agent identifier",
      { issuer: claims.iss },
    );
  }

  return claims as AgentTokenClaims;
}

/**
 * Verify a person token and return its claims.
 *
 * `options.resource` is REQUIRED: a person token names exactly one
 * resource in `aud`, and accepting one addressed elsewhere would let a
 * token minted for another service authenticate here.
 */
export async function verifyPersonToken(
  token: string,
  options: VerifyTokenOptions,
): Promise<PersonTokenClaims> {
  const claims = await verifyToken(token, "aa-person+jwt", options);
  requireAudience(claims, options);
  requireSubject(claims, "Person");

  // §Person Token Structure: a person token MUST NOT contain `scope`
  // or `account`. Both are authorization, and a person token conveys
  // none — a PS that emitted either is malfunctioning, and honoring it
  // would be honoring authorization nobody granted.
  for (const forbidden of ["scope", "account"] as const) {
    if (claims[forbidden] !== undefined) {
      throw new AAuthTokenError(
        "invalid-claim",
        `Person token MUST NOT carry ${forbidden} — it conveys no authorization`,
        { issuer: claims.iss },
      );
    }
  }

  return claims as PersonTokenClaims;
}

/**
 * Verify an auth token and return its claims.
 *
 * Rejects an `aa-person+jwt` outright. §Person Token Is Not
 * Authorization makes this a normative MUST, and it is the reason
 * `typ` is checked before anything else: a person token and an auth
 * token are otherwise near-identical in shape, both signed by the same
 * person server, both bound to the agent's key, both naming this
 * resource in `aud`. Only `typ` says whether the issuer meant to
 * convey identity or authorization, so a verifier that skipped it
 * would treat "we know who this is" as "this is permitted", turning
 * every person token into a universal grant.
 */
export async function verifyAuthToken(
  token: string,
  options: VerifyTokenOptions,
): Promise<AuthTokenClaims> {
  const draft = options.draft ?? DEFAULT_DRAFT;
  const claims = await verifyToken(token, "aa-auth+jwt", options);
  requireAudience(claims, options);

  const scope = claims["scope"];
  if (scope !== undefined && typeof scope !== "string") {
    throw new AAuthTokenError("invalid-claim", "Auth token scope must be a string", {
      issuer: claims.iss,
    });
  }

  const ps = claims["ps"];
  if (ps !== undefined && (typeof ps !== "string" || !isServerIdentifier(ps))) {
    throw new AAuthTokenError("invalid-claim", "Auth token ps is not a valid server identifier", {
      issuer: claims.iss,
    });
  }

  if (draft === "editor") {
    // Difference 7: `ps` is REQUIRED. It names the namespace `sub`
    // belongs to, and without it `(iss, sub)` cannot be resolved to a
    // person server — an auth token from an AS carries a `sub` minted
    // by a PS, so `iss` alone is the wrong namespace.
    if (ps === undefined) {
      throw new AAuthTokenError("missing-claim", "Auth token has no ps claim", {
        issuer: claims.iss,
      });
    }
    // Difference 8: `sub` is REQUIRED.
    requireSubject(claims, "Auth");
  } else {
    // Difference 8, `-10`: at least one of `sub` or `scope`. A token
    // with neither authorizes nothing and names nobody, so it is
    // rejected under both drafts — but for different reasons, and the
    // message says which rule applied.
    const sub = claims["sub"];
    if (sub !== undefined && (typeof sub !== "string" || sub === "")) {
      throw new AAuthTokenError("invalid-claim", "Auth token sub must be a non-empty string", {
        issuer: claims.iss,
      });
    }
    if (sub === undefined && scope === undefined) {
      throw new AAuthTokenError(
        "missing-claim",
        "Auth token must carry sub or scope (draft-10 conditional claims)",
        { issuer: claims.iss },
      );
    }
  }

  return claims as AuthTokenClaims;
}

/**
 * The identity of the person a token speaks for, as the pair a
 * resource must key its records by.
 *
 * §Person Token Verification: `sub` is unique within the issuer, not
 * globally. A resource MUST treat `(iss, sub)` as the identifier, MUST
 * treat the value as opaque, and MUST NOT match a `sub` from one
 * issuer against a record established under another, however the
 * values compare. Two person servers can hand out the same `sub`
 * string for different people, so storing `sub` alone is an account
 * collision waiting to happen.
 */
export function personIdentity(
  claims: PersonTokenClaims | AuthTokenClaims,
): { issuer: string; subject: string } | undefined {
  // `undefined` rather than a throw, because "this token names nobody"
  // is a legitimate state under `-10`: an auth token there may carry
  // only a `scope`, authorizing an action without identifying a person
  // (difference 8). Returning it forces the caller to decide what that
  // means for their resource instead of discovering it as a runtime
  // failure. Under the editor's draft `sub` is REQUIRED, so a verified
  // token always yields a value.
  //
  // The issuer is `ps` when present — the person belongs to the person
  // server's namespace, not the access server's, and on a four-party
  // auth token those differ.
  const subject = claims.sub;
  if (subject === undefined) return undefined;
  const issuer = (claims as AuthTokenClaims).ps ?? claims.iss;
  return { issuer, subject };
}

/** Shared verification spine. See the module comment for the ordering rationale. */
async function verifyToken(
  token: string,
  expectedTyp: string,
  options: VerifyTokenOptions,
): Promise<BaseClaims> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AAuthTokenError("malformed", "Token is not a three-part JWT");
  }
  const [encodedHeader, encodedPayload, encodedSignature] = parts as [string, string, string];

  const header = decodeJson(encodedHeader, "header");
  const payload = decodeJson(encodedPayload, "payload");

  // `typ` first, before any other claim is read and long before any
  // network call. This is the person-token-as-auth-token defence.
  const typ = header["typ"];
  if (typ !== expectedTyp) {
    if (typ === "aa-person+jwt" && expectedTyp === "aa-auth+jwt") {
      throw new AAuthTokenError(
        "person-token-as-auth-token",
        "A person token was presented where an auth token is required; it conveys no authorization",
      );
    }
    throw new AAuthTokenError(
      "unexpected-type",
      `Expected typ "${expectedTyp}", got "${String(typ)}"`,
    );
  }

  const dwk = payload["dwk"];
  const permitted = DWK_FOR_TYP[expectedTyp] ?? [];
  if (typeof dwk !== "string" || !permitted.includes(dwk)) {
    throw new AAuthTokenError(
      "dwk-mismatch",
      `Token of type "${expectedTyp}" must declare dwk ${permitted.join(" or ")}, got "${String(dwk)}"`,
    );
  }

  const iss = payload["iss"];
  if (typeof iss !== "string") {
    throw new AAuthTokenError("missing-claim", "Token has no iss claim");
  }
  if (!isServerIdentifier(iss)) {
    throw new AAuthTokenError(
      "invalid-issuer",
      `Token iss "${iss}" is not a valid server identifier`,
    );
  }

  const kid = header["kid"];
  if (typeof kid !== "string") {
    throw new AAuthTokenError("missing-claim", "Token header has no kid", { issuer: iss });
  }

  await verifySignature(
    `${encodedHeader}.${encodedPayload}`,
    encodedSignature,
    iss,
    dwk,
    kid,
    options.resolver,
  );

  // Lifetime is checked only after the signature, so the times we act
  // on are ones the issuer actually asserted.
  const skew = options.clockSkewSec ?? DEFAULT_CLOCK_SKEW_SEC;
  const now = Math.floor(Date.now() / 1000);

  const exp = payload["exp"];
  if (!Number.isFinite(exp)) {
    throw new AAuthTokenError("missing-claim", "Token has no exp claim", { issuer: iss });
  }
  if ((exp as number) + skew < now) {
    throw new AAuthTokenError("expired", "Token has expired", { issuer: iss });
  }

  const iat = payload["iat"];
  if (!Number.isFinite(iat)) {
    throw new AAuthTokenError("missing-claim", "Token has no iat claim", { issuer: iss });
  }
  if ((iat as number) - skew > now) {
    throw new AAuthTokenError("expired", "Token was issued in the future", { issuer: iss });
  }

  const jti = payload["jti"];
  if (typeof jti !== "string") {
    throw new AAuthTokenError("missing-claim", "Token has no jti claim", { issuer: iss });
  }

  requireConfirmation(payload, iss);

  return payload as BaseClaims;
}

/**
 * Verify the issuer's signature over the token, refreshing the issuer's
 * keys once on failure.
 *
 * The retry covers silent re-keying — an issuer replacing key material
 * under an unchanged `kid`, which no cache invalidation signal would
 * otherwise reach. §JWKS Discovery and Caching asks for exactly one
 * refresh-and-retry, and the resolver's once-per-minute floor keeps
 * that from becoming a fetch amplifier.
 */
async function verifySignature(
  signingInput: string,
  encodedSignature: string,
  iss: string,
  dwk: string,
  kid: string,
  resolver: KeyResolver,
): Promise<void> {
  const data = new TextEncoder().encode(signingInput);
  const signature = decodeBase64url(encodedSignature, "signature");

  const resolved = await resolver.key(iss, dwk, kid);
  if (await crypto.subtle.verify(resolved.algorithm, resolved.key, signature, data)) {
    return;
  }

  resolver.invalidate(iss, dwk);
  const refreshed = await resolver.key(iss, dwk, kid);
  if (await crypto.subtle.verify(refreshed.algorithm, refreshed.key, signature, data)) {
    return;
  }

  throw new AAuthTokenError("invalid-signature", `Token signature from "${iss}" did not verify`, {
    issuer: iss,
  });
}

/**
 * Check `cnf.jwk` per §Request-Context Binding.
 *
 * Structural completeness is checked *before* any attempt to decode
 * the key: a JWK missing the members its `kty` requires is rejected as
 * structurally incomplete rather than handed to a key parser, so a
 * malformed key never reaches crypto code.
 *
 * Matching this key against the one that signed the HTTP request is
 * not done here — `@hellocoop/httpsig` has already verified the
 * request signature against `cnf.jwk`, which is the same check from
 * the other direction. See the scheme package for where the two meet.
 */
function requireConfirmation(payload: Record<string, unknown>, iss: string): void {
  const cnf = payload["cnf"];
  if (cnf === null || typeof cnf !== "object") {
    throw new AAuthTokenError("invalid-confirmation", "Token has no cnf claim", { issuer: iss });
  }
  const jwk = (cnf as { jwk?: unknown }).jwk;
  if (jwk === null || typeof jwk !== "object") {
    throw new AAuthTokenError("invalid-confirmation", "Token cnf has no jwk", { issuer: iss });
  }

  const key = jwk as JsonWebKey;
  const required = REQUIRED_JWK_MEMBERS[key.kty ?? ""];
  if (!required) {
    throw new AAuthTokenError(
      "invalid-confirmation",
      `Token cnf.jwk has unsupported or missing kty "${String(key.kty)}"`,
      { issuer: iss },
    );
  }
  for (const member of required) {
    if (typeof (key as Record<string, unknown>)[member] !== "string") {
      throw new AAuthTokenError(
        "invalid-confirmation",
        `Token cnf.jwk of kty "${key.kty}" is missing ${member}`,
        { issuer: iss },
      );
    }
  }

  // §Signature Algorithms: the confirmation key MUST carry a
  // fully-specified `alg`. `determineAlgorithm` is the same check the
  // signature layer applies, so a key that passes here is one the
  // request signature could actually have been verified under.
  try {
    determineAlgorithm(key);
  } catch (cause) {
    throw new AAuthTokenError(
      "invalid-confirmation",
      `Token cnf.jwk has an unusable alg: ${cause instanceof Error ? cause.message : String(cause)}`,
      { issuer: iss, cause },
    );
  }
}

/** Members each key type must carry for its JWK to be structurally complete. */
const REQUIRED_JWK_MEMBERS: Record<string, readonly string[]> = {
  OKP: ["crv", "x"],
  EC: ["crv", "x", "y"],
  RSA: ["n", "e"],
};

function requireAudience(claims: BaseClaims, options: VerifyTokenOptions): void {
  const { resource } = options;
  if (resource === undefined) {
    throw new AAuthTokenError(
      "aud-mismatch",
      "Verifying an audience-bound token requires the resource identifier",
      { issuer: claims.iss },
    );
  }

  // `aud` is compared as a single string, not as the array RFC 7519
  // permits: AAuth defines it as "the URL of the resource", one
  // audience per token. An array would mean a token minted for several
  // resources at once, which the protocol never produces.
  const aud = claims["aud"];
  if (typeof aud !== "string") {
    throw new AAuthTokenError("missing-claim", "Token has no aud claim", { issuer: claims.iss });
  }
  if (aud !== resource) {
    throw new AAuthTokenError(
      "aud-mismatch",
      `Token aud "${aud}" does not name this resource "${resource}"`,
      { issuer: claims.iss },
    );
  }
}

function requireSubject(claims: BaseClaims, label: string): void {
  if (typeof claims["sub"] !== "string" || claims["sub"] === "") {
    throw new AAuthTokenError("missing-claim", `${label} token has no sub claim`, {
      issuer: claims.iss,
    });
  }
}

function decodeJson(segment: string, what: string): Record<string, unknown> {
  let text: string;
  try {
    text = new TextDecoder().decode(decodeBase64url(segment, what));
  } catch (cause) {
    throw new AAuthTokenError("malformed", `Token ${what} is not valid base64url`, { cause });
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (cause) {
    throw new AAuthTokenError("malformed", `Token ${what} is not valid JSON`, { cause });
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new AAuthTokenError("malformed", `Token ${what} is not a JSON object`);
  }
  return value as Record<string, unknown>;
}

// The `<ArrayBuffer>` argument is not decoration: WebCrypto's
// `BufferSource` excludes views backed by a `SharedArrayBuffer`, and a
// bare `Uint8Array` is generic over both.
function decodeBase64url(segment: string, what: string): Uint8Array<ArrayBuffer> {
  // Node and browsers both expose `atob`, which wants standard base64.
  // Restore the alphabet and the padding base64url drops.
  const base64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=");
  let binary: string;
  try {
    binary = atob(padded);
  } catch (cause) {
    throw new AAuthTokenError("malformed", `Token ${what} is not valid base64url`, { cause });
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
