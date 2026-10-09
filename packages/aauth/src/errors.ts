/**
 * AAuth error signalling.
 *
 * AAuth splits failures across two carriers, and which one applies
 * depends on where the failure happened rather than on how severe it
 * is:
 *
 * - **`Signature-Error`** (§Authentication Errors) carries signature
 *   and key-resolution failures. The header, not the body, is the
 *   machine-readable carrier — agents MUST NOT depend on the body for
 *   signature error handling. Codes come from the HTTP Signature Keys
 *   draft and are re-exported here from `@hellocoop/httpsig`.
 * - **`application/problem+json`** (§Error Response Format, RFC 9457)
 *   carries endpoint-level errors, with an `error` member holding a
 *   single code and an optional human-readable `detail`.
 *
 * A token that verifies cryptographically but fails an AAuth claim
 * check — wrong `typ`, wrong `dwk`, `aud` naming another resource —
 * is a third category the Signature-Error vocabulary has no code for.
 * {@link AAuthTokenError} models those, and the scheme maps them onto
 * `invalid_jwt` when it has to name a `Signature-Error` code, because
 * from the agent's perspective the token it presented is the thing
 * that was not acceptable.
 */

import type { SignatureErrorCode } from "@hellocoop/httpsig";

export type { SignatureErrorCode };

/**
 * The reason an AAuth token was rejected after its HTTP Message
 * Signature verified.
 *
 * These are internal discriminators, not wire values — AAuth defines
 * no registry for "why the token was refused" at a resource. They exist
 * so that callers can tell a configuration problem (`aud-mismatch`
 * usually means the resource identifier is wrong) from an attack
 * (`person-token-as-auth-token` is a deliberate substitution attempt)
 * without matching on message text.
 */
export type AAuthTokenErrorCode =
  /** The JWT could not be decoded, or is missing required structure. */
  | "malformed"
  /** `typ` is absent, or names a token type this resource does not accept here. */
  | "unexpected-type"
  /** `dwk` does not match the value required for this token's `typ`. */
  | "dwk-mismatch"
  /** `iss` is absent or is not a valid server identifier. */
  | "invalid-issuer"
  /** `aud` is absent or does not name this resource. */
  | "aud-mismatch"
  /** `exp` has passed. */
  | "expired"
  /**
   * `iat` is further ahead of our clock than the validity window —
   * the issuer's clock is fast, and a fresh token carries the same
   * skew, so the remedy is waiting rather than refreshing (§Token
   * Endpoint Error Codes).
   */
  | "clock-skew"
  /** A REQUIRED claim is absent. */
  | "missing-claim"
  /** A claim is present but malformed, or forbidden for this token type. */
  | "invalid-claim"
  /** The issuer's signature over the token did not verify. */
  | "invalid-signature"
  /** The issuer's JWKS had no key matching the token's `kid`. */
  | "unknown-key"
  /** `cnf.jwk` is absent or structurally incomplete. */
  | "invalid-confirmation"
  /**
   * An `aa-person+jwt` was presented where an auth token is required.
   *
   * Broken out from `unexpected-type` because §Person Token Is Not
   * Authorization makes this its own normative rule: only `typ`
   * distinguishes a person token from an auth token, so this is the
   * substitution the spec most wants caught, and an operator seeing it
   * in logs should read it as such rather than as a generic type
   * mismatch.
   */
  | "person-token-as-auth-token";

export type AAuthTokenErrorInit = ErrorOptions & {
  /** The token's `iss`, when it was decodable. Recorded for operator diagnostics. */
  issuer?: string;
};

/**
 * An AAuth token that was refused on its claims.
 *
 * Thrown by the verifiers in `tokens.ts` once the HTTP Message
 * Signature has already verified — so reaching this error means the
 * caller does hold the private key for the presented `cnf.jwk`, and
 * what failed is the token's own trustworthiness or applicability.
 */
export class AAuthTokenError extends Error {
  readonly code: AAuthTokenErrorCode;
  readonly issuer?: string;

  constructor(code: AAuthTokenErrorCode, message: string, options?: AAuthTokenErrorInit) {
    super(message, options);
    this.name = "AAuthTokenError";
    this.code = code;
    if (options?.issuer !== undefined) this.issuer = options.issuer;
  }
}

/** Structural type-guard for {@link AAuthTokenError}, safe across module copies. */
export function isAAuthTokenError(err: unknown): err is AAuthTokenError {
  return err instanceof Error && err.name === "AAuthTokenError" && "code" in err;
}

/**
 * An RFC 9457 problem details body, as AAuth profiles it.
 *
 * `error` is an RFC 9457 extension member and is the one receivers act
 * on; §Error Response Format is explicit that receivers MUST NOT rely
 * on `type` to identify AAuth errors, and AAuth defines no problem type
 * URIs. The remaining RFC 9457 members are permitted with their
 * ordinary semantics.
 */
export type ProblemDetails = {
  error: string;
  detail?: string;
  type?: string;
  title?: string;
  status?: number;
  instance?: string;
};

/**
 * Builds a `Response` carrying an RFC 9457 problem details body with
 * the `application/problem+json` content type AAuth requires.
 *
 * `status` defaults to 400, matching the bulk of the token endpoint
 * error codes. Signature failures do not use this helper — they are
 * pinned to 401 and carry `Signature-Error` instead.
 */
export function problemResponse(problem: ProblemDetails, status = 400): Response {
  return new Response(JSON.stringify(problem), {
    status,
    headers: { "content-type": "application/problem+json" },
  });
}
