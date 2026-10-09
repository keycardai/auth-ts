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
 * A token presented via `Signature-Key` answers on the first carrier:
 * §Verification pins *every* failure of that token — malformed,
 * untrusted, expired, or merely inapplicable — to a 401 whose
 * `Signature-Error` names one of the draft's codes. {@link
 * AAuthTokenError} is that answer, thrown ready for the wire: `code`
 * is the Signature-Error value and `status` is 401, with the
 * finer-grained {@link AAuthTokenErrorReason} riding alongside for
 * operators and tests — the wire code deliberately tells an untrusted
 * caller less than we know.
 */

import type { SignatureErrorCode } from "@hellocoop/httpsig";

export type { SignatureErrorCode };

/**
 * The reason an AAuth token was rejected.
 *
 * These are internal discriminators, finer than the wire's — AAuth
 * defines no registry for "why the token was refused" at a resource
 * beyond the Signature-Error codes. They exist so that callers can
 * tell a configuration problem (`aud-mismatch` usually means the
 * resource identifier is wrong) from an attack
 * (`person-token-as-auth-token` is a deliberate substitution attempt)
 * without matching on message text.
 */
export type AAuthTokenErrorReason =
  /** The JWT could not be decoded, or is missing required structure. */
  | "malformed"
  /** `typ` is absent, or names a token type this resource does not accept here. */
  | "unexpected-type"
  /** `dwk` does not match the value required for this token's `typ`. */
  | "dwk-mismatch"
  /** `iss` is absent or is not a valid server identifier. */
  | "invalid-issuer"
  /** The issuer's metadata document carries no `issuer` member (§Metadata Documents). */
  | "issuer-missing"
  /** The issuer's metadata document declares a different `issuer` than the one fetched. */
  | "issuer-mismatch"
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
 * The `Signature-Error` code each refusal reason answers with.
 *
 * Deliberately lossy: the wire tells an untrusted caller what to *do*
 * — refresh an expired token, wait out a fast clock, fix the key the
 * JWKS lacks — while everything subtler collapses to `invalid_jwt`,
 * which is all the draft gives a verifier to say about a token it
 * does not accept.
 */
const WIRE_CODE: Record<AAuthTokenErrorReason, SignatureErrorCode> = {
  malformed: "invalid_jwt",
  "unexpected-type": "invalid_jwt",
  "dwk-mismatch": "invalid_jwt",
  "invalid-issuer": "invalid_jwt",
  "issuer-missing": "issuer_missing",
  "issuer-mismatch": "issuer_mismatch",
  "aud-mismatch": "invalid_jwt",
  expired: "expired_jwt",
  "clock-skew": "clock_skew",
  "missing-claim": "invalid_jwt",
  "invalid-claim": "invalid_jwt",
  "invalid-signature": "invalid_jwt",
  "unknown-key": "unknown_key",
  "invalid-confirmation": "invalid_jwt",
  "person-token-as-auth-token": "invalid_jwt",
};

/**
 * An AAuth token refused by a verifier, thrown as the wire answer.
 *
 * `code` is the `Signature-Error` value and `status` is 401 — AAuth
 * pins every failure of a `Signature-Key`-presented token there
 * (§Verification), and both are derived from `reason` so a call site
 * cannot pair them wrongly. The `urn:ietf:params:sig-error` namespace
 * marks the error as signature-channel structurally, so a challenge
 * renderer recognises it without this package in its dependencies.
 *
 * `reason` is the finer-grained why, for operators and programmatic
 * handling; the wire deliberately learns less.
 */
export class AAuthTokenError extends Error {
  /** The registry {@link code} belongs to. */
  readonly namespace = "urn:ietf:params:sig-error";
  /** The `Signature-Error` code to answer with. */
  readonly code: SignatureErrorCode;
  readonly status = 401;
  readonly reason: AAuthTokenErrorReason;
  readonly issuer?: string;

  constructor(reason: AAuthTokenErrorReason, message: string, options?: AAuthTokenErrorInit) {
    super(message, options);
    this.name = "AAuthTokenError";
    this.reason = reason;
    this.code = WIRE_CODE[reason];
    if (options?.issuer !== undefined) this.issuer = options.issuer;
  }
}

/** Structural type-guard for {@link AAuthTokenError}, safe across module copies. */
export function isAAuthTokenError(err: unknown): err is AAuthTokenError {
  return err instanceof Error && err.name === "AAuthTokenError" && "reason" in err;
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
