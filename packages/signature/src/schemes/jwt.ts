import type { Verified } from "@keycardai/auth-core";
import type { PublicJsonWebKey, SignatureVerifyContext, VerifiedKeyScheme } from "../signature.js";

/**
 * The `jwt` `Signature-Key` scheme: the key conveyed inside an assertion.
 *
 * The signature proves the sender holds the key the assertion's `cnf.jwk`
 * names — and nothing about whether the assertion itself is genuine. Anyone
 * can mint a JWT naming their own key, which is why the assertion is the
 * *required first argument* of this scheme's `verify`: accepting `jwt` and
 * not validating what was presented is the vulnerability, and the shape makes
 * it hard to write. For AAuth the assertion is the agent token and the
 * validator is `verifyAgentToken` in `@keycardai/aauth`.
 */

/**
 * What a `jwt` signature establishes: possession of the key the presented
 * assertion names — an assertion nobody has validated yet.
 */
export interface JwtProof {
  /**
   * The public key whose private half signed the request, from the
   * assertion's `cnf.jwk`. This is what a credential issued off the back of
   * this proof binds itself to, as the `cnf` claim of RFC 7800.
   */
  publicKey: PublicJsonWebKey;
  /** RFC 7638 JWK Thumbprint of {@link publicKey} — a stable id for the key. */
  jwkThumbprint: string;
  /** When the request was signed, from the signature's `created` parameter. */
  createdAt: Date;
}

export interface JwtOptions<TSubject, TContext = unknown> {
  /**
   * Validate the presented assertion and turn the proof into the
   * deployment's subject. The signature layer has established exactly one
   * thing: the sender holds the key the assertion names. Everything else —
   * whether the assertion verifies, who issued it, whether it is current —
   * is this callback's, and MUST be checked before anything in it is
   * believed.
   *
   * Return `{ subject, context? }`; return `null` or `undefined` for a
   * proof that is not acceptable, refused with a generic 401. A thrown
   * `AuthError` passes through as the scheme's refusal.
   *
   * @param jwt The assertion the key arrived in — NOT validated. The
   *   library decodes it to find `cnf.jwk` and verifies the HTTP signature
   *   against that key; checking the assertion's own signature, issuer,
   *   type, and expiry is this callback's first job.
   * @param proof What the signature established about the key.
   * @param ctx The signature layer's {@link SignatureVerifyContext} — the
   *   request and the components the signature covers — for profile rules
   *   the proof alone cannot answer (a session credential in
   *   `Authorization` is only trustworthy if the signature covers it).
   */
  verify(
    jwt: string,
    proof: JwtProof,
    ctx: SignatureVerifyContext,
  ): Verified<TSubject, TContext> | Promise<Verified<TSubject, TContext>>;
}

/**
 * Build the `jwt` key scheme, for registration under `"jwt"` in
 * `signature`'s scheme map.
 */
export function jwt<TSubject, TContext = unknown>(
  options: JwtOptions<TSubject, TContext>,
): VerifiedKeyScheme<TSubject, TContext> {
  const { verify } = options;

  return {
    verified: (result, ctx) => {
      // The library sets `jwt` on every result whose keyType is jwt;
      // its absence here means this scheme was registered under the
      // wrong name.
      const assertion = result.jwt?.raw;
      if (!assertion) {
        throw new Error("The verification result carries no assertion for the jwt scheme.");
      }
      return verify(
        assertion,
        {
          publicKey: result.publicKey as PublicJsonWebKey,
          jwkThumbprint: result.thumbprint,
          // `created` is seconds; a Date is what a caller reasons about,
          // and the validity window has already been checked against it.
          createdAt: new Date(result.created * 1000),
        },
        ctx,
      );
    },
  };
}
