import type { Verified } from "@keycardai/auth-core";
import type { PublicJsonWebKey, SignatureVerifyContext, VerifiedKeyScheme } from "../signature.js";

/**
 * The `hwk` `Signature-Key` scheme: the public key inline in the header.
 *
 * This is the bootstrap scheme — a sender with no credentials yet has nothing
 * to name its key with, so it introduces the key itself and proves possession
 * in the same act. Nothing vouches for the key beyond the signature: what an
 * inline key *means* — whether it is enrolled, what may be issued against it —
 * is entirely the `verify` callback's question.
 */

/**
 * What an `hwk` signature establishes: the self-introduced key the sender
 * proved possession of. No `scheme` discriminant — that this is `hwk` is
 * static, the factory having been registered under the name.
 */
export interface HwkProof {
  /**
   * The public key whose private half signed the request. This is what a
   * credential issued off the back of this proof binds itself to, as the
   * `cnf` claim of RFC 7800.
   */
  publicKey: PublicJsonWebKey;
  /** RFC 7638 JWK Thumbprint of {@link publicKey} — a stable id for the key. */
  jwkThumbprint: string;
  /** When the request was signed, from the signature's `created` parameter. */
  createdAt: Date;
}

export interface HwkOptions<TSubject, TContext = unknown> {
  /**
   * Turn the proven key into the deployment's subject — the framework's own
   * idiom (a Bearer scheme's `verify` turns a token into a user). The
   * {@link HwkProof} is evidence of the mechanism's work; what it *means* —
   * which normalized shape, which looked-up record — is the deployment's,
   * and this is where an enrollment lookup lives.
   *
   * Return `{ subject, context? }`; return `null` or `undefined` for a key
   * that verified cryptographically but is not acceptable, which refuses
   * with a generic 401 — there is no signing advice that would help, so the
   * challenge abstains. A thrown `AuthError` passes through as the scheme's
   * refusal.
   *
   * The second argument is the signature layer's
   * {@link SignatureVerifyContext} — the request and the components the
   * signature covers — for profile rules the proof alone cannot answer.
   */
  verify(
    proof: HwkProof,
    ctx: SignatureVerifyContext,
  ): Verified<TSubject, TContext> | Promise<Verified<TSubject, TContext>>;
}

/**
 * Build the `hwk` key scheme, for registration under `"hwk"` in
 * `signature`'s scheme map.
 */
export function hwk<TSubject, TContext = unknown>(
  options: HwkOptions<TSubject, TContext>,
): VerifiedKeyScheme<TSubject, TContext> {
  const { verify } = options;

  return {
    // Narrow the library's result to hwk's own proof: the inline key, its
    // thumbprint, and when it signed. The scheme discriminant and the
    // other schemes' extras (`jwt` and friends) don't exist here — that
    // this is hwk is static.
    verified: (result, ctx) =>
      verify(
        {
          publicKey: result.publicKey as PublicJsonWebKey,
          jwkThumbprint: result.thumbprint,
          // `created` is seconds; a Date is what a caller reasons about,
          // and the validity window has already been checked against it.
          createdAt: new Date(result.created * 1000),
        },
        ctx,
      ),
  };
}
