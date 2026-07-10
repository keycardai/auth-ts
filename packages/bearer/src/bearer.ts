/**
 * The Bearer HTTP authentication scheme (RFC 6750).
 *
 * Bearer is the workhorse of modern web APIs: the client sends an opaque
 * token in the `Authorization: Bearer <token>` header, and the server
 * hands the token to a user-supplied `verify` callback that resolves it
 * to a subject. RFC 6750 defines the specific error codes we emit on
 * failure (`invalid_token`, `insufficient_scope`) and the `scope`
 * parameter used to communicate authorization requirements.
 *
 * This module exports a factory `bearer(options)` that returns a
 * `Scheme<TSubject, TMetadata>` for use with `createAuth`. The verify
 * callback determines both `TSubject` (what `getSubject()` returns
 * downstream) and `TMetadata` (any additional payload — granted scope,
 * expiry, token id — that the scheme wants to surface via
 * `getMetadata()`).
 */

import { VerifyRejection } from '@keycardai/auth'
import type {
  Challenge,
  Scheme,
  SchemeResult,
  Verified,
  VerifyContext,
} from '@keycardai/auth'

/**
 * Matches the `Authorization` header value for the Bearer scheme.
 *
 * Case-insensitive per RFC 7235 §2.1 ("The scheme name is
 * case-insensitive."). The optional whitespace + capture group means
 * both `"Bearer <token>"` and a bare `"Bearer"` (no token) match, but
 * with different capture group contents — the empty case gets caught
 * downstream and mapped to `invalid-credentials` rather than
 * `no-credentials`, because the client did announce Bearer but supplied
 * nothing after it.
 */
const BEARER_PATTERN = /^Bearer(?:\s+(.*))?$/i

/**
 * User-supplied verify callback: given the parsed bearer token, resolve
 * to a subject (a user, service account, etc.) or `null` if the token
 * is invalid.
 *
 * Return shapes accepted:
 * - `TSubject` — the simple case; the value is the subject.
 * - `{ subject, metadata }` — when you want to surface additional
 *   payload alongside the subject (granted scope, expiry, etc.).
 *   Retrieved downstream via `auth.getMetadata()`.
 * - `null` — token is invalid. Emits a 401 with an `invalid_token`
 *   challenge.
 *
 * To signal a specific failure cause (e.g. `'expired'`) while still
 * emitting the invalid_token challenge, throw `VerifyRejection` from
 * `@keycardai/auth` — it is caught and translated inside the scheme.
 * Any other thrown error propagates up to the middleware's fail-
 * forward path (see the core `onError` hook).
 */
export type BearerVerify<TSubject, TMetadata = void> = (
  token: string,
  ctx: VerifyContext,
) => Promise<Verified<TSubject, TMetadata>>

/**
 * Options for constructing a Bearer scheme instance.
 *
 * @property realm - Optional realm string emitted as `realm="..."` in
 *   the WWW-Authenticate challenge. Purely informational; clients rarely
 *   act on it. Omit if you don't have a meaningful realm.
 * @property verify - The credential resolver. See {@link BearerVerify}.
 */
export type BearerOptions<TSubject, TMetadata = void> = {
  realm?: string
  verify: BearerVerify<TSubject, TMetadata>
}

/**
 * Constructs a Bearer authentication scheme instance.
 *
 * @example
 * ```ts
 * import { createAuth } from '@keycardai/auth'
 * import { bearer } from '@keycardai/auth-http-bearer'
 *
 * const auth = createAuth<User>()
 * const scheme = bearer({
 *   realm: 'api',
 *   verify: async (token) => db.userByToken(token),  // returns User | null
 * })
 *
 * export default auth.authenticate([scheme], async (req) => {
 *   return Response.json(auth.getSubject())
 * })
 * ```
 */
export function bearer<TSubject, TMetadata = void>(
  options: BearerOptions<TSubject, TMetadata>,
): Scheme<TSubject, TMetadata> {
  const baseParams: Record<string, string> = options.realm
    ? { realm: options.realm }
    : {}

  // Emitted when the client did NOT attempt Bearer auth (no header, or a
  // different scheme). Per RFC 6750 §3, the `error` param MUST be omitted
  // in this case — its absence signals "no credentials were sent" rather
  // than "the credentials sent were invalid."
  const noCredentialsChallenge: Challenge = {
    scheme: 'Bearer',
    ...(Object.keys(baseParams).length > 0 ? { params: baseParams } : {}),
  }

  return {
    async authenticate(req) {
      const header = req.headers.get('authorization')
      const match = header ? BEARER_PATTERN.exec(header) : null

      // No Authorization header, or the header uses a different scheme.
      // Emit the bare Bearer challenge (no `error` param) so the client
      // knows to try again with a token.
      if (!match) {
        return {
          status: 'fail',
          challenge: noCredentialsChallenge,
          cause: 'no-credentials',
        }
      }

      // Header matched Bearer but the token portion is empty or
      // whitespace-only ("Bearer" alone, or "Bearer   "). The client
      // DID attempt Bearer, so this is `invalid-credentials` rather
      // than `no-credentials`; per RFC 6750 §3.1 the challenge carries
      // `error="invalid_token"`.
      const token = (match[1] ?? '').trim()
      if (token.length === 0) {
        return {
          status: 'fail',
          challenge: invalidTokenChallenge(baseParams),
          cause: 'invalid-credentials',
        }
      }

      // Hand the token to the user's verify. A `VerifyRejection` is the
      // ergonomic signal for "reject this credential" — we catch it here
      // and translate to a fail result (preserving any `failCause` the
      // user supplied, e.g. 'expired'). Any *other* throw is unexpected
      // (e.g. the token DB is down) and propagates up to the core
      // middleware's fail-forward path where `onError` fires.
      let verified: Verified<TSubject, TMetadata>
      try {
        verified = await options.verify(token, { req })
      } catch (err) {
        if (err instanceof VerifyRejection) {
          return {
            status: 'fail',
            challenge: invalidTokenChallenge(baseParams),
            cause: err.failCause ?? 'invalid-credentials',
          }
        }
        throw err
      }

      // A `null` return from verify is the non-throwing rejection path —
      // treated identically to `VerifyRejection` without a `failCause`.
      if (verified === null) {
        return {
          status: 'fail',
          challenge: invalidTokenChallenge(baseParams),
          cause: 'invalid-credentials',
        }
      }

      return toSuccess<TSubject, TMetadata>(verified)
    },

    /**
     * Translates a scheme-agnostic `AuthorizationError` into a Bearer-
     * specific 403 challenge per RFC 6750 §3.
     *
     * If the error carries `requiredScope`, we emit `error=
     * "insufficient_scope", scope="<space-joined scopes>"` so the client
     * can display or request the additional privileges. Without a
     * `requiredScope`, we emit just `error="insufficient_scope"` — still
     * informative for the client, without inventing scope requirements
     * the caller didn't declare.
     */
    challengeForAuthorizationError(err) {
      const params: Record<string, string> = {
        ...baseParams,
        error: 'insufficient_scope',
      }
      const requiredScope = err.reason.requiredScope
      if (requiredScope && requiredScope.length > 0) {
        params.scope = requiredScope.join(' ')
      }
      return { scheme: 'Bearer', params }
    },
  }
}

/**
 * Builds the challenge emitted whenever the client presented Bearer
 * credentials that failed validation (empty token, verify rejected,
 * verify returned null). Per RFC 6750 §3.1, `error="invalid_token"`
 * distinguishes this case from "no credentials were sent" and MAY be
 * paired with `error_description` and `error_uri` — we don't emit
 * those to avoid leaking token internals in a challenge header.
 */
function invalidTokenChallenge(
  baseParams: Record<string, string>,
): Challenge {
  return {
    scheme: 'Bearer',
    params: { ...baseParams, error: 'invalid_token' },
  }
}

/**
 * Normalizes the `Verified` union returned by a user's verify callback
 * into a `SchemeResult` with `status: 'success'`. The verify contract
 * accepts either the raw subject or `{ subject, metadata }` for
 * ergonomics — this helper picks the right shape.
 *
 * Note: the `null` case is handled upstream so it never reaches here.
 */
function toSuccess<TSubject, TMetadata>(
  verified: TSubject | { subject: TSubject; metadata?: TMetadata },
): SchemeResult<TSubject, TMetadata> {
  if (isRichVerified<TSubject, TMetadata>(verified)) {
    return verified.metadata === undefined
      ? { status: 'success', subject: verified.subject }
      : {
          status: 'success',
          subject: verified.subject,
          metadata: verified.metadata,
        }
  }
  return { status: 'success', subject: verified }
}

/**
 * Discriminates the `{ subject, metadata }` rich form of `Verified`
 * from a raw `TSubject`. Heuristic: object-shaped values that carry a
 * `subject` key are treated as the rich form. In the pathological case
 * where `TSubject` itself has a `subject` field, callers should use the
 * rich form explicitly to disambiguate.
 */
function isRichVerified<TSubject, TMetadata>(
  v: TSubject | { subject: TSubject; metadata?: TMetadata },
): v is { subject: TSubject; metadata?: TMetadata } {
  return typeof v === 'object' && v !== null && 'subject' in v
}
