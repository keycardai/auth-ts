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
 * `Scheme<TSubject, TContext>` for use with `createAuth`. The verify
 * callback determines both `TSubject` (what `getSubject()` returns
 * downstream) and `TContext` (any additional payload — granted scope,
 * expiry, token id — that the scheme wants to surface via
 * `getContext()`).
 */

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
 * to a subject (a user, service account, etc.) or return `null` /
 * `undefined` if the token is invalid.
 *
 * Return shapes accepted:
 * - `TSubject` — the simple case; the value is the subject.
 * - `{ subject, context }` — when you want to surface additional
 *   payload alongside the subject (granted scope, expiry, etc.).
 *   Retrieved downstream via `auth.getContext()`.
 * - `null` or `undefined` — token is invalid. Emits a 401 with an
 *   `invalid_token` challenge.
 *
 * Any thrown error is treated as unexpected (e.g. token DB is down)
 * and propagates up to the middleware's fail-forward path where the
 * core `onError` hook fires — do not throw from verify to signal
 * "invalid credentials." Return `null` instead.
 */
export type BearerVerify<TSubject, TContext = void> = (
  token: string,
  ctx: VerifyContext,
) => Promise<Verified<TSubject, TContext>>

/**
 * Options for constructing a Bearer scheme instance.
 *
 * @property realm - Optional realm string emitted as `realm="..."` in
 *   the WWW-Authenticate challenge. Purely informational; clients rarely
 *   act on it. Omit if you don't have a meaningful realm.
 * @property verify - The credential resolver. See {@link BearerVerify}.
 */
export type BearerOptions<TSubject, TContext = void> = {
  realm?: string
  verify: BearerVerify<TSubject, TContext>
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
export function bearer<TSubject, TContext = void>(
  options: BearerOptions<TSubject, TContext>,
): Scheme<TSubject, TContext> {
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

      // Hand the token to the user's verify. `null` or `undefined`
      // signals "credentials invalid" — mapped to invalid_token per
      // RFC 6750 §3.1. Any thrown error is treated as unexpected
      // (e.g. the token DB is down) and propagates up to the core
      // middleware's fail-forward path where `onError` fires.
      const verified = await options.verify(token, { req })
      if (verified == null) {
        return {
          status: 'fail',
          challenge: invalidTokenChallenge(baseParams),
          cause: 'invalid-credentials',
        }
      }

      return toSuccess<TSubject, TContext>(verified)
    },

    /**
     * Translates an `AuthError` into a Bearer-specific challenge per
     * RFC 6750 §3.
     *
     * Called by the middleware in two situations:
     * - A `verify` callback threw an `UnauthorizedError` (401) — emit
     *   `error="invalid_token"` (RFC 6750 §3.1).
     * - A downstream handler threw a `ForbiddenError` (403) — emit
     *   `error="insufficient_scope"`, optionally with `scope` populated
     *   from `err.reason.requiredScope`.
     *
     * Other statuses return `undefined` (no Bearer-specific challenge)
     * and the caller falls back to emitting the response with no
     * `WWW-Authenticate` header.
     */
    challenge(err) {
      if (err.status === 401) {
        return {
          scheme: 'Bearer',
          params: { ...baseParams, error: 'invalid_token' },
        }
      }
      if (err.status === 403) {
        const params: Record<string, string> = {
          ...baseParams,
          error: 'insufficient_scope',
        }
        // Defensive `?.` — err may be a duck-typed error from a
        // third-party scheme without a `reason` field.
        const requiredScope = err.reason?.requiredScope
        if (requiredScope && requiredScope.length > 0) {
          params.scope = requiredScope.join(' ')
        }
        return { scheme: 'Bearer', params }
      }
      return undefined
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
 * accepts either the raw subject or `{ subject, context }` for
 * ergonomics — this helper picks the right shape.
 *
 * Note: the `null` case is handled upstream so it never reaches here.
 */
function toSuccess<TSubject, TContext>(
  verified: TSubject | { subject: TSubject; context?: TContext },
): SchemeResult<TSubject, TContext> {
  if (isRichVerified<TSubject, TContext>(verified)) {
    return verified.context === undefined
      ? { status: 'success', subject: verified.subject }
      : {
          status: 'success',
          subject: verified.subject,
          context: verified.context,
        }
  }
  return { status: 'success', subject: verified }
}

/**
 * Discriminates the `{ subject, context }` rich form of `Verified`
 * from a raw `TSubject`. Heuristic: object-shaped values that carry a
 * `subject` key are treated as the rich form. In the pathological case
 * where `TSubject` itself has a `subject` field, callers should use the
 * rich form explicitly to disambiguate.
 */
function isRichVerified<TSubject, TContext>(
  v: TSubject | { subject: TSubject; context?: TContext },
): v is { subject: TSubject; context?: TContext } {
  return typeof v === 'object' && v !== null && 'subject' in v
}
