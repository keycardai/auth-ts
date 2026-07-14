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
 * `Scheme<TSubject, TContext>` for use with `createAuth`. Failure
 * paths throw `UnauthorizedError` — the middleware catches, calls
 * `challenge(err)` to build the WWW-Authenticate contribution, and
 * continues iteration. Successes return the subject (with optional
 * context payload).
 */

import { UnauthorizedError } from '@keycardai/auth'
import type {
  Scheme,
  SchemeResult,
  Verified,
  VerifyContext,
} from '@keycardai/auth'
import { challengeResponse } from '@keycardai/http-auth'

/**
 * Matches the `Authorization` header value for the Bearer scheme.
 *
 * Case-insensitive per RFC 7235 §2.1 ("The scheme name is
 * case-insensitive."). The optional whitespace + capture group means
 * both `"Bearer <token>"` and a bare `"Bearer"` (no token) match, but
 * with different capture group contents — the empty case is treated
 * as `invalid-credentials` rather than `no-credentials`, because the
 * client did announce Bearer but supplied nothing after it.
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
 * For richer failure signaling — carrying an `error_description` or
 * distinguishing sub-causes — throw `UnauthorizedError` with a
 * message (e.g. `new UnauthorizedError('token expired')`). The
 * message surfaces on the challenge as `error_description=`. Any
 * *other* thrown error is treated as unexpected (e.g. token DB down)
 * and propagates up to the core middleware's fail-forward path
 * where `onError` fires.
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

  return {
    async authenticate(req) {
      const header = req.headers.get('authorization')
      const match = header ? BEARER_PATTERN.exec(header) : null

      // No Authorization header, or a different scheme's header. This
      // is the fast path for unauthenticated crawlers — return
      // `undefined` to signal "no credentials attempted" without
      // paying the throw cost. The middleware's shared sentinel has
      // no `code`, so `challenge(err)` below emits the bare Bearer
      // challenge (no `error` param per RFC 6750 §3).
      if (!match) {
        return undefined
      }

      // Header matched Bearer but the token portion is empty or
      // whitespace-only ("Bearer" alone, or "Bearer   "). The client
      // DID attempt Bearer, so per RFC 6750 §3.1 the challenge carries
      // `error="invalid_token"`. We use the RFC value directly as the
      // internal `code`.
      const token = (match[1] ?? '').trim()
      if (token.length === 0) {
        throw new UnauthorizedError('Missing access token', {
          code: 'invalid_request',
        })
      }

      // Hand the token to the user's verify. `null`/`undefined` mean
      // "credentials invalid." Users who want to carry additional
      // failure context can throw `UnauthorizedError` themselves; the
      // throw propagates up to the middleware's run loop, which calls
      // `challenge(err)` on us to build the contribution. If they set
      // `code` on the throw, it must be an RFC 6750 error value
      // (`invalid_token`, `invalid_request`, `insufficient_scope`).
      const verified = await options.verify(token, { req })
      if (verified == null) {
        throw new UnauthorizedError('Invalid access token', {
          code: 'invalid_token',
        })
      }

      return toSuccess<TSubject, TContext>(verified)
    },

    /**
     * Translates an `AuthError` (or `undefined` for the "no
     * credentials attempted" fast-path) into a Bearer-specific
     * challenge per RFC 6750. Called by the middleware whenever
     * `authenticate()` returned `undefined`, or `authenticate()` or a
     * downstream handler threw an `AuthError`:
     *
     * - **`undefined` or 401 with no `code`** — emit the bare Bearer
     *   challenge, omitting `error` (RFC 6750 §3: "the resource server
     *   SHOULD NOT include an error code" when no auth info was sent).
     * - **401 with a `code`** — emit `error="<code>"`. Bearer's own
     *   throws use `invalid_token` (RFC 6750 §3.1); users can throw
     *   with any RFC 6750 error value. `Error.message`, when present,
     *   surfaces as `error_description`.
     * - **403** — emit `error="insufficient_scope"` by default (RFC
     *   6750 §3); overridable via `err.code`. Populates `scope` from
     *   `err.scope` if provided (see `ForbiddenError`).
     * - **Other statuses** — return `undefined`; the caller falls back
     *   to emitting the response with no `WWW-Authenticate` header.
     */
    challenge(err) {
      // Bare Bearer challenge: middleware handed us `undefined` (no
      // credentials attempted), or the caller threw a 401 without a
      // code. Both mean "no error code in the challenge" per RFC 6750
      // §3.
      if (!err || (err.status === 401 && !err.code)) {
        return challengeResponse([
          {
            scheme: 'Bearer',
            ...(Object.keys(baseParams).length > 0
              ? { params: baseParams }
              : {}),
          },
        ])
      }
      if (err.status === 401) {
        // err.code is set (would have taken the bare branch otherwise).
        const params: Record<string, string> = {
          ...baseParams,
          error: err.code as string,
        }
        // Surface user-supplied `Error.message` as `error_description`
        // (RFC 6750 §3). Empty string (unset message) is falsy, so
        // this naturally skips when no message was provided.
        if (err.message) {
          params.error_description = err.message
        }
        return challengeResponse([{ scheme: 'Bearer', params }])
      }
      if (err.status === 403) {
        // Default 403 error code per RFC 6750 §3; caller can override
        // by setting `code` on the ForbiddenError.
        const params: Record<string, string> = {
          ...baseParams,
          error: err.code ?? 'insufficient_scope',
        }
        if (err.message) {
          params.error_description = err.message
        }
        // Read scope from a ForbiddenError-shaped error. Duck-typed
        // so third-party 403 errors that follow the same convention
        // (a `scope` array on the error) participate without needing
        // to subclass ForbiddenError.
        const scope = (err as { scope?: unknown }).scope
        if (Array.isArray(scope) && scope.length > 0) {
          params.scope = scope.join(' ')
        }
        return challengeResponse([{ scheme: 'Bearer', params }], {
          status: 403,
        })
      }
      return undefined
    },
  }
}

/**
 * Normalizes the `Verified` union returned by a user's verify callback
 * into a `SchemeResult` (`{ subject, context? }`). The verify contract
 * accepts either the raw subject or `{ subject, context }` for
 * ergonomics — this helper picks the right shape.
 *
 * Note: the `null`/`undefined` cases are handled upstream so they
 * never reach here.
 */
function toSuccess<TSubject, TContext>(
  verified: TSubject | { subject: TSubject; context?: TContext },
): SchemeResult<TSubject, TContext> {
  if (isRichVerified<TSubject, TContext>(verified)) {
    return verified.context === undefined
      ? { subject: verified.subject }
      : { subject: verified.subject, context: verified.context }
  }
  return { subject: verified }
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
