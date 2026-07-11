/**
 * The authentication primitive.
 *
 * `createAuth` returns an `Auth<TSubject>` instance that owns its own
 * `AsyncLocalStorage`. Every request that authenticates successfully runs
 * its downstream handler inside a store scope, so `getSubject()` (and the
 * other context getters) can be called anywhere downstream — including
 * from framework handlers arbitrary async depth away — without any
 * mutation of the Request or the framework's own context object.
 *
 * The core exposes only a handler-wrapping primitive (`authenticate`);
 * framework middleware shapes are constructed in the adapter packages by
 * passing a per-request closure as the `handler`. The body itself is
 * small — see `run` below. Everything else in this module is packaging.
 */

import { AsyncLocalStorage } from 'node:async_hooks'
import { composeChallenges } from './challenge.js'
import { isAuthError, UnauthorizedError } from './errors.js'
import type { AuthError } from './errors.js'

/**
 * Shared, module-level sentinel error used when a scheme returns
 * `undefined` from `authenticate()` (the fast-path "no credentials
 * attempted" signal). Reusing one instance avoids per-request Error
 * allocation and stack-capture cost. Nothing consults its stack — the
 * scheme's `challenge(err)` only reads `status` and `reason.cause`.
 */
const NO_CREDS_ERROR = new UnauthorizedError({ cause: 'no-credentials' })
import type {
  Auth,
  Challenge,
  CreateAuthOptions,
  Handler,
  Scheme,
  SchemeErrorEvent,
} from './types.js'

/**
 * The value stashed in AsyncLocalStorage for the duration of a downstream
 * handler's execution when a scheme has successfully authenticated.
 *
 * `scheme` is retained (not just its name) so that when downstream throws
 * `AuthError`, the middleware can ask the *same* scheme that authenticated
 * to translate the error into a scheme-appropriate challenge (e.g. Bearer's
 * `insufficient_scope` on a `ForbiddenError`).
 */
type StoreEntry<TSubject> = {
  subject: TSubject
  scheme: Scheme<TSubject, unknown>
  context: unknown
}

/**
 * Constructs a scoped authentication instance.
 *
 * The generic `TSubject` names the shape of the authenticated principal
 * (user, service account, machine identity — whatever your `verify`
 * callback returns). Every scheme handed to the returned
 * `auth.authenticate()` must produce a `TSubject`, and every call to
 * `auth.getSubject()` returns one — TypeScript enforces the contract at
 * both boundaries.
 *
 * The `AsyncLocalStorage` instance backing the returned auth is private to
 * this call. Two `createAuth<User>()` invocations produce independent auth
 * scopes; they will not see each other's subjects. This is what makes it
 * safe to have (for example) a `publicAuth` and an `adminAuth` in the same
 * app.
 *
 * @param options - Optional configuration. Currently supports `onError`,
 *   a hook fired when a scheme throws an unexpected (non-`AuthError` or
 *   5xx) error. Defaults to `console.error`.
 *
 * @example
 * ```ts
 * // auth.ts — declare once, import everywhere
 * export const auth = createAuth<User>()
 *
 * // server.ts
 * Deno.serve(auth.authenticate(
 *   [bearer({ verify: async (token) => db.userByToken(token) })],
 *   async (req) => Response.json(auth.getSubject())
 * ))
 * ```
 */
export function createAuth<TSubject>(
  options: CreateAuthOptions = {},
): Auth<TSubject> {
  const store = new AsyncLocalStorage<StoreEntry<TSubject>>()
  const onError = options.onError ?? defaultOnError

  /**
   * The single, canonical implementation of scheme iteration. The
   * `authenticate(schemes, handler)` factory is a thin closure over
   * this; framework adapters call it indirectly by passing a per-
   * request closure as the `handler`.
   *
   * Contract:
   * - Iterate `schemes` in caller order (the array's order is the
   *   preference order emitted in the WWW-Authenticate header).
   * - The first scheme that returns `{ status: 'success' }` short-
   *   circuits: subsequent schemes are not consulted. Its subject and
   *   context are stashed in ALS for the downstream handler.
   * - A scheme that returns `{ status: 'fail' }` contributes its
   *   challenge to the aggregate; iteration continues.
   * - A scheme that returns `undefined` is signaling the fast-path
   *   "no credentials attempted" (no header / wrong-scheme header).
   *   Equivalent to a throw of `UnauthorizedError({ cause:
   *   'no-credentials' })`, but with no allocation or stack-capture
   *   cost. The scheme's `challenge(err)` is asked to contribute a
   *   challenge with a shared sentinel error, and iteration continues.
   * - A scheme whose `authenticate()` throws an `AuthError` with a
   *   4xx status is treated as an authentication failure — the
   *   scheme's `challenge(err)` is asked to contribute a challenge
   *   (may return undefined), and iteration continues.
   * - Any other thrown value (non-`AuthError`, or `AuthError` with a
   *   non-4xx status) is treated as unexpected (fail-forward): its
   *   challenge is NOT contributed, `onError` is invoked, iteration
   *   continues. Rationale: keep the auth path available when a single
   *   scheme's backing store (a DB, an IdP) is down.
   */
  async function run(
    schemes: readonly Scheme<TSubject, any>[],
    req: Request,
    handler: Handler,
  ): Promise<Response> {
    const challenges: Challenge[] = []

    for (const scheme of schemes) {
      let result
      try {
        result = await scheme.authenticate(req)
      } catch (error) {
        // 4xx AuthError from a scheme (typically thrown by its verify
        // callback to signal e.g. an expired token) is treated as an
        // authentication failure: the scheme gets to contribute a
        // challenge via `challenge(err)`, and iteration continues.
        // Structural check on `.status` (not `instanceof`) so third-
        // party schemes' own error classes participate seamlessly and
        // dual-realm module copies don't misclassify.
        if (isAuthError(error) && isClientError(error.status)) {
          const challenge = scheme.challenge?.(error)
          if (challenge) challenges.push(challenge)
          continue
        }
        // Anything else — unexpected. Fail-forward: log via the
        // operator's hook (default console.error) and skip this
        // scheme entirely, including any challenge it might have.
        safeInvokeOnError(onError, {
          scheme: scheme as Scheme<unknown, unknown>,
          error,
          request: req,
        })
        continue
      }

      // Fast-path: scheme returned undefined to signal "no credentials
      // attempted." Treated as equivalent to a thrown UnauthorizedError
      // with cause=no-credentials, but without the throw. We call the
      // scheme's challenge translator with a shared sentinel so nothing
      // consumer-facing changes.
      if (result === undefined) {
        const challenge = scheme.challenge?.(NO_CREDS_ERROR)
        if (challenge) challenges.push(challenge)
        continue
      }

      if (result.status === 'success') {
        const entry: StoreEntry<TSubject> = {
          subject: result.subject,
          scheme: scheme as Scheme<TSubject, unknown>,
          context: result.context,
        }
        // Wrap the downstream handler in an ALS scope so `getSubject()`
        // and friends work anywhere in its async subtree. The try/catch
        // is *inside* the store.run callback so an `AuthError` thrown
        // from downstream still sees the store — the successful scheme
        // is what translates the error into a response challenge.
        return store.run(entry, async () => {
          try {
            return await handler(req)
          } catch (err) {
            if (isAuthError(err)) {
              return errorResponse(err, entry.scheme)
            }
            throw err
          }
        })
      }

      challenges.push(result.challenge)
    }

    // No scheme succeeded. Emit a 401 with the aggregate challenges.
    return unauthenticatedResponse(challenges)
  }

  /**
   * The handler-wrapping primitive: `(schemes, handler) => Handler`.
   *
   * The returned function is a WHATWG-fetch-native handler that can be
   * mounted directly on any runtime that accepts `(req) => Response`
   * (Cloudflare Workers, `Deno.serve`, `Bun.serve`, Next.js Route
   * Handlers). Framework integrations (Hono, H3, Express) construct
   * their own middleware locally by passing a per-request closure as
   * the `handler` argument — see the framework adapter packages.
   */
  const authenticate: Auth<TSubject>['authenticate'] =
    (schemes, handler) => (req) => run(schemes, req, handler)

  /**
   * Reads the current ALS entry, throwing if called outside a scope
   * established by a successful authentication. Called by every context
   * getter to enforce the invariant "you only call these inside an
   * authenticated handler."
   */
  function getEntry(): StoreEntry<TSubject> {
    const entry = store.getStore()
    if (entry === undefined) {
      throw new Error(
        'no auth context — this getter must be called inside an authenticated handler',
      )
    }
    return entry
  }

  return {
    authenticate,
    /** Returns the authenticated subject. Throws outside an auth scope. */
    getSubject: () => getEntry().subject,
    /** Returns the scheme that authenticated this request. Throws outside an auth scope. */
    getScheme: () => getEntry().scheme,
    /**
     * Returns any context surfaced by the scheme's `verify` callback
     * (e.g., granted scope for Bearer, session data for a cookie
     * scheme). The generic `T` is a caller-declared cast — the context
     * type is erased in the store, so callers narrow at read time.
     * Throws outside an auth scope.
     */
    getContext: <T = unknown>() => getEntry().context as T | undefined,
  }
}

function isClientError(status: number): boolean {
  return status >= 400 && status < 500
}

/**
 * Builds the 401 response emitted when no scheme in the iteration
 * succeeded.
 *
 * Per RFC 7235 §4.1 the response MUST carry a `WWW-Authenticate` header;
 * multiple challenges are legal and semantically equivalent whether split
 * across multiple headers or joined into one. We join into one for
 * broadest client compatibility. If no schemes were consulted (or every
 * scheme errored and was skipped), no header is set — this shouldn't
 * happen in practice because `authenticate()` requires at least one
 * scheme, but the defensive branch keeps us honest.
 */
function unauthenticatedResponse(challenges: readonly Challenge[]): Response {
  const headers = new Headers()
  if (challenges.length > 0) {
    headers.set('WWW-Authenticate', composeChallenges(challenges))
  }
  return new Response(null, { status: 401, headers })
}

/**
 * Builds the response when a downstream handler throws `AuthError`.
 *
 * The response status is taken from the thrown error, and the successful
 * scheme is asked to translate the error into a scheme-appropriate
 * `WWW-Authenticate` challenge. Bearer, following RFC 6750 §3, produces
 * `Bearer error="insufficient_scope", scope="..."` for a `ForbiddenError`
 * carrying `requiredScope`. Schemes with no natural translation return
 * `undefined` and the response goes out without a `WWW-Authenticate`
 * header — still valid per RFC 7235 (the header is only required on 401).
 */
function errorResponse(
  err: AuthError,
  scheme: Scheme<unknown, unknown>,
): Response {
  const headers = new Headers()
  const challenge = scheme.challenge?.(err)
  if (challenge) {
    headers.set('WWW-Authenticate', composeChallenges([challenge]))
  }
  return new Response(null, { status: err.status, headers })
}

/**
 * The default `onError` hook. Fires when a scheme throws an unexpected
 * error (non-`AuthError`, or `AuthError` with a non-4xx status). Users
 * configure a real logger via `createAuth({ onError })`; the console
 * default exists because a silently-broken scheme is worse than console
 * noise in dev.
 *
 * Note: 4xx `AuthError` thrown from a scheme is NOT unexpected — it's an
 * intentional failure signal (e.g. verify saying "token expired"),
 * translated to a challenge by the scheme itself before ever reaching
 * this hook.
 */
function defaultOnError(event: SchemeErrorEvent): void {
  console.error(
    '[@keycardai/auth] scheme threw during authentication:',
    event.error,
  )
}

/**
 * Invokes the user-supplied `onError` hook with defensive best-effort
 * semantics: a broken observability hook must not break auth. If the
 * user's hook itself throws, we log via `console.warn` and continue.
 */
function safeInvokeOnError(
  hook: (event: SchemeErrorEvent) => void,
  event: SchemeErrorEvent,
): void {
  try {
    hook(event)
  } catch (err) {
    console.warn('[@keycardai/auth] onError hook threw:', err)
  }
}
