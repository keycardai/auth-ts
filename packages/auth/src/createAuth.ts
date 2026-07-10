/**
 * The authentication middleware primitive.
 *
 * `createAuth` returns an `Auth<TSubject>` instance that owns its own
 * `AsyncLocalStorage`. Every request that authenticates successfully runs
 * its downstream handler inside a store scope, so `getSubject()` (and the
 * other context getters) can be called anywhere downstream — including
 * from framework handlers arbitrary async depth away — without any
 * mutation of the Request or the framework's own context object.
 *
 * The middleware body itself is small and readable — see `run` below.
 * Everything else in this module is packaging around that.
 */

import { AsyncLocalStorage } from 'node:async_hooks'
import { composeChallenges } from './challenge.js'
import { AuthorizationError } from './errors.js'
import type {
  Auth,
  AuthErrorEvent,
  Challenge,
  CreateAuthOptions,
  Handler,
  Middleware,
  Scheme,
} from './types.js'

/**
 * The value stashed in AsyncLocalStorage for the duration of a downstream
 * handler's execution when a scheme has successfully authenticated.
 *
 * `scheme` is retained (not just its name) so that when downstream throws
 * `AuthorizationError`, the middleware can ask the *same* scheme that
 * authenticated to translate the error into a scheme-appropriate 403
 * challenge (e.g. Bearer's `insufficient_scope`).
 */
type StoreEntry<TSubject> = {
  subject: TSubject
  scheme: Scheme<TSubject, unknown>
  metadata: unknown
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
 *   a hook fired when a scheme throws unexpectedly (see
 *   {@link CreateAuthOptions}). Defaults to `console.error`.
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
   * The single, canonical implementation of scheme iteration. Both the
   * `authenticate(schemes, handler)` primitive and the derived
   * `middleware(schemes)` composable ultimately call this.
   *
   * Contract:
   * - Iterate `schemes` in caller order (the array's order is the
   *   preference order emitted in the WWW-Authenticate header).
   * - The first scheme that returns `{ status: 'success' }` short-
   *   circuits: subsequent schemes are not consulted. Its subject and
   *   metadata are stashed in ALS for the downstream handler.
   * - A scheme that returns `{ status: 'fail' }` contributes its
   *   challenge to the aggregate; iteration continues.
   * - A scheme whose `authenticate()` *throws* is treated as
   *   unavailable (fail-forward): its challenge is NOT contributed,
   *   `onError` is invoked, iteration continues. Rationale: keep the
   *   auth path available when a single scheme's backing store (a DB, an
   *   IdP) is down.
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
        // Fail-forward: log via the operator's hook (default console.error)
        // and skip this scheme entirely, including its challenge.
        safeInvokeOnError(onError, {
          scheme: scheme as Scheme<unknown, unknown>,
          error,
          request: req,
        })
        continue
      }

      if (result.status === 'success') {
        const entry: StoreEntry<TSubject> = {
          subject: result.subject,
          scheme: scheme as Scheme<TSubject, unknown>,
          metadata: result.metadata,
        }
        // Wrap the downstream handler in an ALS scope so `getSubject()`
        // and friends work anywhere in its async subtree. The try/catch
        // is *inside* the store.run callback so `AuthorizationError`
        // thrown from downstream still sees the store — the successful
        // scheme is what translates the error into a 403 challenge.
        return store.run(entry, async () => {
          try {
            return await handler(req)
          } catch (err) {
            if (err instanceof AuthorizationError) {
              return authorizationResponse(err, entry.scheme)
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
   * Handlers). Framework-specific integrations (Hono, H3, Express) go
   * through {@link middleware} instead.
   */
  const authenticate: Auth<TSubject>['authenticate'] =
    (schemes, handler) => (req) => run(schemes, req, handler)

  /**
   * The composable middleware form: `(schemes) => Middleware`. Returns a
   * `(req, next) => Promise<Response>` that plugs into any framework
   * chain (via that framework's adapter).
   *
   * Under the hood this is just `run(schemes, req, () => next())` — the
   * middleware `next` becomes the "handler" from `run`'s perspective, so
   * the AuthorizationError catch and ALS scope still wrap the downstream
   * chain.
   */
  const middleware: Auth<TSubject>['middleware'] =
    (schemes) => (req, next) => run(schemes, req, () => next())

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
    middleware,
    /** Returns the authenticated subject. Throws outside an auth scope. */
    getSubject: () => getEntry().subject,
    /** Returns the scheme that authenticated this request. Throws outside an auth scope. */
    getScheme: () => getEntry().scheme,
    /**
     * Returns any metadata surfaced by the scheme's `verify` callback
     * (e.g., granted scope for Bearer, session data for a cookie
     * scheme). The generic `T` is a caller-declared cast — the metadata
     * type is erased in the store, so callers narrow at read time.
     * Throws outside an auth scope.
     */
    getMetadata: <T = unknown>() => getEntry().metadata as T | undefined,
  }
}

/**
 * Builds the 401 response.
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
 * Builds the 403 response when a downstream handler throws
 * `AuthorizationError` — the request was authenticated but is not
 * permitted to perform the requested action.
 *
 * We ask the specific scheme that authenticated the request to translate
 * the error into a scheme-appropriate challenge. Bearer, following RFC
 * 6750 §3, produces `Bearer error="insufficient_scope", scope="..."`.
 * Schemes with no natural notion of authorization failure (e.g. Basic)
 * return `undefined` and the 403 goes out without `WWW-Authenticate` —
 * still valid per RFC 7235 (the header is not required on 403 the way
 * it is on 401).
 */
function authorizationResponse(
  err: AuthorizationError,
  scheme: Scheme<unknown, unknown>,
): Response {
  const headers = new Headers()
  const challenge = scheme.challengeForAuthorizationError?.(err)
  if (challenge) {
    headers.set('WWW-Authenticate', composeChallenges([challenge]))
  }
  return new Response(null, { status: 403, headers })
}

/**
 * The default `onError` hook. Fires when a scheme throws unexpectedly
 * (e.g. its backing store is down). Users configure a real logger via
 * `createAuth({ onError })`; the console default exists because a
 * silently-broken scheme is worse than console noise in dev.
 *
 * Note: this does NOT fire for `VerifyRejection` — that's an expected
 * fail-path signal, translated by the scheme into a `{ status: 'fail' }`
 * result before it ever reaches this iteration loop.
 */
function defaultOnError(event: AuthErrorEvent): void {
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
  hook: (event: AuthErrorEvent) => void,
  event: AuthErrorEvent,
): void {
  try {
    hook(event)
  } catch (err) {
    console.warn('[@keycardai/auth] onError hook threw:', err)
  }
}
