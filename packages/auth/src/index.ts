/**
 * `@keycardai/auth` — the batteries-included entry point.
 *
 * Composes `@keycardai/auth-core`, `@keycardai/auth-http-bearer`, and
 * `@keycardai/auth-via` into a single factory: hand it an OIDC
 * issuer, receive an `Auth` instance whose `authenticate(handler)`
 * is pre-wired with a JWKS-backed Bearer scheme.
 *
 * If your setup needs anything beyond one issuer / one Bearer scheme
 * (multiple issuers, custom scheme implementations, Basic alongside
 * Bearer, non-OIDC JWKS URLs), drop down to `@keycardai/auth-core`
 * + `@keycardai/auth-via` and call `auth.authenticate(schemes,
 * handler)` yourself.
 *
 * @example
 * ```ts
 * import { createAuth } from '@keycardai/auth'
 *
 * const auth = createAuth({
 *   issuer: 'https://accounts.google.com',
 *   audience: 'my-client-id',
 * })
 *
 * export default auth.authenticate(async (req) =>
 *   Response.json(auth.getSubject()),
 * )
 * ```
 */

import { createAuth as coreCreateAuth, ForbiddenError } from '@keycardai/auth-core'
import type {
  CreateAuthOptions as CoreCreateAuthOptions,
  Handler,
  Scheme,
} from '@keycardai/auth-core'
import { Entity, via } from '@keycardai/auth-via'
import type { AuthContext } from '@keycardai/auth-via'

// Errors and the structural type-guard travel with the bundle — these
// are the pieces users interact with in their route handlers. Anyone
// composing schemes or writing their own scheme should reach for
// `@keycardai/auth-core` directly instead.
export {
  AuthError,
  BadRequestError,
  ForbiddenError,
  UnauthorizedError,
  isAuthError,
} from '@keycardai/auth-core'
export type {
  AuthErrorInit,
  ForbiddenErrorInit,
} from '@keycardai/auth-core'
// `Entity` (subject) and `AuthContext` (authentication artifact)
// come from `@keycardai/auth-via` — via owns the identity-provider
// abstraction. Re-exported here so a typical bundle-only app has a
// single import surface.
export { Entity } from '@keycardai/auth-via'
export type { AuthContext, EntityType } from '@keycardai/auth-via'

/**
 * Options for the bundle's `createAuth`. Extends core's
 * `CreateAuthOptions` (`onError`) with the OIDC issuer configuration
 * that `via` needs to wire the Bearer scheme.
 *
 * @property issuer - OIDC issuer URL. JWKS is discovered via
 *   `${issuer}/.well-known/openid-configuration`.
 * @property audience - Expected `aud` claim value. Rejects tokens
 *   whose audience doesn't match.
 * @property onError - Inherited from core. Fires when a scheme
 *   throws unexpectedly (5xx or non-`AuthError`). Defaults to
 *   `console.error`.
 */
export type CreateAuthOptions = CoreCreateAuthOptions & {
  issuer: string
  audience?: string
}

/**
 * The bundle's `Auth` shape. Same surface as core's `Auth`, but with
 * `authenticate` curried — the schemes are wired at construction
 * time so callers only supply the downstream handler.
 *
 * Defaults `TSubject` to `Entity` (via's identity abstraction) and
 * `getContext<T>()` to `AuthContext`. The generic on `TSubject` is
 * kept so adapters and hand-rolled Auth wrappers can carry a
 * different subject shape structurally.
 */
export type Auth<TSubject = Entity> = {
  authenticate(handler: Handler): Handler
  getSubject(): TSubject
  getScheme(): Scheme<TSubject, unknown>
  getContext<T = AuthContext>(): T | undefined
  /**
   * Assert that every scope token in `required` is present on the
   * current request's `AuthContext.scope`. Throws `ForbiddenError` if
   * any are missing — the middleware translates that into a 403 with
   * `error="insufficient_scope"` and `scope="<missing tokens>"` on
   * the `WWW-Authenticate` header per RFC 6750 §3.
   *
   * ```ts
   * app.on('POST', '/admin/users', async () => {
   *   auth.requireScope(['admin:write'])
   *   // ... proceed only if the granted scope covers admin:write
   * })
   * ```
   */
  requireScope(required: readonly string[]): void
}

/**
 * Constructs an authentication instance pre-wired to an OIDC issuer.
 * Under the hood this instantiates a core `Auth<Entity>` and hands
 * it the single JWKS-backed Bearer scheme built by `via`.
 *
 * The resolved subject is always an `Entity` — via's normalized
 * "user or application" identity. Raw JWT claims (when the caller
 * needs scheme-specific data) live on `AuthContext.raw` and can be
 * cast to `JWTClaims` from `@keycardai/oauth/jwt/signer`.
 */
export function createAuth(options: CreateAuthOptions): Auth<Entity> {
  // exactOptionalPropertyTypes: only pass onError if the caller
  // actually set one; passing `onError: undefined` would fail the
  // type check against `CoreCreateAuthOptions`.
  const auth = coreCreateAuth<Entity, AuthContext>(
    options.onError !== undefined ? { onError: options.onError } : {},
  )

  const schemes = via({
    issuer: options.issuer,
    ...(options.audience !== undefined ? { audience: options.audience } : {}),
    schemes: ['bearer'] as const,
  })

  return {
    authenticate: (handler) => auth.authenticate(schemes, handler),
    getSubject: () => auth.getSubject(),
    getScheme: () => auth.getScheme(),
    // This package's own surface keeps the per-call generic; the core
    // instance is typed AuthContext, so the cast narrows, never invents.
    getContext: <T = AuthContext>() => auth.getContext() as T | undefined,
    requireScope: (required) => {
      assertScope(auth.getContext(), required)
    },
  }
}

/**
 * Compare a set of required scope tokens against what the current
 * `AuthContext` carries. Throws `ForbiddenError` with the *missing*
 * tokens in the error's `scope` field so the Bearer challenge emits
 * them (RFC 6750 §3 — "the scope necessary to access the protected
 * resource").
 *
 * Missing context (no auth ran, or the winning scheme didn't populate
 * a context) is treated as "no scope granted" — every requirement is
 * reported missing.
 */
function assertScope(
  context: AuthContext | undefined,
  required: readonly string[],
): void {
  const granted = new Set(context?.scope ?? [])
  const missing = required.filter((s) => !granted.has(s))
  if (missing.length === 0) return
  throw new ForbiddenError(
    `insufficient scope: ${missing.join(' ')}`,
    { code: 'insufficient_scope', scope: [...missing] },
  )
}
