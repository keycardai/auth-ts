/**
 * Options for constructing an auth error. Extends the standard
 * `ErrorOptions` (so `cause` chains into `Error.cause` normally) and
 * adds a scheme-defined `code` for structured discrimination between
 * failure modes at the same HTTP status.
 */
export type AuthErrorInit = ErrorOptions & {
  code?: string
}

/**
 * Base class for HTTP-shaped auth errors.
 *
 * The constructor mirrors `Error` — message first, options second:
 * - `new AuthError('bad payment', { status: 402 })`
 * - `new AuthError('bad payment', { status: 402, code: 'card-declined' })`
 *
 * ### Fields
 * - `status` — HTTP status code (4xx). Determines the response status
 *   when this error escapes from a downstream handler; also gates the
 *   fail-forward vs authentication-failure branch when thrown from a
 *   scheme's `authenticate()`.
 * - `code` — optional scheme-defined string identifying the specific
 *   failure mode. Each scheme agrees on its own values (Bearer uses
 *   `'no-credentials'` and `'invalid-credentials'`, for example) and
 *   inspects them in its `challenge(err)` implementation to build the
 *   right `WWW-Authenticate` output. Untyped by design — different
 *   schemes emit disjoint vocabularies.
 * - `message` — inherited from `Error`. Surfaces on Bearer challenges
 *   as `error_description=`.
 *
 * ### Middleware handling
 * - **4xx** thrown from `scheme.authenticate()` are treated as
 *   authentication failures — the scheme's `challenge(err)` is asked
 *   to contribute a challenge, iteration continues, and if no scheme
 *   succeeds the aggregate response is a 401.
 * - **4xx** thrown from a downstream handler produce a response with
 *   the error's `status`, and the successful scheme's `challenge(err)`
 *   supplies the `WWW-Authenticate` header (if any).
 * - **5xx** (or thrown non-`AuthError` values) are treated as
 *   unexpected — the `onError` hook fires and iteration continues.
 *
 * Prefer the named subclasses ({@link BadRequestError},
 * {@link UnauthorizedError}, {@link ForbiddenError}) for the common
 * cases; construct `AuthError` directly for other 4xx statuses.
 */
export class AuthError extends Error {
  readonly status: number
  readonly code?: string

  constructor(
    message: string | undefined,
    options: AuthErrorInit & { status: number },
  ) {
    super(message, options)
    this.name = 'AuthError'
    this.status = options.status
    if (options.code !== undefined) this.code = options.code
  }
}

/**
 * Structural type-guard for auth errors.
 *
 * Recognizes anything with a numeric `status` property as an
 * `AuthError` — including `AuthError` instances thrown from a
 * different module copy (which `instanceof` misses) and errors
 * constructed by third-party schemes that don't subclass `AuthError`.
 *
 * Prefer this over `err instanceof AuthError` at boundaries where
 * errors may cross a package or realm.
 */
export function isAuthError(err: unknown): err is AuthError {
  return (
    typeof err === 'object' &&
    err !== null &&
    typeof (err as { status?: unknown }).status === 'number'
  )
}

/**
 * 400 Bad Request. Use from a `verify` callback to signal that the
 * credential is malformed at the transport level (before it can be
 * evaluated).
 */
export class BadRequestError extends AuthError {
  constructor()
  constructor(message: string, options?: AuthErrorInit)
  constructor(options: AuthErrorInit)
  constructor(a?: string | AuthErrorInit, b?: AuthErrorInit) {
    if (typeof a === 'string') super(a, { ...b, status: 400 })
    else super(undefined, { ...a, status: 400 })
    this.name = 'BadRequestError'
  }
}

/**
 * 401 Unauthorized. Use from a `verify` callback when the credential
 * itself is invalid — expired, revoked, signature mismatch. This is
 * a richer alternative to returning `null` from verify (which produces
 * the same category of response but without any context).
 */
export class UnauthorizedError extends AuthError {
  constructor()
  constructor(message: string, options?: AuthErrorInit)
  constructor(options: AuthErrorInit)
  constructor(a?: string | AuthErrorInit, b?: AuthErrorInit) {
    if (typeof a === 'string') super(a, { ...b, status: 401 })
    else super(undefined, { ...a, status: 401 })
    this.name = 'UnauthorizedError'
  }
}

/**
 * Options for constructing a {@link ForbiddenError}. Adds `scope` to
 * the base `AuthErrorInit` — a list of scope tokens the request would
 * need to satisfy. Schemes that support scoped authorization (Bearer,
 * RFC 6750) use it to compose the `scope` parameter on their
 * `insufficient_scope` challenge.
 */
export type ForbiddenErrorInit = AuthErrorInit & {
  scope?: string[]
}

/**
 * 403 Forbidden. Thrown from a downstream handler to signal that the
 * authenticated subject is not permitted to perform the requested
 * action. Carries an optional `scope` list — the tokens that would
 * satisfy the request. Bearer surfaces this as the `scope` parameter
 * on its `insufficient_scope` challenge (RFC 6750 §3).
 */
export class ForbiddenError extends AuthError {
  readonly scope?: string[]

  constructor()
  constructor(message: string, options?: ForbiddenErrorInit)
  constructor(options: ForbiddenErrorInit)
  constructor(
    a?: string | ForbiddenErrorInit,
    b?: ForbiddenErrorInit,
  ) {
    let scope: string[] | undefined
    if (typeof a === 'string') {
      scope = b?.scope
      super(a, { ...b, status: 403 })
    } else {
      scope = a?.scope
      super(undefined, { ...a, status: 403 })
    }
    this.name = 'ForbiddenError'
    if (scope !== undefined) this.scope = scope
  }
}
