import type { FailCause } from './types.js'


/**
 * Additional context a caller can attach to an `AuthError`.
 *
 * - `cause` distinguishes shape-adjacent failure modes at the same
 *   HTTP status. Bearer, for instance, uses it to differentiate
 *   "no credentials sent" (emit a bare challenge per RFC 6750 §3)
 *   from "credentials sent but invalid" (emit `error="invalid_token"`
 *   per §3.1) — both are 401.
 * - `requiredScope` is the primary structured field for 403s —
 *   schemes that understand scope (Bearer, per RFC 6750) use it to
 *   compose the `scope` parameter on their challenge.
 * - `message` becomes the `Error.message` if provided.
 *
 * Other schemes may inspect arbitrary additional properties.
 */
export type AuthReason = {
  cause?: FailCause
  requiredScope?: string[]
  message?: string
  [key: string]: unknown
}

/**
 * Base class for HTTP-shaped auth errors. Carries a `status` and an
 * optional `reason` blob that schemes can inspect when building a
 * challenge. Thrown from either a `verify` callback (during scheme
 * iteration) or from a downstream handler (after successful auth).
 *
 * The main auth `run` catches these:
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
  readonly reason?: AuthReason

  constructor(status: number, reason: AuthReason = {}) {
    super(reason.message ?? `AuthError ${status}`)
    this.name = 'AuthError'
    this.status = status
    this.reason = reason
  }
}

/**
 * Structural type-guard for auth errors.
 *
 * Recognizes anything with a numeric `status` property as an
 * `AuthError` — including `AuthError` instances thrown from a
 * different module copy (which `instanceof` misses) and errors
 * constructed by third-party schemes that don't subclass `AuthError`.
 * The `reason` field is not required by the guard, so scheme code
 * that reads `err.reason.<x>` should use optional chaining.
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
  constructor(reason: AuthReason = {}) {
    super(400, reason)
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
  constructor(reason: AuthReason = {}) {
    super(401, reason)
    this.name = 'UnauthorizedError'
  }
}

/**
 * 403 Forbidden. Thrown from a downstream handler to signal that the
 * authenticated subject is not permitted to perform the requested
 * action. `requiredScope` communicates what would be needed — schemes
 * that support scoped authorization (Bearer, RFC 6750) use it in the
 * `insufficient_scope` challenge.
 */
export class ForbiddenError extends AuthError {
  constructor(reason: AuthReason = {}) {
    super(403, reason)
    this.name = 'ForbiddenError'
  }
}
