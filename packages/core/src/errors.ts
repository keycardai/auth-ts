/**
 * What would satisfy a refused request — the neutral statement of an
 * authorization requirement, independent of any scheme's wire
 * vocabulary.
 *
 * A throw site (`requireScope`, a handler's own authorization check)
 * states the fact; the winning scheme's `challenge(err)` renders it in
 * its own protocol's terms. Bearer renders a scope requirement as
 * `error="insufficient_scope"` with a `scope` parameter (RFC 6750 §3);
 * AAuth renders requirements as an `AAuth-Requirement` challenge. The
 * throw site never chooses the rendering — the same refusal must
 * produce the right wire output whichever scheme authenticated the
 * request.
 *
 * A bag of optional facets rather than a discriminated union, because
 * facets compose: one refusal may require scope *and* (in the future)
 * a human-vouched credential. New facets extend this type without
 * breaking existing renderers, which read only the facets they know.
 */
export type AuthRequirement = {
  /** Scope tokens the request requires. */
  scope?: readonly string[];
};

/**
 * Options for constructing an auth error. Extends the standard
 * `ErrorOptions` (so `cause` chains into `Error.cause` normally) and
 * adds a scheme-defined `code` for structured discrimination between
 * failure modes at the same HTTP status, plus the scheme-neutral
 * `requires` statement of what would satisfy the request.
 */
export type AuthErrorInit = ErrorOptions & {
  code?: string;
  headers?: Record<string, string>;
  requires?: AuthRequirement;
};

/**
 * Base class for HTTP-shaped auth errors.
 *
 * Constructor mirrors native `Error(message, options)` — message
 * first, options second:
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
 *   RFC 6750 error codes: `'invalid_token'`, `'insufficient_scope'`,
 *   `'invalid_request'`) and inspects them in its `challenge(err)`
 *   implementation to build the right `WWW-Authenticate` output.
 *   Untyped by design — different schemes emit disjoint vocabularies.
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
  readonly status: number;
  readonly code?: string;
  /**
   * Response headers the error obliges — a `Retry-After`, or the challenge
   * headers the middleware lifts from a scheme's `challenge()` when it
   * rethrows in `challenges: 'throw'` mode. Applied to the response by
   * whatever boundary formats the error.
   */
  headers?: Record<string, string>;
  /**
   * What would satisfy the request, stated scheme-neutrally. See
   * {@link AuthRequirement}. Lives on the base class rather than
   * {@link ForbiddenError} alone because the status a requirement
   * renders at is itself scheme-dependent — Bearer answers a scope
   * shortfall with 403 (RFC 6750 §3), while a scheme whose protocol
   * can say "fetch this credential and retry" answers with a 401
   * challenge.
   */
  readonly requires?: AuthRequirement;

  constructor(message: string | undefined, options: AuthErrorInit & { status: number }) {
    super(message, options);
    this.name = "AuthError";
    this.status = options.status;
    if (options.code !== undefined) this.code = options.code;
    if (options.headers !== undefined) this.headers = options.headers;
    if (options.requires !== undefined) this.requires = options.requires;
  }
}

/**
 * Structural type-guard for auth errors.
 *
 * Recognizes anything with a numeric `status` property in the given
 * range as an `AuthError` — including `AuthError` instances thrown from
 * a different module copy (which `instanceof` misses) and errors
 * constructed by third-party schemes that don't subclass `AuthError`.
 *
 * The range is the caller's statement of which statuses it is prepared
 * to treat as authentication semantics: the middleware accepts any
 * client error (400–499, the default) from a scheme, whose errors are
 * auth errors by provenance, but only 401–403 from a downstream
 * handler — the statuses whose meaning belongs to authentication and
 * authorization — so a deployment's other status-bearing domain errors
 * propagate to its own boundary untouched.
 *
 * Prefer this over `err instanceof AuthError` at boundaries where
 * errors may cross a package or realm.
 */
export function isAuthError(err: unknown, min = 400, max = 499): err is AuthError {
  if (typeof err !== "object" || err === null) return false;
  const status = (err as { status?: unknown }).status;
  return typeof status === "number" && status >= min && status <= max;
}

/**
 * Structural accessor for an error's {@link AuthRequirement}.
 *
 * Like {@link isAuthError}, this reads the shape rather than the
 * class, so a requirement survives crossing a package or realm
 * boundary — and a scheme can render requirements thrown by code that
 * never imported this module. Returns `undefined` for anything that
 * doesn't carry a well-formed `requires` (including a `scope` facet
 * that isn't an array of strings), so renderers can trust what they
 * get back without re-validating.
 */
export function authRequirement(err: unknown): AuthRequirement | undefined {
  if (typeof err !== "object" || err === null) return undefined;
  const requires = (err as { requires?: unknown }).requires;
  if (typeof requires !== "object" || requires === null) return undefined;
  const scope = (requires as { scope?: unknown }).scope;
  if (scope !== undefined && !(Array.isArray(scope) && scope.every((s) => typeof s === "string"))) {
    return undefined;
  }
  return requires as AuthRequirement;
}

/**
 * 400 Bad Request. Use from a `verify` callback to signal that the
 * credential is malformed at the transport level (before it can be
 * evaluated).
 */
export class BadRequestError extends AuthError {
  constructor(message?: string, options?: AuthErrorInit) {
    super(message, { ...options, status: 400 });
    this.name = "BadRequestError";
  }
}

/**
 * 401 Unauthorized. Use from a `verify` callback when the credential
 * itself is invalid — expired, revoked, signature mismatch. This is
 * a richer alternative to returning `null` from verify (which produces
 * the same category of response but without any context).
 */
export class UnauthorizedError extends AuthError {
  constructor(message?: string, options?: AuthErrorInit) {
    super(message, { ...options, status: 401 });
    this.name = "UnauthorizedError";
  }
}

/**
 * Options for constructing a {@link ForbiddenError}.
 *
 * @deprecated-field `scope` — superseded by the scheme-neutral
 * `requires: { scope: [...] }` on {@link AuthErrorInit}, which lets
 * the winning scheme choose the rendering instead of baking in
 * Bearer's. Still honored by Bearer's challenge for compatibility.
 */
export type ForbiddenErrorInit = AuthErrorInit & {
  /** @deprecated Use `requires: { scope: [...] }` instead. */
  scope?: string[];
};

/**
 * 403 Forbidden. Thrown from a downstream handler to signal that the
 * authenticated subject is not permitted to perform the requested
 * action.
 *
 * For a refusal that a different credential could satisfy, state the
 * requirement neutrally — `{ requires: { scope: [...] } }` — and let
 * the winning scheme render it: Bearer emits
 * `error="insufficient_scope"` with a `scope` parameter (RFC 6750 §3).
 * A bare `new ForbiddenError()` emits a 403 with no `error` param.
 * Setting `code` directly remains the escape hatch for a
 * scheme-specific value the neutral vocabulary cannot say.
 */
export class ForbiddenError extends AuthError {
  /** @deprecated Use `requires.scope` (on {@link AuthError}) instead. */
  readonly scope?: string[];

  constructor(message?: string, options?: ForbiddenErrorInit) {
    super(message, { ...options, status: 403 });
    this.name = "ForbiddenError";
    if (options?.scope !== undefined) this.scope = options.scope;
  }
}
