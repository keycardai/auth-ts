/**
 * Options for constructing an auth error. Extends the standard
 * `ErrorOptions` (so `cause` chains into `Error.cause` normally) and
 * adds a scheme-defined `code` for structured discrimination between
 * failure modes at the same HTTP status, plus the scheme-neutral
 * `scope` statement of what would satisfy the request.
 */
export type AuthErrorInit = ErrorOptions & {
  code?: string;
  scope?: readonly string[];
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
 *   authentication-failure vs propagate branch when thrown from a
 *   scheme's `authenticate()`.
 * - `code` — optional scheme-defined string identifying the specific
 *   failure mode. Each scheme agrees on its own values (Bearer uses
 *   RFC 6750 error codes: `'invalid_token'`, `'insufficient_scope'`,
 *   `'invalid_request'`) and inspects them in its `challenge(err)`
 *   implementation to build the right `WWW-Authenticate` output.
 *   Untyped by design — different schemes emit disjoint vocabularies.
 * - `message` — inherited from `Error`. Client-visible: Bearer renders
 *   it as `error_description=` in the `WWW-Authenticate` header, and
 *   does so for errors thrown from a downstream handler too (the
 *   authenticating scheme translates those), in either failure mode —
 *   `throwOnFailure` hands the boundary the body, not that header.
 *   Write it for the caller; keep identifiers, internals, and wrapped
 *   library errors' text out of it.
 *
 * ### Middleware handling
 * - **4xx** thrown from `scheme.authenticate()` are treated as
 *   authentication failures — the scheme's `challenge(err)` is asked
 *   to contribute a challenge, iteration continues, and if no scheme
 *   succeeds the aggregate response is a 401.
 * - **4xx** thrown from a downstream handler produce a response with
 *   the error's `status`, and the successful scheme's `challenge(err)`
 *   supplies the `WWW-Authenticate` header (if any).
 * - **Anything else** propagates to the deployment's error boundary,
 *   like any other server-side failure — a downed backing store must
 *   not be translated into a 401 that tells the client its
 *   credentials are bad. An outage is not an auth fact: a scheme
 *   whose backend is down throws an ordinary `Error`, not an
 *   `AuthError` — auth failures are 4xx by definition.
 *
 * `AuthError` deliberately carries no `headers`: the class is thrower
 * vocabulary (`status`, `code`, `scope`, `message`), and the scheme's
 * `challenge()` is what renders it onto the wire. In `throwOnFailure`
 * mode the middleware throws its own {@link ChallengeError} — a
 * subclass carrying the rendered challenge as `headers`, with the
 * original failure chained as `cause` — so the caught error is never
 * mutated and headers never become thrower vocabulary.
 *
 * Prefer the named subclasses ({@link BadRequestError},
 * {@link UnauthorizedError}, {@link ForbiddenError}) for the common
 * cases; construct `AuthError` directly for other 4xx statuses.
 */
export class AuthError extends Error {
  readonly status: number;
  readonly code?: string;
  /**
   * Scope tokens that would satisfy the request, stated
   * scheme-neutrally. The throw site (`requireScope`, a handler's own
   * authorization check) states the fact; the winning scheme's
   * `challenge(err)` renders it in its own protocol's terms — Bearer
   * as `error="insufficient_scope"` with a `scope` parameter
   * (RFC 6750 §3). The throw site never chooses the rendering: the
   * same failure must produce the right wire output whichever scheme
   * authenticated the request.
   *
   * Lives on the base class rather than {@link ForbiddenError} alone
   * because the status a scope shortfall renders at is itself
   * scheme-dependent — Bearer answers with 403 (RFC 6750 §3), while a
   * scheme whose protocol can say "fetch this credential and retry"
   * answers with a 401 challenge.
   */
  readonly scope?: readonly string[];

  constructor(message: string | undefined, options: AuthErrorInit & { status: number }) {
    super(message, options);
    this.name = "AuthError";
    this.status = options.status;
    if (options.code !== undefined) this.code = options.code;
    if (options.scope !== undefined) this.scope = options.scope;
  }
}

/**
 * The brand marking an error as deliberately addressed to the
 * authentication layer. Registered via `Symbol.for`, so `AuthError`
 * instances constructed by a duplicate copy of this module (two
 * package versions, dual CJS/ESM realms) carry the same key — the
 * cross-realm property `instanceof` lacks. Lives on the prototype,
 * non-enumerable, so it never shows up in spreads or serialization.
 *
 * A third-party error class can opt in to auth translation without
 * subclassing:
 *
 * ```ts
 * Object.defineProperty(MyError.prototype,
 *   Symbol.for("keycard.auth.error"), { value: true });
 * ```
 */
const kAuthError = Symbol.for("keycard.auth.error");
Object.defineProperty(AuthError.prototype, kAuthError, { value: true });

/**
 * Type-guard for errors deliberately addressed to the authentication
 * layer: the brand (see {@link kAuthError}) plus a 4xx `status`.
 *
 * The brand matters because a bare `status` check claims too much at
 * an error boundary. A handler that lets an upstream client's error
 * escape — an ofetch `FetchError` from a third-party API whose *own*
 * credential expired, say — throws an object with `status: 401` that
 * has nothing to do with this request's credentials. Translating it
 * into a challenge tells the client its valid token is bad, and
 * clients act on that (purge the token, force re-login). The brand
 * restricts translation to errors thrown *at* the auth layer on
 * purpose; everything else propagates to the deployment's boundary.
 *
 * The 4xx bound is an invariant, not a knob: auth failures are client
 * errors by definition, and an outage is not an auth fact — it throws
 * an ordinary error, propagating like any other server-side failure.
 * Everything the middleware itself throws in `throwOnFailure` mode
 * (an {@link ChallengeError}, whatever 4xx the failure carried)
 * passes this guard.
 *
 * Note the middleware deliberately does NOT use this for errors
 * thrown by schemes: those are auth errors by provenance, whatever
 * their class, and are matched structurally on `status` alone
 * ({@link hasClientErrorStatus}).
 *
 * Prefer this over `err instanceof AuthError` at boundaries where
 * errors may cross a package or realm.
 */
export function isAuthError(err: unknown): err is AuthError {
  if (typeof err !== "object" || err === null) return false;
  if ((err as Record<PropertyKey, unknown>)[kAuthError] !== true) return false;
  const status = (err as { status?: unknown }).status;
  return typeof status === "number" && status >= 400 && status <= 499;
}

/**
 * Structural 4xx check — no brand required. For the one boundary
 * where provenance, not shape, is the authority: the middleware's
 * scheme-iteration catch, where any 4xx thrown by a scheme is an auth
 * error because of where it came from, so third-party schemes' own
 * error classes participate without subclassing or opting in. Not
 * re-exported from the package index; deployments should use
 * {@link isAuthError}.
 */
export function hasClientErrorStatus(err: unknown): err is AuthError {
  if (typeof err !== "object" || err === null) return false;
  const status = (err as { status?: unknown }).status;
  return typeof status === "number" && status >= 400 && status <= 499;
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
 * 403 Forbidden. Thrown from a downstream handler to signal that the
 * authenticated subject is not permitted to perform the requested
 * action.
 *
 * For a failure that a different credential could satisfy, state the
 * requirement neutrally — `{ scope: [...] }` — and let the winning
 * scheme render it: Bearer emits `error="insufficient_scope"` with a
 * `scope` parameter (RFC 6750 §3). A bare `new ForbiddenError()`
 * emits a 403 with no `error` param. Setting `code` directly remains
 * the escape hatch for a scheme-specific value the neutral vocabulary
 * cannot say.
 */
export class ForbiddenError extends AuthError {
  constructor(message?: string, options?: AuthErrorInit) {
    super(message, { ...options, status: 403 });
    this.name = "ForbiddenError";
  }
}

/**
 * The error the middleware throws in `throwOnFailure` mode — the wire
 * answer as an error. Deployments render it, they don't construct it.
 *
 * The middleware authors a fresh instance for every failed request:
 * the failure's `status`, the schemes' merged challenge as `headers`,
 * the failure's `message` carried over for one-glance logs, and the
 * original error — a scheme's own class, a downstream
 * `ForbiddenError` — chained as `cause`. Everything else (`code`,
 * `scope`, a scheme's own fields) lives on the cause alone; the
 * challenge headers already carry that vocabulary in wire form.
 * Throwing its own class, rather than decorating and rethrowing the
 * caught one, is what keeps the middleware from ever mutating a
 * caller's object and guarantees that everything it throws passes
 * {@link isAuthError}, whatever class the originating scheme threw.
 *
 * A boundary renders it directly:
 *
 * ```ts
 * if (isAuthError(err)) {
 *   return new Response(body, { status: err.status, headers: err.headers });
 * }
 * ```
 *
 * `headers` is always present (possibly empty — every scheme may have
 * abstained). A boundary that needs the underlying failure — to match
 * a deployment's own error class thrown downstream, say — looks at
 * `cause`.
 */
export class ChallengeError extends AuthError {
  readonly headers: Headers;

  constructor(
    message: string | undefined,
    options: ErrorOptions & { status: number; headers: Headers },
  ) {
    super(message, options);
    this.name = "ChallengeError";
    this.headers = options.headers;
  }
}

/**
 * The brand distinguishing a finished wire answer from thrower
 * vocabulary within the branded family — same registry idiom as
 * {@link kAuthError}, so a `ChallengeError` from a duplicate module
 * copy still matches.
 */
const kChallengeError = Symbol.for("keycard.auth.challenge-error");
Object.defineProperty(ChallengeError.prototype, kChallengeError, { value: true });

/**
 * Guard for an already-rendered {@link ChallengeError}, across module
 * copies. The middleware uses it to recognize a nested mount's thrown
 * wire answer and pass it through rather than translate it again — a
 * `ChallengeError` is a completed translation, and rendering the outer
 * scheme's challenge over it would replace the inner mount's headers
 * with the wrong scheme's story. Not re-exported from the package
 * index; deployments render via {@link isAuthError}.
 */
export function isChallengeError(err: unknown): err is ChallengeError {
  return (
    isAuthError(err) && (err as unknown as Record<PropertyKey, unknown>)[kChallengeError] === true
  );
}
