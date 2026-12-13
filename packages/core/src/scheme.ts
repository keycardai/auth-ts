import type { AuthError } from "./errors.js";

/**
 * Per-mount options for `authenticate` — the mount's declared
 * requirements, stated where the handler is wrapped.
 *
 * Core does not enforce these (enforcement is context-aware and lives
 * in the layers above); it threads them to every `challenge()` call so
 * a scheme can *advertise* them in its own wire vocabulary. That is
 * what makes a declared requirement more than sugar for an imperative
 * check: it exists before authentication, so the unauthenticated
 * challenge can name it — Bearer renders `scope` as the `scope`
 * auth-param (RFC 6750 §3), telling a client what to ask for rather
 * than leaving it to guess.
 *
 * Deliberately just `scope` today — the one requirement this stack
 * challenges for. New members arrive with the use case that warrants
 * them.
 */
export type AuthenticateOptions = {
  /** Scope tokens every request through this mount must carry. */
  scope?: readonly string[];
};

/**
 * What `authenticate()` yields when a scheme succeeds — a subject with
 * optional scheme-specific context. Success-only by design: failure
 * never inhabits this type. A scheme returns `undefined` (fast-path
 * no-credentials) or throws an `AuthError` instead.
 */
export type Authenticated<TSubject, TContext = void> = {
  subject: TSubject;
  context?: TContext;
};

/**
 * What a scheme's user-supplied `verify` callback yields: a
 * {@link Authenticated} when the credential is acceptable, `null` or
 * `undefined` when it is not.
 *
 * Always the `{ subject, context? }` wrapper, never the bare subject.
 * A bare form was runtime-ambiguous — a subject type with its own
 * `subject` property is indistinguishable from the wrapper, and a
 * legitimately falsy subject is indistinguishable from a rejection —
 * so the explicit shape is the contract.
 */
export type Verified<TSubject, TContext = void> =
  | Authenticated<TSubject, TContext>
  | null
  | undefined;

export type Scheme<TSubject, TContext = void> = {
  /**
   * Authenticate the request.
   *
   * Return values:
   * - `{ subject, context? }` — authentication succeeded.
   * - `undefined` — fast-path "no credentials attempted" (missing header,
   *   wrong scheme). Equivalent to throwing a no-credentials
   *   `UnauthorizedError`, but without the allocation and stack-unwind
   *   cost. If no scheme succeeds, the middleware invokes
   *   `challenge(undefined)` to build the challenge Response.
   *
   * Throw an `AuthError` (4xx) to signal richer failure — the middleware
   * catches and continues iteration; `challenge(err)` is invoked only
   * if no scheme succeeds.
   *
   * Anything else thrown propagates to the deployment's error
   * boundary as a server-side failure. Two consequences for scheme
   * authors: credential *detection* (deciding to return `undefined`)
   * must not throw or do fallible I/O — only verification of a
   * presented credential should be able to fail — and an outage is
   * not an auth fact: a scheme whose backend is down throws an
   * ordinary `Error` (never a 4xx-status one) for the deployment's
   * boundary to report. Auth errors are 4xx by definition.
   *
   * The middleware treats any 4xx thrown here as an authentication
   * failure by provenance — no particular class required, so a
   * third-party scheme's own errors participate. The obligation that
   * buys: a scheme whose verification does backend I/O (introspection,
   * a JWKS fetch, a session store) must not let its HTTP client's
   * errors escape. An upstream 429 or a 401 on the *server's* own
   * backend credential carries a 4xx status without being about the
   * caller's credentials; escaped, it becomes a challenge telling the
   * client its valid token is bad. Catch backend trouble and rethrow
   * it as the ordinary outage error above.
   */
  authenticate(req: Request): Promise<Authenticated<TSubject, TContext> | undefined>;
  /**
   * Given an `AuthError` (or `undefined` for the fast-path "no
   * credentials attempted" case), return the Response that describes
   * the failure. Called by the middleware in three situations, the
   * first two only after iteration ends with no scheme succeeding (a
   * successful request never runs another scheme's translator):
   * - the scheme returned `undefined` from `authenticate()` — `err`
   *   is `undefined`. Treat as "unauthenticated, no credentials were
   *   sent."
   * - the scheme threw a 4xx `AuthError` — `err` is that error.
   * - on a downstream throw of `AuthError` (called on the successful
   *   scheme; its Response is used directly) — `err` is that error.
   *
   * May be sync or async. Redirect-based schemes (OAuth
   * authorization-code, SAML) typically need I/O here — persisting a
   * PKCE verifier, nonce, or request ID before emitting the redirect
   * — so returning a `Promise<Response>` is a first-class case. Treat
   * such state as speculative: when another scheme's failure leads,
   * a rendered redirect may be held or dropped in favor of that
   * failure's challenge, leaving the persisted state unused — give it
   * a TTL, as authorization-request state should have anyway.
   *
   * Use `@keycardai/http-auth`'s `challengeResponse(challenges, init?)`
   * helper for the common HTTP-standard case (401 with a
   * `WWW-Authenticate` challenge); this package deliberately does not
   * know the wire syntax. Construct a `Response` directly for anything else —
   * redirect-based schemes (OAuth, session), JSON error bodies, etc.
   * Return `undefined` to abstain from contributing.
   *
   * `options` carries the mount's declared requirements (see
   * {@link AuthenticateOptions}), threaded to every challenge call —
   * the no-credentials sentinel, a refused credential, and a
   * downstream `AuthError` alike. Render the members you understand,
   * ignore the rest; a requirement the *error* declares (`err.scope`)
   * states the specific shortfall and outranks the mount's general
   * one.
   */
  challenge?(
    err: AuthError | undefined,
    options?: AuthenticateOptions,
  ): Response | undefined | Promise<Response | undefined>;
};
