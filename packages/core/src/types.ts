import type { AuthError } from "./errors.js";

export type Handler = (req: Request) => Response | Promise<Response>;

/**
 * A scheme's successful authentication result — a subject with optional
 * scheme-specific context. Failure paths do NOT return this shape; they
 * either return `undefined` (fast-path no-credentials) or throw an
 * `AuthError`.
 */
export type SchemeResult<TSubject, TContext = void> = {
  subject: TSubject;
  context?: TContext;
};

export type VerifyContext = { req: Request };

/**
 * What a scheme's user-supplied `verify` callback yields: a
 * {@link SchemeResult} when the credential is acceptable, `null` or
 * `undefined` when it is not.
 *
 * Always the `{ subject, context? }` wrapper, never the bare subject.
 * A bare form was runtime-ambiguous — a subject type with its own
 * `subject` property is indistinguishable from the wrapper, and a
 * legitimately falsy subject is indistinguishable from a rejection —
 * so the explicit shape is the contract.
 */
export type Verified<TSubject, TContext = void> =
  | SchemeResult<TSubject, TContext>
  | null
  | undefined;

export type Scheme<TSubject, TContext = void> = {
  /**
   * Authenticate the request.
   *
   * Return values:
   * - `{ subject, context? }` — authentication succeeded.
   * - `undefined` — fast-path "no credentials attempted" (missing header,
   *   wrong scheme). Equivalent to throwing
   *   `UnauthorizedError({ code: 'no-credentials' })`, but without the
   *   allocation and stack-unwind cost. The middleware invokes
   *   `challenge(err)` with a synthetic no-credentials error to build
   *   the challenge contribution.
   *
   * Throw an `AuthError` (4xx) to signal richer failure — the middleware
   * catches, calls `challenge(err)`, and continues iteration.
   */
  authenticate(req: Request): Promise<SchemeResult<TSubject, TContext> | undefined>;
  /**
   * Given an `AuthError` (or `undefined` for the fast-path "no
   * credentials attempted" case), return the Response that describes
   * the failure. Called by the middleware in three situations:
   * - during scheme iteration when the scheme returned `undefined`
   *   from `authenticate()` — `err` is `undefined`. Treat as
   *   "unauthenticated, no credentials were sent."
   * - during scheme iteration when the scheme threw a 4xx
   *   `AuthError` — `err` is that error.
   * - on a downstream throw of `AuthError` (called on the successful
   *   scheme; its Response is used directly) — `err` is that error.
   *
   * May be sync or async. Redirect-based schemes (OAuth
   * authorization-code, SAML) typically need I/O here — persisting a
   * PKCE verifier, nonce, or request ID before emitting the redirect
   * — so returning a `Promise<Response>` is a first-class case.
   *
   * Use the exported `challengeResponse(challenges, init?)` helper for
   * the common HTTP-standard case (401 with a `WWW-Authenticate`
   * challenge). Construct a `Response` directly for anything else —
   * redirect-based schemes (OAuth, session), JSON error bodies, etc.
   * Return `undefined` to abstain from contributing.
   */
  challenge?(err: AuthError | undefined): Response | undefined | Promise<Response | undefined>;
};

export type SchemeErrorEvent = {
  scheme: Scheme<unknown, unknown>;
  error: unknown;
  request: Request;
};

export type CreateAuthOptions = {
  onError?: (event: SchemeErrorEvent) => void;
  /**
   * Who authors failure responses: the middleware, or the deployment's
   * error boundary.
   *
   * - `"respond"` (default) — the middleware returns its failure
   *   Responses itself: the aggregate challenge when no scheme succeeds,
   *   and the scheme-translated response for an `AuthError` thrown
   *   downstream. Right for runtimes where the middleware *is*
   *   the boundary (`Deno.serve`, Hono, H3).
   * - `"throw"` — for deployments with an error boundary of their own:
   *   the middleware throws instead, decorating the error's `headers`
   *   with the challenge (the merged scheme contributions, or the
   *   successful scheme's translation), so the boundary owns the body —
   *   a Problem Details document, say — while the machine-readable
   *   challenge still rides the response headers. What is thrown when no
   *   scheme succeeds: the first scheme refusal of credentials that were
   *   actually presented (the error the scheme threw, so the boundary
   *   can name "token expired" rather than a generic), or — when every
   *   scheme saw nothing attempted — a bare 401 "authentication
   *   required." One carve-out: a non-401 scheme contribution (a
   *   redirect-based scheme) is still returned as a Response — a
   *   redirect is not an error.
   */
  challenges?: "respond" | "throw";
};

export type Auth<TSubject, TContext = unknown> = {
  /**
   * Every scheme in the list produces the instance's `TContext` (or a
   * narrowing of it — the parameter sits in return position, so a
   * `Scheme<TSubject, Narrow>` composes into a wider instance). Schemes
   * with genuinely different context types unify under an explicit
   * union: `createAuth<User, Meta | void>()` says exactly what
   * `getContext()` can return.
   */
  authenticate(schemes: readonly Scheme<TSubject, TContext>[], handler: Handler): Handler;
  getSubject(): TSubject;
  getScheme(): Scheme<TSubject, TContext>;
  getContext(): TContext | undefined;
};
