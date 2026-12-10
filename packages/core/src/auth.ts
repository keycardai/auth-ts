/**
 * The authentication primitive.
 *
 * `createAuth` returns an `Auth<TSubject>` instance that owns its own
 * `AsyncLocalStorage`. Every request that authenticates successfully runs
 * its downstream handler inside a store scope, so `subject()` (and the
 * other accessors) can be called anywhere downstream — including
 * from framework handlers arbitrary async depth away — without any
 * mutation of the Request or the framework's own context object.
 *
 * The core exposes only a handler-wrapping primitive (`authenticate`);
 * framework middleware shapes are constructed in the adapter packages by
 * passing a per-request closure as the `handler`. The body itself is
 * small — see `run` below. Everything else in this module is packaging.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { AuthChallengeError, hasErrorStatus, isAuthError } from "./errors.js";
import type { AuthError } from "./errors.js";
import type { AuthenticateOptions, Scheme } from "./scheme.js";

export type Handler = (req: Request) => Response | Promise<Response>;

export type CreateAuthOptions = {
  /**
   * Who authors failure responses: the middleware, or the deployment's
   * error boundary. Governs authentication *failures* only — an
   * unexpected error (a scheme's backing store down, a bug) always
   * propagates, whatever this is set to.
   *
   * - `false` (default) — the middleware returns its failure
   *   Responses itself: the aggregate challenge when no scheme succeeds,
   *   and the scheme-translated response for an `AuthError` thrown
   *   downstream. Right for runtimes where the middleware *is*
   *   the boundary (`Deno.serve`, Hono, H3).
   * - `true` — for deployments with an error boundary of their own:
   *   the middleware throws an `AuthChallengeError` instead — the
   *   challenge (the merged scheme challenges, or the successful
   *   scheme's translation) as `headers`, the failure's own
   *   vocabulary (`status`, `code`, `scope`, `message`) copied so the
   *   boundary can name "token expired" rather than a generic, and
   *   the original error chained as `cause`. The boundary owns the
   *   body — a Problem Details document, say — while the
   *   machine-readable challenge still rides the response headers.
   *   When every scheme saw nothing attempted, the throw is a bare
   *   401 "authentication required." One carve-out: a non-401 scheme
   *   challenge (a redirect-based scheme) is still returned as a
   *   Response — a redirect is not an error.
   */
  throwOnFailure?: boolean;
};

export type Auth<TSubject, TContext = unknown> = {
  /**
   * Every scheme in the list produces the instance's `TContext` (or a
   * narrowing of it — the parameter sits in return position, so a
   * `Scheme<TSubject, Narrow>` composes into a wider instance). Schemes
   * with genuinely different context types unify under an explicit
   * union: `createAuth<User, Meta | void>()` says exactly what
   * `context()` can return.
   */
  authenticate(
    schemes: readonly Scheme<TSubject, TContext>[],
    handler: Handler,
    options?: AuthenticateOptions,
  ): Handler;
  subject(): TSubject;
  context(): TContext | undefined;
  scheme(): Scheme<TSubject, TContext>;
};

/**
 * The value stashed in AsyncLocalStorage for the duration of a downstream
 * handler's execution when a scheme has successfully authenticated.
 *
 * Named per Node's ALS vocabulary: the `AsyncLocalStorage` instance is
 * the *storage*, the value `run()` carries and `getStore()` returns is
 * the *store* (cf. Next.js's `RequestStore`/`WorkStore`).
 *
 * `scheme` is retained (not just its name) so that when downstream throws
 * `AuthError`, the middleware can ask the *same* scheme that authenticated
 * to translate the error into a scheme-appropriate challenge (e.g. Bearer
 * building a `Bearer realm="...", error="..."` header from an
 * `UnauthorizedError` or `ForbiddenError`).
 */
type AuthStore<TSubject, TContext> = {
  subject: TSubject;
  context: TContext | undefined;
  scheme: Scheme<TSubject, TContext>;
};

/**
 * Constructs a scoped authentication instance.
 *
 * The generic `TSubject` names the shape of the authenticated principal
 * (user, service account, machine identity — whatever your `verify`
 * callback returns). Every scheme handed to the returned
 * `auth.authenticate()` must produce a `TSubject`, and every call to
 * `auth.subject()` returns one — TypeScript enforces the contract at
 * both boundaries.
 *
 * The `AsyncLocalStorage` instance backing the returned auth is private to
 * this call. Two `createAuth<User>()` invocations produce independent auth
 * scopes; they will not see each other's subjects. This is what makes it
 * safe to have (for example) a `publicAuth` and an `adminAuth` in the same
 * app.
 *
 * @example
 * ```ts
 * // auth.ts — declare once, import everywhere
 * export const auth = createAuth<User>()
 *
 * // server.ts
 * Deno.serve(auth.authenticate(
 *   [bearer({ verify: async (token) => ({ subject: await db.userByToken(token) }) })],
 *   async (req) => Response.json(auth.subject())
 * ))
 * ```
 */
export function createAuth<TSubject, TContext = unknown>(
  options: CreateAuthOptions = {},
): Auth<TSubject, TContext> {
  const storage = new AsyncLocalStorage<AuthStore<TSubject, TContext>>();
  const throwOnFailure = options.throwOnFailure ?? false;

  /**
   * The single, canonical implementation of scheme iteration. The
   * `authenticate(schemes, handler)` factory is a thin closure over
   * this; framework adapters call it indirectly by passing a per-
   * request closure as the `handler`.
   *
   * Contract:
   * - Iterate `schemes` in caller order (the array's order is the
   *   preference order emitted in the WWW-Authenticate header).
   * - The first scheme that returns a `{ subject, context? }` short-
   *   circuits: subsequent schemes are not consulted. Its subject and
   *   context are stashed in ALS for the downstream handler.
   * - A scheme that returns `undefined` is signaling the fast-path
   *   "no credentials attempted" (no header / wrong-scheme header).
   *   Equivalent to a throw of `UnauthorizedError({ cause:
   *   'no-credentials' })`, but with no allocation or stack-capture
   *   cost. The scheme is recorded and iteration continues.
   * - A scheme whose `authenticate()` throws an `AuthError` with a
   *   4xx status is treated as an authentication failure — the
   *   scheme is recorded with its error, and iteration continues. In
   *   `throwOnFailure` mode the first such error is also what the
   *   thrown `AuthChallengeError` describes (vocabulary copied, the
   *   error itself as `cause`) if no scheme ultimately succeeds — a
   *   failure on presented credentials outranks the generic
   *   "authentication required."
   * - Only when no scheme succeeds is each recorded scheme's
   *   `challenge(err)` asked to contribute a challenge (it may
   *   abstain by returning undefined). A successful request never
   *   runs another scheme's translator, so a challenge's side effects
   *   (persisting PKCE state, say) and its failures stay off the
   *   success path.
   * - Any other thrown value (non-`AuthError`, or `AuthError` with a
   *   non-4xx status) propagates — a server-side failure is the
   *   deployment's error boundary's to report, like any other route
   *   error. See the catch block below for why it must not be
   *   translated into a challenge.
   */
  async function run(
    schemes: readonly Scheme<TSubject, TContext>[],
    req: Request,
    handler: Handler,
    options?: AuthenticateOptions,
  ): Promise<Response> {
    // Schemes attempted without success — abstained or failed — in
    // preference order with the error each would translate (`undefined`
    // for the no-credentials fast path). "Attempted" is about the
    // scheme, not the credentials: an entry whose error is undefined is
    // a scheme that was tried and saw nothing attempted. Challenge
    // rendering is deferred to the no-scheme-succeeded path below:
    // `challenge()` may do I/O (an OAuth scheme persists PKCE state
    // before its redirect), and a request a later scheme authenticates
    // must neither pay for that nor fail on it.
    const attempted: { scheme: Scheme<TSubject, TContext>; error: AuthError | undefined }[] = [];
    // The first scheme failure on credentials that were actually presented
    // (a thrown 4xx, as opposed to the undefined "nothing attempted" fast
    // path), kept in scheme-preference order. In `throwOnFailure` mode
    // this is what the thrown AuthChallengeError describes: the scheme
    // that examined what the caller sent named what was wrong with it,
    // and the boundary can say so.
    let failure: AuthError | undefined;

    for (const scheme of schemes) {
      let result;
      try {
        result = await scheme.authenticate(req);
      } catch (error) {
        // 4xx AuthError from a scheme (typically thrown by its verify
        // callback to signal e.g. an expired token) is treated as an
        // authentication failure: the scheme is recorded to contribute
        // a Response via `challenge(err)` should no scheme succeed,
        // and iteration continues.
        // Structural check on `.status` (not `instanceof`, and not the
        // brand `isAuthError` requires) so third-party schemes' own
        // error classes participate seamlessly and dual-realm module
        // copies don't misclassify. The full client error range, and
        // no brand: a scheme's errors are auth errors by provenance.
        //
        // A failure deliberately does NOT veto a later scheme's
        // success. Credentials ride independent channels (an expired
        // bearer token alongside a valid request signature is ordinary
        // skew, not an attack), and breaking here would not buy the
        // strict property anyway: success short-circuits, so a valid
        // credential ahead of an invalid one is never re-examined —
        // "stop on failure" rejects by registration order, not by
        // policy. A deployment that must not accept a weaker proof
        // when a stronger one fails enforces sufficiency on the
        // established identity instead: `auth.scheme()` (or the
        // context's mechanism fields) names which scheme won.
        if (hasErrorStatus(error, 400, 499)) {
          failure ??= error;
          attempted.push({ scheme, error });
          continue;
        }
        // Anything else — a bug, or a scheme's backing store down —
        // propagates to the deployment's error boundary like any
        // other server-side failure. Translating it into a challenge
        // would lie on the wire: a 401 tells the client its
        // credentials are bad, and clients act on that (purge the
        // token, force re-login) when the truth was "retry later."
        // Propagating also keeps failures loud — a scheme silently
        // skipped is an outage whose only symptom is authentication
        // mysteriously failing. A scheme that wants to speak for its
        // own outage throws an AuthError with a 5xx status (503, say)
        // and the boundary renders it.
        throw error;
      }

      // Fast-path: scheme returned undefined to signal "no credentials
      // attempted." Record it with `err: undefined` — schemes render
      // that as the unauthenticated case (e.g. Bearer emits a bare
      // challenge per RFC 6750 §3).
      if (result === undefined) {
        attempted.push({ scheme, error: undefined });
        continue;
      }

      // Success — stash the subject in ALS and run downstream.
      const store: AuthStore<TSubject, TContext> = {
        subject: result.subject,
        context: result.context,
        scheme,
      };
      // Wrap the downstream handler in an ALS scope so `subject()`
      // and friends work anywhere in its async subtree. The try/catch
      // is *inside* the storage.run callback so an `AuthError` thrown
      // from downstream still sees the store — the successful scheme
      // is what translates the error into a response.
      return storage.run(store, async () => {
        try {
          return await handler(req);
        } catch (err) {
          // The brand plus the default range, 401–403 — the statuses
          // whose meaning belongs to authentication and authorization.
          // Downstream is the deployment's own code: its domain errors
          // routinely carry other statuses, and an upstream client's
          // escaped 401 (the server's own credential to a third-party
          // API expired, say) carries this range without being about
          // this request's credentials. Only an error deliberately
          // addressed to the auth layer is translated; everything else
          // propagates to the deployment's boundary.
          if (isAuthError(err)) {
            // `challenge` may be async (e.g. OAuth needs to persist
            // PKCE state before redirecting).
            const challenge = await store.scheme.challenge?.(err, options);
            // A redirect challenge is an answer, not an error, and only
            // a Response can carry it — returned in either mode, the
            // same carve-out as the no-scheme-succeeded path below.
            // Throwing it would strand the bounce (and any state the
            // scheme persisted for it) as a Location header on a 4xx,
            // which no client follows.
            if (challenge && challenge.status >= 300 && challenge.status < 400) {
              return challenge;
            }
            if (throwOnFailure) {
              // The boundary owns the body; the middleware throws its
              // own AuthChallengeError — the thrower's vocabulary
              // copied, the scheme's translation as headers, and the
              // caught error as cause.
              throw challengeError(err, challenge ? [challenge] : []);
            }
            // Downstream Response owner-ship: the scheme's Response
            // (if any) is used directly. Otherwise fall back to a
            // status-only response. The thrower's `err.headers` are
            // deliberately NOT read here: a thrown error is a request
            // for scheme translation, and the scheme's challenge is
            // the wire output. A handler that wants bespoke failure
            // output returns a Response instead of throwing.
            return challenge ?? new Response(null, { status: err.status });
          }
          throw err;
        }
      });
    }

    // No scheme succeeded — only now are challenges rendered, in the
    // preference order `attempted` preserved. A scheme whose translator
    // abstains contributes nothing; a translator that throws fails the
    // request, which is now honest — there is no success to protect.
    const challenges: Response[] = [];
    for (const { scheme, error } of attempted) {
      const challenge = await scheme.challenge?.(error, options);
      if (challenge) challenges.push(challenge);
    }

    // A redirect challenge wins entirely in either
    // mode — a redirect-based scheme's answer is not an error, and only a
    // Response can carry it. Only redirects: an error-status challenge (the
    // HTTP Signature Keys spec's 400s, say) is still a failure, thrown or
    // aggregated like any other.
    const redirect = challenges.find((r) => r.status >= 300 && r.status < 400);
    if (redirect) return redirect;

    if (throwOnFailure) {
      // The deployment's boundary owns the body; the middleware throws
      // its own AuthChallengeError carrying the merged challenge — the
      // same header set aggregateFailureResponse would emit. A failure
      // on presented credentials supplies the vocabulary — "token
      // expired" is the story, copied so the boundary can name it, with
      // the scheme's error chained as cause; the generic
      // "authentication required" is only for requests that presented
      // nothing any scheme examined.
      if (failure) {
        throw challengeError(failure, challenges);
      }
      throw new AuthChallengeError("Authentication required.", {
        status: 401,
        headers: mergedChallengeHeaders(challenges),
      });
    }

    // Merge scheme challenges into one response.
    return aggregateFailureResponse(challenges);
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
  const authenticate: Auth<TSubject, TContext>["authenticate"] =
    (schemes, handler, options) => (req) =>
      run(schemes, req, handler, options);

  /**
   * Reads the current ALS store, throwing if called outside a scope
   * established by a successful authentication. Called by every context
   * accessor to enforce the invariant "you only call these inside an
   * authenticated handler."
   */
  function getStore(): AuthStore<TSubject, TContext> {
    const store = storage.getStore();
    if (store === undefined) {
      throw new Error(
        "no auth context — these accessors must be called inside an authenticated handler",
      );
    }
    return store;
  }

  return {
    authenticate,
    /** Returns the authenticated subject. Throws outside an auth scope. */
    subject: () => getStore().subject,
    /**
     * Returns any context surfaced by the scheme's `verify` callback
     * (e.g., granted scope for Bearer, session data for a cookie
     * scheme). The generic `T` is a caller-declared cast — the context
     * type is erased in the store, so callers narrow at read time.
     * Throws outside an auth scope.
     */
    context: () => getStore().context,
    /** Returns the scheme that authenticated this request. Throws outside an auth scope. */
    scheme: () => getStore().scheme,
  };
}

/**
 * Aggregates scheme-authored challenge Responses into the single
 * response emitted when no scheme in the iteration succeeded.
 *
 * Redirect challenges never reach this function — `run` returns the
 * first 3xx before entering either failure path, so by the time
 * aggregation happens every challenge is a failure to merge.
 *
 * Aggregation policy:
 * - **Zero challenges** — default 401 with no body / no headers.
 *   Shouldn't happen in practice (schemes usually contribute something)
 *   but keeps us honest defensively.
 * - **Otherwise** — the first response's status/statusText/body and
 *   headers carry, and every later response contributes *all* of its
 *   headers, appending when a name is already present. Content headers
 *   are the one exception: a later response's body is discarded, so
 *   the fields describing it would lie.
 *
 * Append-on-collision keeps the core scheme-neutral — no registry of
 * scheme-specific challenge fields to fall out of date, and a
 * third-party scheme's headers survive without core knowing them.
 * It is also right where it matters: a header DISJOINT across schemes
 * carries through untouched, and a header two schemes share is, in
 * practice, a list-valued challenge vocabulary — `WWW-Authenticate`'s
 * `#challenge` production, which is the original reason the merge
 * exists (`[basic(), bearer()]` must offer both challenges, not just
 * the first). Two schemes colliding on a singleton field would
 * produce an invalid comma-join, but that is the schemes' shared
 * vocabulary to reconcile, not this aggregator's to adjudicate.
 *
 * The first-response-wins-for-body rule matters for schemes that
 * include a body on their 401 (e.g. a JSON error object). Only one
 * body can survive; caller ordering decides which.
 */
function aggregateFailureResponse(challenges: readonly Response[]): Response {
  if (challenges.length === 0) {
    return new Response(null, { status: 401 });
  }
  // Fast path for a single challenge: return it directly.
  const first = challenges[0]!;
  if (challenges.length === 1) return first;
  // Merge headers. Start from the first response's headers, then carry
  // every subsequent response's headers (content headers excepted —
  // those bodies are discarded); `Headers.append` comma-joins a name
  // already present. The first response's status carries — schemes
  // profiled to different failure statuses are reconciled by caller
  // order.
  const headers = new Headers(first.headers);
  for (let i = 1; i < challenges.length; i++) {
    for (const [name, value] of challenges[i]!.headers) {
      if (isContentHeader(name)) continue;
      headers.append(name, value);
    }
  }
  return new Response(first.body, {
    status: first.status,
    statusText: first.statusText,
    headers,
  });
}

/** Headers that describe a body. Excluded whenever a challenge's headers
 * travel without that body: a later challenge merged into the aggregate
 * (first body wins), or a challenge lifted onto a thrown error, where the
 * boundary that formats the error authors its own. */
function isContentHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return lower === "content-type" || lower === "content-length";
}

/**
 * The challenge a thrown failure carries in `throwOnFailure` mode — the
 * same header set {@link aggregateFailureResponse} would emit, merged
 * with the same idiom: `Headers.append`, which comma-joins list-valued
 * fields and keeps `Set-Cookie` a true list (read it back with
 * `getSetCookie()`; a record channel would corrupt it, commas being
 * legal inside a cookie's own value). Content headers are excluded —
 * no body travels with a thrown error. Case-insensitivity comes with
 * the type.
 */
function mergedChallengeHeaders(challenges: readonly Response[]): Headers {
  const headers = new Headers();
  for (const challenge of challenges) {
    for (const [name, value] of challenge.headers) {
      if (isContentHeader(name)) continue;
      headers.append(name, value);
    }
  }
  return headers;
}

/**
 * Build the {@link AuthChallengeError} thrown in `throwOnFailure`
 * mode: thrower vocabulary copied from the failure it describes, the
 * schemes' merged challenge as `headers` (rendered by
 * {@link mergedChallengeHeaders} — content headers excluded,
 * `Set-Cookie` preserved as a list), and the original error chained
 * as `cause`. Constructing a fresh error, rather than decorating and
 * rethrowing the caught one, means the middleware never mutates a
 * caller's object — shared or frozen error instances are fine — and
 * everything it throws passes `isAuthError`, whatever class the
 * originating scheme threw.
 *
 * `code` and `scope` are read structurally and validated: the failure
 * may be a third-party scheme's own error shape (accepted by
 * provenance), and a differently-shaped property is someone else's
 * field, not auth vocabulary.
 */
function challengeError(original: AuthError, challenges: readonly Response[]): AuthChallengeError {
  const code = typeof original.code === "string" ? original.code : undefined;
  const raw = (original as { scope?: unknown }).scope;
  const scope =
    Array.isArray(raw) && raw.length > 0 && raw.every((s) => typeof s === "string")
      ? (raw as readonly string[])
      : undefined;
  const message = typeof original.message === "string" && original.message !== "" ? original.message : undefined;
  return new AuthChallengeError(message, {
    status: original.status,
    ...(code !== undefined ? { code } : {}),
    ...(scope !== undefined ? { scope } : {}),
    headers: mergedChallengeHeaders(challenges),
    cause: original,
  });
}
