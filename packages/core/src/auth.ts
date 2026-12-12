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
import { ChallengeError, hasClientErrorStatus, isAuthError, isChallengeError } from "./errors.js";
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
   *   the middleware throws an `ChallengeError` instead — the
   *   challenge (the merged scheme challenges, or the successful
   *   scheme's translation) as `headers`, the failure's `status` and
   *   `message` so the boundary can name "token expired" rather than
   *   a generic, and the original error chained as `cause` for any
   *   further detail (`code`, `scope`). The boundary owns the
   *   body — a Problem Details document, say — while the
   *   machine-readable challenge still rides the response headers.
   *   When every scheme saw nothing attempted, the throw is a bare
   *   401 "authentication required." One carve-out: a redirect
   *   challenge is still returned as a Response — a redirect is not an
   *   error — when it answers the request's disposition: rendered for
   *   the leading failure, on a request that presented nothing, or as
   *   the fallback when the leading failure's own scheme renders no
   *   challenge. Another scheme's redirect never masks a failure its
   *   scheme challenged.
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
   *   Equivalent to a throw of a no-credentials `UnauthorizedError`,
   *   but with no allocation or stack-capture cost. The scheme is
   *   recorded and iteration continues.
   * - A scheme whose `authenticate()` throws an `AuthError` with a
   *   4xx status is treated as an authentication failure — the
   *   scheme is recorded with its error, and iteration continues. In
   *   `throwOnFailure` mode the first such error is also what the
   *   thrown `ChallengeError` describes (status and message
   *   carried, the error itself as `cause`) if no scheme ultimately
   *   succeeds — a failure on presented credentials outranks the
   *   generic "authentication required."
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
    // this is what the thrown ChallengeError describes: the scheme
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
        // copies don't misclassify. No brand: a scheme's errors are
        // auth errors by provenance.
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
        if (hasClientErrorStatus(error)) {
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
        // mysteriously failing. An outage is not an auth fact: a
        // scheme whose backend is down lets an ordinary Error
        // propagate for the deployment's boundary to report.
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
          // The brand, plus a 4xx status. Downstream is the
          // deployment's own code: its domain errors routinely carry
          // statuses — an http-errors 404, an upstream client's
          // escaped 401 (the server's own credential to a third-party
          // API expired, say) — without being about this request's
          // credentials. Only an error deliberately addressed to the
          // auth layer, by throwing this package's classes or opting
          // into the brand, is translated; everything else propagates
          // to the deployment's boundary.
          if (isAuthError(err)) {
            // A nested mount's ChallengeError is a finished wire
            // answer, not a request for translation — rendering this
            // mount's challenge over it would replace the inner
            // mount's headers with the wrong scheme's story. Pass it
            // through: rethrown in throw mode, materialized in respond
            // mode (only throw mode constructs these, so there is
            // never a body to preserve).
            if (isChallengeError(err)) {
              if (throwOnFailure) throw err;
              return new Response(null, { status: err.status, headers: err.headers });
            }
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
              // own ChallengeError — the thrower's status and
              // message, the scheme's translation as headers, and the
              // caught error as cause.
              throw new ChallengeError(err.message, {
                status: err.status,
                headers: mergedChallengeHeaders(challenge ? [challenge] : []),
                cause: err,
              });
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
    //
    // A redirect challenge wins entirely in either mode — a
    // redirect-based scheme's answer is not an error, and only a
    // Response can carry it — and the first one returns immediately:
    // later schemes' challenges could never reach the wire, so their
    // translators' side effects (persisting PKCE state, say) should not
    // run. Only redirects win this way: an error-status challenge (the
    // HTTP Signature Keys spec's 400s, say) is still a failure, thrown
    // or aggregated like any other.
    //
    // But a redirect wins outright only when it answers the request's
    // actual disposition: rendered for the leading failure — the first,
    // in scheme order, the same precedence the status and throw path
    // give it — or on a request where nothing was presented. Any other
    // scheme's bounce-to-login must not mask a presented credential's
    // failure: an API client holding an expired token needs the 401
    // and its error code, not a 302 to an interactive login, and
    // scheme order could not defend against it, since a redirect would
    // outrank position. Such a redirect is held rather than merged —
    // Location is a singleton answer, not challenge vocabulary — and
    // used only as a fallback when the leading failure's own scheme
    // renders no challenge: a browser whose stale session fails a
    // translator-less scheme must still reach login, not sit on a 401
    // it can never escape — and an abstainer's bare advertisement of
    // credentials the client never presented is not an answer it can
    // act on.
    const challenges: Response[] = [];
    let redirect: Response | undefined;
    let failureChallenged = false;
    for (const { scheme, error } of attempted) {
      const challenge = await scheme.challenge?.(error, options);
      if (challenge === undefined) continue;
      if (error === failure && failure !== undefined) failureChallenged = true;
      if (challenge.status >= 300 && challenge.status < 400) {
        if (failure === undefined || error === failure) return challenge;
        redirect ??= challenge;
        continue;
      }
      challenges.push(challenge);
    }
    if (!failureChallenged && redirect !== undefined) return redirect;

    if (throwOnFailure) {
      // The deployment's boundary owns the body; the middleware throws
      // its own ChallengeError carrying the merged challenge — the
      // same header set respond mode's merge below would emit. A failure
      // on presented credentials supplies the vocabulary — "token
      // expired" is the story, copied so the boundary can name it, with
      // the scheme's error chained as cause; the generic
      // "authentication required" is only for requests that presented
      // nothing any scheme examined.
      if (failure) {
        throw new ChallengeError(failure.message, {
          status: failure.status,
          headers: mergedChallengeHeaders(challenges),
          cause: failure,
        });
      }
      throw new ChallengeError("Authentication required.", {
        status: 401,
        headers: mergedChallengeHeaders(challenges),
      });
    }

    // Merge scheme challenges into the single respond-mode failure
    // Response. The status is the first failure's when credentials
    // were presented — the same precedence throw mode gives it; an
    // abstaining scheme's challenge must not relabel another scheme's
    // 400 as its own 401 — falling back to the first challenge's
    // status (schemes profiled to different failure statuses are
    // reconciled by caller order), then to a bare 401. The first
    // challenge's body and headers carry — only one body can survive,
    // and caller ordering decides which — and every later challenge
    // contributes all of its headers except content headers (its body
    // is discarded, so the fields describing it would lie), with
    // `Headers.append` comma-joining a name already present.
    //
    // Append-on-collision keeps the core scheme-neutral: no registry
    // of scheme-specific challenge fields to fall out of date, and a
    // third-party scheme's headers survive without core knowing them.
    // A header disjoint across schemes carries through untouched, and
    // a header two schemes share is, in practice, list-valued
    // challenge vocabulary — WWW-Authenticate's #challenge production,
    // the original reason the merge exists ([basic(), bearer()] must
    // offer both challenges, not just the first). Two schemes
    // colliding on a singleton field is their shared vocabulary to
    // reconcile, not this merge's to adjudicate.
    const first = challenges[0];
    const status = failure?.status ?? first?.status ?? 401;
    if (first === undefined) return new Response(null, { status });
    if (challenges.length === 1) {
      if (first.status === status) return first;
      return new Response(first.body, { status, headers: first.headers });
    }
    const headers = new Headers(first.headers);
    for (let i = 1; i < challenges.length; i++) {
      for (const [name, value] of challenges[i]!.headers) {
        if (isContentHeader(name)) continue;
        headers.append(name, value);
      }
    }
    return new Response(first.body, { status, headers });
  }

  /**
   * The handler-wrapping primitive: `(schemes, handler) => Handler`.
   *
   * The returned function is a WHATWG-fetch-native handler that can be
   * mounted directly on any runtime that accepts `(req) => Response`
   * (Cloudflare Workers, `Deno.serve`, `Bun.serve`, Next.js Route
   * Handlers). One runtime caveat: the ALS accessors need
   * `node:async_hooks`, which on Cloudflare Workers requires the
   * `nodejs_compat` (or `nodejs_als`) compatibility flag. Framework integrations (Hono, H3, Express) construct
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
     * scheme). Throws outside an auth scope.
     */
    context: () => getStore().context,
    /** Returns the scheme that authenticated this request. Throws outside an auth scope. */
    scheme: () => getStore().scheme,
  };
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
 * same header set respond mode's aggregate merge emits, merged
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
