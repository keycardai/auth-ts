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
import { isAuthError, UnauthorizedError } from "./errors.js";
import type { AuthError } from "./errors.js";
import type { Scheme } from "./scheme.js";

export type Handler = (req: Request) => Response | Promise<Response>;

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
   * `context()` can return.
   */
  authenticate(schemes: readonly Scheme<TSubject, TContext>[], handler: Handler): Handler;
  subject(): TSubject;
  context(): TContext | undefined;
  scheme(): Scheme<TSubject, TContext>;
};

/**
 * The value stashed in AsyncLocalStorage for the duration of a downstream
 * handler's execution when a scheme has successfully authenticated.
 *
 * `scheme` is retained (not just its name) so that when downstream throws
 * `AuthError`, the middleware can ask the *same* scheme that authenticated
 * to translate the error into a scheme-appropriate challenge (e.g. Bearer
 * building a `Bearer realm="...", error="..."` header from an
 * `UnauthorizedError` or `ForbiddenError`).
 */
type StoreEntry<TSubject, TContext> = {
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
 * @param options - Optional configuration. Currently supports `onError`,
 *   a hook fired when a scheme throws an unexpected (non-`AuthError` or
 *   5xx) error. Defaults to `console.error`.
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
  const store = new AsyncLocalStorage<StoreEntry<TSubject, TContext>>();
  const onError = options.onError ?? defaultOnError;
  const challenges = options.challenges ?? "respond";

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
   *   cost. The scheme's `challenge(err)` is asked to contribute a
   *   challenge with a shared sentinel error, and iteration continues.
   * - A scheme whose `authenticate()` throws an `AuthError` with a
   *   4xx status is treated as an authentication failure — the
   *   scheme's `challenge(err)` is asked to contribute a challenge
   *   (may return undefined), and iteration continues. In
   *   `challenges: "throw"` mode the first such error is also what
   *   gets rethrown if no scheme ultimately succeeds — a refusal of
   *   presented credentials outranks the generic "authentication
   *   required."
   * - Any other thrown value (non-`AuthError`, or `AuthError` with a
   *   non-4xx status) is treated as unexpected (fail-forward): its
   *   challenge is NOT contributed, `onError` is invoked, iteration
   *   continues. Rationale: keep the auth path available when a single
   *   scheme's backing store (a DB, an IdP) is down.
   */
  async function run(
    schemes: readonly Scheme<TSubject, TContext>[],
    req: Request,
    handler: Handler,
  ): Promise<Response> {
    const contributions: Response[] = [];
    // The first scheme refusal of credentials that were actually presented
    // (a thrown 4xx, as opposed to the undefined "nothing attempted" fast
    // path), kept in scheme-preference order. In `challenges: "throw"` mode
    // this is what gets rethrown: the scheme that examined what the caller
    // sent named what was wrong with it, and the boundary can say so.
    let refusal: AuthError | undefined;

    for (const scheme of schemes) {
      let result;
      try {
        result = await scheme.authenticate(req);
      } catch (error) {
        // 4xx AuthError from a scheme (typically thrown by its verify
        // callback to signal e.g. an expired token) is treated as an
        // authentication failure: the scheme gets to contribute a
        // Response via `challenge(err)`, and iteration continues.
        // Structural check on `.status` (not `instanceof`) so third-
        // party schemes' own error classes participate seamlessly and
        // dual-realm module copies don't misclassify. The full client
        // error range: a scheme's errors are auth errors by provenance.
        //
        // A refusal deliberately does NOT veto a later scheme's
        // success. Credentials ride independent channels (an expired
        // bearer token alongside a valid request signature is ordinary
        // skew, not an attack), and breaking here would not buy the
        // strict property anyway: success short-circuits, so a valid
        // credential ahead of an invalid one is never re-examined —
        // "stop on refusal" rejects by registration order, not by
        // policy. A deployment that must not accept a weaker proof
        // when a stronger one fails enforces sufficiency on the
        // established identity instead: `auth.scheme()` (or the
        // context's mechanism fields) names which scheme won.
        if (isAuthError(error, 400, 499)) {
          refusal ??= error;
          const contribution = await scheme.challenge?.(error);
          if (contribution) contributions.push(contribution);
          continue;
        }
        // Anything else — unexpected. Fail-forward: log via the
        // operator's hook (default console.error) and skip this
        // scheme entirely, including any challenge it might have.
        safeInvokeOnError(onError, {
          scheme: scheme as Scheme<unknown, unknown>,
          error,
          request: req,
        });
        continue;
      }

      // Fast-path: scheme returned undefined to signal "no credentials
      // attempted." Ask the scheme for a challenge with `err: undefined`
      // — schemes handle that as the unauthenticated case (e.g. Bearer
      // emits a bare challenge per RFC 6750 §3).
      if (result === undefined) {
        const contribution = await scheme.challenge?.(undefined);
        if (contribution) contributions.push(contribution);
        continue;
      }

      // Success — stash the subject in ALS and run downstream.
      const entry: StoreEntry<TSubject, TContext> = {
        subject: result.subject,
        scheme,
        context: result.context,
      };
      // Wrap the downstream handler in an ALS scope so `subject()`
      // and friends work anywhere in its async subtree. The try/catch
      // is *inside* the store.run callback so an `AuthError` thrown
      // from downstream still sees the store — the successful scheme
      // is what translates the error into a response.
      return store.run(entry, async () => {
        try {
          return await handler(req);
        } catch (err) {
          // Only 401–403 — the statuses whose meaning belongs to
          // authentication and authorization. Downstream is the
          // deployment's own code, and its domain errors routinely
          // carry other statuses without being requests for scheme
          // translation; those propagate to the deployment's boundary.
          if (isAuthError(err, 401, 403)) {
            // `challenge` may be async (e.g. OAuth needs to persist
            // PKCE state before redirecting).
            const contribution = await entry.scheme.challenge?.(err);
            if (challenges === "throw") {
              // The boundary owns the body; the scheme's translation
              // rides the error as headers.
              if (contribution) {
                decorateWithChallenge(err, mergedChallengeHeaders([contribution]));
              }
              throw err;
            }
            // Downstream Response owner-ship: the scheme's Response
            // (if any) is used directly. Otherwise fall back to a
            // status-only response.
            return contribution ?? new Response(null, { status: err.status });
          }
          throw err;
        }
      });
    }

    // No scheme succeeded. A redirect contribution wins entirely in either
    // mode — a redirect-based scheme's answer is not an error, and only a
    // Response can carry it. Only redirects: an error-status challenge (the
    // HTTP Signature Keys spec's 400s, say) is still a failure, thrown or
    // aggregated like any other.
    const custom = contributions.find((r) => r.status >= 300 && r.status < 400);
    if (custom) return custom;

    if (challenges === "throw") {
      // The deployment's boundary owns the body; the merged challenge —
      // the same header set aggregateFailureResponse would emit — rides
      // the thrown error. A refusal of presented credentials is rethrown
      // as itself — "token expired" is the story, and the boundary can
      // name it; the generic "authentication required" is only for
      // requests that presented nothing any scheme examined.
      if (refusal) {
        decorateWithChallenge(refusal, mergedChallengeHeaders(contributions));
        throw refusal;
      }
      throw new UnauthorizedError("Authentication required.", {
        headers: mergedChallengeHeaders(contributions),
      });
    }

    // Merge scheme contributions into one response.
    return aggregateFailureResponse(contributions);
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
  const authenticate: Auth<TSubject, TContext>["authenticate"] = (schemes, handler) => (req) =>
    run(schemes, req, handler);

  /**
   * Reads the current ALS entry, throwing if called outside a scope
   * established by a successful authentication. Called by every context
   * accessor to enforce the invariant "you only call these inside an
   * authenticated handler."
   */
  function getEntry(): StoreEntry<TSubject, TContext> {
    const entry = store.getStore();
    if (entry === undefined) {
      throw new Error(
        "no auth context — these accessors must be called inside an authenticated handler",
      );
    }
    return entry;
  }

  return {
    authenticate,
    /** Returns the authenticated subject. Throws outside an auth scope. */
    subject: () => getEntry().subject,
    /**
     * Returns any context surfaced by the scheme's `verify` callback
     * (e.g., granted scope for Bearer, session data for a cookie
     * scheme). The generic `T` is a caller-declared cast — the context
     * type is erased in the store, so callers narrow at read time.
     * Throws outside an auth scope.
     */
    context: () => getEntry().context,
    /** Returns the scheme that authenticated this request. Throws outside an auth scope. */
    scheme: () => getEntry().scheme,
  };
}

/**
 * Aggregates scheme-authored Response contributions into the single
 * response emitted when no scheme in the iteration succeeded.
 *
 * Aggregation policy:
 * - **Zero contributions** — default 401 with no body / no headers.
 *   Shouldn't happen in practice (schemes usually contribute something)
 *   but keeps us honest defensively.
 * - **Any redirect contribution** — first 3xx in caller order wins
 *   entirely. Rationale: a redirect-based scheme (an authorization
 *   server bounce) is opting out of the aggregate-challenge model, and
 *   a redirect is an answer only a Response can carry. Error-status
 *   challenges do NOT win this way: a scheme whose profile answers
 *   with 400 (the HTTP Signature Keys spec's default) still aggregates
 *   and, in throw mode, still throws. Caller controls precedence by
 *   listing preferred schemes first.
 * - **Otherwise** — merge each scheme's challenge headers (see
 *   {@link MERGEABLE_CHALLENGE_HEADERS}), keeping the first response's
 *   status/statusText/body and other headers.
 *
 * The first-response-wins-for-body rule matters for schemes that
 * include a body on their 401 (e.g. a JSON error object). Only one
 * body can survive; caller ordering decides which.
 */
function aggregateFailureResponse(contributions: readonly Response[]): Response {
  if (contributions.length === 0) {
    return new Response(null, { status: 401 });
  }
  // Any redirect → that response wins entirely (first in caller order).
  const custom = contributions.find((r) => r.status >= 300 && r.status < 400);
  if (custom) return custom;
  // Fast path for a single contribution: return it directly.
  const first = contributions[0]!;
  if (contributions.length === 1) return first;
  // Merge headers. Start from the first response's headers, then append
  // every subsequent response's challenge headers; the first response's
  // status carries — schemes profiled to different failure statuses are
  // reconciled by caller order.
  const headers = new Headers(first.headers);
  for (let i = 1; i < contributions.length; i++) {
    for (const name of MERGEABLE_CHALLENGE_HEADERS) {
      const value = contributions[i]!.headers.get(name);
      if (value) headers.append(name, value);
    }
  }
  return new Response(first.body, {
    status: first.status,
    statusText: first.statusText,
    headers,
  });
}

/**
 * Response headers carried across from every 401 contribution when
 * several schemes fail, rather than only from the first.
 *
 * Merging is opt-in by name because it is only correct for fields
 * that are lists: appending produces a comma-joined value, which is
 * meaningful for a `#challenge` production and nonsense for a
 * singleton field like `Content-Type`. Everything not named here comes
 * from the first contribution alone.
 *
 * - `WWW-Authenticate` — RFC 7235 §4.1's `#challenge` list. This is
 *   the original reason the merge exists: `[basic(), bearer()]` must
 *   offer both challenges, not just the first.
 * - `AAuth-Requirement` — AAuth's own challenge field. AAuth never
 *   conveys requirements via `WWW-Authenticate`, and the specification
 *   states the two are independent fields that a response MAY carry
 *   together, so an AAuth scheme composed with Bearer has to
 *   contribute alongside it rather than instead of it.
 * - `Signature-Error`, `Accept-Signature-Scheme`, `Accept-Signature-Alg`
 *   — the HTTP Message Signature companions to that challenge. They
 *   say what went wrong and what would work instead, and are useless
 *   if dropped because the signature scheme happened to be listed
 *   second.
 *
 * A scheme emitting a header not on this list still has it honored
 * when it is the only contributor, or the first.
 */
const MERGEABLE_CHALLENGE_HEADERS = [
  "WWW-Authenticate",
  "AAuth-Requirement",
  "Signature-Error",
  "Accept-Signature-Scheme",
  "Accept-Signature-Alg",
] as const;

/** Headers that describe a body. Excluded when a challenge is lifted onto a
 * thrown error: the body they described is discarded, and the boundary that
 * formats the error authors its own. */
function isContentHeader(name: string): boolean {
  const lower = name.toLowerCase();
  return lower === "content-type" || lower === "content-length";
}

/**
 * The challenge a thrown failure carries in `challenges: "throw"` mode — the
 * same header set {@link aggregateFailureResponse} would emit: the first
 * contribution's headers, then every later contribution's mergeable
 * challenge headers appended. Keys are lowercased so appending merges rather
 * than duplicating under case variants.
 */
function mergedChallengeHeaders(contributions: readonly Response[]): Record<string, string> {
  const headers: Record<string, string> = {};
  const append = (name: string, value: string) => {
    const key = name.toLowerCase();
    headers[key] = headers[key] ? `${headers[key]}, ${value}` : value;
  };
  const first = contributions[0];
  if (first) {
    for (const [name, value] of first.headers) {
      if (isContentHeader(name)) continue;
      append(name, value);
    }
  }
  for (let i = 1; i < contributions.length; i++) {
    for (const name of MERGEABLE_CHALLENGE_HEADERS) {
      const value = contributions[i]!.headers.get(name);
      if (value) append(name, value);
    }
  }
  return headers;
}

/**
 * Lift challenge headers onto the error about to be rethrown, in
 * `challenges: "throw"` mode. The error's own headers win a collision: the
 * thrower said something deliberate; the challenge is decoration. The
 * challenge record comes from {@link mergedChallengeHeaders}, so its keys
 * are lowercased and content headers are already excluded.
 */
function decorateWithChallenge(
  err: { headers?: Record<string, string> },
  challenge: Record<string, string>,
): void {
  // Compare case-insensitively so a thrower's "WWW-Authenticate" is not
  // shadowed by a lifted lowercase variant.
  const deliberate = new Set(Object.keys(err.headers ?? {}).map((name) => name.toLowerCase()));
  const lifted: Record<string, string> = {};
  for (const [name, value] of Object.entries(challenge)) {
    if (deliberate.has(name)) continue;
    lifted[name] = value;
  }
  err.headers = { ...lifted, ...err.headers };
}

/**
 * The default `onError` hook. Fires when a scheme throws an unexpected
 * error (non-`AuthError`, or `AuthError` with a non-4xx status). Users
 * configure a real logger via `createAuth({ onError })`; the console
 * default exists because a silently-broken scheme is worse than console
 * noise in dev.
 *
 * Note: 4xx `AuthError` thrown from a scheme is NOT unexpected — it's an
 * intentional failure signal (e.g. verify saying "token expired"),
 * translated to a challenge by the scheme itself before ever reaching
 * this hook.
 */
function defaultOnError(event: SchemeErrorEvent): void {
  console.error("[@keycardai/auth-core] scheme threw during authentication:", event.error);
}

/**
 * Invokes the user-supplied `onError` hook with defensive best-effort
 * semantics: a broken observability hook must not break auth. If the
 * user's hook itself throws, we log via `console.warn` and continue.
 */
function safeInvokeOnError(hook: (event: SchemeErrorEvent) => void, event: SchemeErrorEvent): void {
  try {
    hook(event);
  } catch (err) {
    console.warn("[@keycardai/auth-core] onError hook threw:", err);
  }
}
