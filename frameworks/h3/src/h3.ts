/**
 * H3 (v2) framework adapter for `@keycardai/auth`.
 *
 * H3 v2 is fetch-native: middleware runs against an `H3Event` whose
 * `req` is a standard WHATWG `Request` (via srvx's `ServerRequest`),
 * and `next()` runs the downstream chain. This adapter is a thin
 * translation layer between our `(req) => Response` primitive and
 * H3's `(event, next) => any` middleware signature.
 *
 * Unlike the Hono adapter, H3 requires no workaround for propagating
 * `AuthError` back through the middleware. H3's `callMiddleware`
 * doesn't try/catch around handler dispatch, so thrown errors travel
 * through `await next()` untouched — our core middleware's
 * `AuthError` catch fires as expected, produces the response, and
 * H3 uses it.
 *
 * H3's outer `prepareResponse` still turns any unhandled thrown
 * error into an HTTPError (default 500). During tests, construct
 * `new H3({ silent: true })` to suppress the console.error that
 * `prepareResponse` emits for unhandled errors.
 */

import type { Auth, AuthenticateOptions } from "@keycardai/auth";
import { toResponse } from "h3";
import type { Middleware as H3Middleware } from "h3";

/**
 * Adapts an `Auth` instance into an H3 middleware. Mount it with
 * `app.use(authenticate(auth))` (app-wide) or in a route's
 * `middleware: []` option (per-route).
 *
 * Schemes are already bound to the `Auth` instance by
 * `@keycardai/auth`'s `createAuth` — the adapter just plumbs H3's
 * event/next pipeline through the instance's curried
 * `authenticate(handler)`. For a setup that composes core + schemes
 * by hand, construct a curried `Auth` yourself (`authenticate: (h) =>
 * coreAuth.authenticate(schemes, h)` + the three accessor forwards)
 * before passing it in.
 *
 * Inside authenticated handlers, use `auth.subject()`,
 * `auth.scheme()`, and `auth.context()` to read the ALS-stored
 * auth state. `AuthError` thrown from a handler is translated into
 * the appropriate response status + WWW-Authenticate challenge by
 * the successful scheme's `challenge(err)`.
 *
 * @example
 * ```ts
 * import { H3 } from 'h3'
 * import { createAuth, ForbiddenError } from '@keycardai/auth'
 * import { authenticate } from '@keycardai/h3-auth'
 *
 * const app = new H3()
 * const auth = createAuth({
 *   issuer: 'https://accounts.google.com',
 *   resource: 'https://api.example',
 * })
 *
 * app.use(authenticate(auth))
 *
 * app.on('GET', '/me', () => auth.subject())
 * app.on('GET', '/admin', () => {
 *   throw new ForbiddenError('admin scope required', {
 *     code: 'insufficient_scope',
 *     scope: ['admin'],
 *   })
 * })
 * ```
 */
export function authenticate<TSubject, TContext>(
  auth: Auth<TSubject, TContext>,
  options?: AuthenticateOptions,
): H3Middleware {
  return async (event, next) => {
    // Construct a per-request Handler by capturing H3's `next` in a
    // closure. `auth.authenticate` is already curried on schemes —
    // the handler here is "whatever downstream returns, normalized to
    // a Response so our middleware's return type matches." Per-mount
    // `options` (a static `scope`, say) pass through to the bundle,
    // which owns their enforcement.
    const handler = auth.authenticate(
      async () =>
        // H3's next() returns MaybePromise<unknown | undefined> — a raw
        // handler-return value (Response, JSON-serializable object,
        // string, undefined, …). `toResponse` is H3's public helper
        // that turns that into a real Response using the same logic H3
        // applies at the outermost level. We need that here because
        // our core middleware's `next` is typed `() => Promise<Response>`.
        toResponse(await next(), event),
      options,
    );
    // event.req is a standard WHATWG Request (extended by srvx's
    // ServerRequest — the extra fields are additive, so it flows
    // into our core middleware's Request-typed parameter directly).
    return handler(event.req);
  };
}
