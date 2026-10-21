/**
 * Hono framework adapter for `@keycardai/auth`.
 *
 * Bridges Hono's `(c, next) => Response | void` middleware into our
 * `(req) => Response` primitive. Unlike H3, this adapter has to work
 * around a specific quirk in Hono's dispatcher: **Hono's `compose`
 * catches thrown errors from downstream handlers eagerly**, inside
 * its own try/catch, and routes them to the app's `errorHandler`
 * (defaulting to a 500). Those thrown errors never reach middleware's
 * `await next()` naturally, which would defeat our `AuthError`
 * translation for anything thrown from a handler.
 *
 * Two moves make it work:
 *
 * 1. **After `await next()`, inspect `c.error`.** If Hono caught an
 *    `AuthError`, we re-throw it from inside our closure so our core
 *    middleware's `AuthError` catch sees it and produces the right
 *    response (e.g. a 403 with a Bearer challenge on the
 *    `WWW-Authenticate` header).
 *
 * 2. **Explicitly assign `c.res = response` at the end.** Just
 *    returning a Response from the outer middleware isn't enough:
 *    Hono's compose only overrides `c.res` when `context.finalized`
 *    is false or the immediate dispatch layer caught an error — and
 *    at our layer neither is true. Direct assignment forces our
 *    response through.
 *
 * These wrinkles are Hono-specific. H3's adapter has neither; if you
 * write an adapter for a new framework, verify how it handles thrown
 * errors from handlers before assuming propagation.
 */

import { isAuthError, type Auth, type AuthenticateOptions } from "@keycardai/auth";
import type { MiddlewareHandler } from "hono";

/**
 * Adapts an `Auth` instance into a Hono middleware. Mount it with
 * `app.use(authenticate(auth))` (app-wide) or as a per-route
 * middleware (`app.get('/x', authenticate(auth), handler)`).
 *
 * Schemes are already bound to the `Auth` instance by
 * `@keycardai/auth`'s `createAuth` — the adapter just plumbs Hono's
 * context/next pipeline through the instance's curried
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
 * import { Hono } from 'hono'
 * import { createAuth, ForbiddenError } from '@keycardai/auth'
 * import { authenticate } from '@keycardai/hono-auth'
 *
 * const app = new Hono()
 * const auth = createAuth({
 *   issuer: 'https://accounts.google.com',
 *   resource: 'https://api.example',
 * })
 *
 * app.use(authenticate(auth))
 *
 * app.get('/me', (c) => c.json(auth.subject()))
 * app.get('/admin', () => {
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
): MiddlewareHandler {
  return async (c, next) => {
    // Construct a per-request Handler by capturing Hono's `c` and
    // `next` in a closure. `auth.authenticate` is already curried on
    // schemes — the handler here is "run the downstream chain via
    // Hono's next(), then return the resulting Response so our
    // middleware's return type matches."
    const handler = auth.authenticate(async () => {
      await next();

      // Hono's compose already caught anything a downstream handler
      // threw (see module doc). If it was an AuthError, re-throw it
      // here so our core middleware's catch translates it — otherwise
      // Hono's default 500 wins and our AuthError → response mapping
      // is dead. Non-AuthError catches (real errors from user code)
      // stay routed through Hono's own errorHandler.
      if (isAuthError(c.error)) {
        throw c.error;
      }

      // Downstream produced a normal response. Hono has already
      // stored it on c.res; return it so our middleware can pass it
      // back up (and set c.res explicitly, per the outer assignment
      // below — belt and braces).
      return c.res;
    }, options);

    // c.req.raw is the underlying WHATWG Request; safe to hand to
    // our core middleware directly.
    const response = await handler(c.req.raw);

    // Force our response as c.res. Just returning it from this
    // middleware isn't enough for the "downstream threw and Hono
    // stored a 500 on c.res" case — Hono's compose won't override
    // an already-finalized c.res purely from a returned value.
    // Explicit assignment always wins.
    c.res = response;
    return response;
  };
}
