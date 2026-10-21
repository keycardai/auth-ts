/**
 * Express-flavored `createAuth` — the bundle's factory, augmented
 * with the things an Express app needs from an `Auth` instance and
 * the core cannot know how to produce: middleware, in Express's case
 * two of them.
 *
 * `@keycardai/auth` stays framework-agnostic — its `Auth` speaks
 * `(req: Request) => Response` and nothing else. The glue from that
 * primitive to Express's connect-style pipeline lives here, in the
 * package that already declares the Express dependency. Augmenting
 * the instance (rather than only exporting the `authenticate(auth)`
 * and `authErrorHandler(auth)` factories) exists purely for the
 * mount-site ergonomics:
 *
 *   app.use(auth.middleware())
 *   // ...routes...
 *   app.use(auth.errorHandler())
 *
 * reads as statements about the app, where `authenticate(auth)` read
 * as a statement about the plumbing.
 */

import type {
  Auth,
  AuthContext,
  AuthenticateOptions,
  CreateAuthOptions,
  Entity,
} from "@keycardai/auth";
import { createAuth as createBundleAuth } from "@keycardai/auth";
import type { ErrorRequestHandler, RequestHandler } from "express";
import { authErrorHandler, authenticate } from "./express.js";

/**
 * The bundle's `Auth`, extended with `middleware()` and
 * `errorHandler()`. Everything an authenticated handler reads —
 * `subject()`, `context()`, `requireScope()` — is the underlying
 * instance's, forwarded verbatim; only the Express mounting surface
 * is new.
 *
 * Unlike the fetch-native adapters (h3, Hono), Express needs both
 * halves mounted — see the module doc in `express.ts` for why the
 * two-middleware pattern exists at all.
 */
export interface ExpressAuth<TSubject = Entity, TContext = AuthContext>
  extends Auth<TSubject, TContext> {
  /**
   * Pre-flight authentication middleware — install BEFORE routes,
   * app-wide (`app.use(auth.middleware())`) or per-route — where
   * per-mount requirements read like policy:
   * `app.get('/x', auth.middleware({ scope: ['admin:write'] }), h)`.
   * Equivalent to `authenticate(auth, options)`.
   */
  middleware(options?: AuthenticateOptions): RequestHandler;
  /**
   * Error middleware translating `AuthError` thrown from handlers
   * into responses with the winning scheme's challenge — install
   * AFTER all routes (`app.use(auth.errorHandler())`). Equivalent to
   * `authErrorHandler(auth)`.
   */
  errorHandler(): ErrorRequestHandler;
}

/**
 * Constructs an `Auth` instance pre-wired to an identity provider —
 * `@keycardai/auth`'s `createAuth`, verbatim — and returns it with
 * Express middleware attached. Options, environment fallbacks
 * (`KEYCARD_ISSUER`, `KEYCARD_RESOURCE`), and construction-time
 * errors are all the bundle's; see `CreateAuthOptions` there.
 *
 * @example
 * ```ts
 * import express from 'express'
 * import { createAuth } from '@keycardai/express-auth'
 *
 * const app = express()
 * const auth = createAuth({
 *   issuer: 'https://accounts.google.com',
 *   resource: 'https://api.example',
 * })
 *
 * app.use(auth.middleware())
 *
 * app.get('/me', (_req, res) => res.json(auth.subject()))
 *
 * // must come after routes:
 * app.use(auth.errorHandler())
 * ```
 *
 * @throws Error on a configuration that cannot produce a working
 *   scheme — the bundle's construction-time checks, unchanged.
 */
export function createAuth(options?: CreateAuthOptions): ExpressAuth<Entity, AuthContext> {
  return expressAuth(createBundleAuth(options));
}

/**
 * Augment an `Auth` with Express middleware. Delegation is written
 * out member-by-member rather than spread so an `Auth` implemented
 * as a class — methods on the prototype, invisible to spread —
 * augments just as well as the object literal the bundle returns
 * today.
 */
function expressAuth<TSubject, TContext>(
  auth: Auth<TSubject, TContext>,
): ExpressAuth<TSubject, TContext> {
  return {
    resource: auth.resource,
    authenticate: (handler, options) => auth.authenticate(handler, options),
    subject: () => auth.subject(),
    context: () => auth.context(),
    scheme: () => auth.scheme(),
    requireScope: (required) => auth.requireScope(required),
    middleware: (options) => authenticate(auth, options),
    errorHandler: () => authErrorHandler(auth),
  };
}
