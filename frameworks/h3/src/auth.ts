/**
 * H3-flavored `createAuth` — the bundle's factory, augmented with the
 * one thing an H3 app needs from an `Auth` instance and the core
 * cannot know how to produce: middleware.
 *
 * `@keycardai/auth` stays framework-agnostic — its `Auth` speaks
 * `(req: Request) => Response` and nothing else. The glue from that
 * primitive to H3's `(event, next)` pipeline lives here, in the
 * package that already declares the H3 dependency. Augmenting the
 * instance (rather than only exporting the `authenticate(auth)`
 * factory) exists purely for the mount-site ergonomics:
 *
 *   app.use(auth.middleware())
 *
 * reads as a statement about the app, where `authenticate(auth)`
 * read as a statement about the plumbing.
 */

import type {
  Auth,
  AuthContext,
  AuthenticateOptions,
  CreateAuthOptions,
  Entity,
} from "@keycardai/auth";
import { createAuth as createBundleAuth } from "@keycardai/auth";
import type { Middleware } from "h3";
import { authenticate } from "./h3.js";

/**
 * The bundle's `Auth`, extended with `middleware()`. Everything an
 * authenticated handler reads — `subject()`, `context()`,
 * `requireScope()` — is the underlying instance's, forwarded
 * verbatim; only the H3 mounting surface is new.
 */
export interface H3Auth<TSubject = Entity, TContext = AuthContext>
  extends Auth<TSubject, TContext> {
  /**
   * H3 middleware that authenticates every request it covers. Mount
   * app-wide with `app.use(auth.middleware())`, or per-route via the
   * route's `middleware: []` option — where per-mount requirements
   * read like policy: `auth.middleware({ scope: ['admin:write'] })`.
   * Equivalent to `authenticate(auth, options)`.
   */
  middleware(options?: AuthenticateOptions): Middleware;
}

/**
 * Constructs an `Auth` instance pre-wired to an identity provider —
 * `@keycardai/auth`'s `createAuth`, verbatim — and returns it with
 * H3 middleware attached. Options, environment fallbacks
 * (`KEYCARD_ISSUER`, `KEYCARD_RESOURCE`), and construction-time
 * errors are all the bundle's; see `CreateAuthOptions` there.
 *
 * @example
 * ```ts
 * import { H3 } from 'h3'
 * import { createAuth } from '@keycardai/h3-auth'
 *
 * const app = new H3()
 * const auth = createAuth({
 *   issuer: 'https://accounts.google.com',
 *   resource: 'https://api.example',
 * })
 *
 * app.use(auth.middleware())
 *
 * app.on('GET', '/me', () => auth.subject())
 * ```
 *
 * @throws Error on a configuration that cannot produce a working
 *   scheme — the bundle's construction-time checks, unchanged.
 */
export function createAuth(options?: CreateAuthOptions): H3Auth<Entity, AuthContext> {
  return h3Auth(createBundleAuth(options));
}

/**
 * Augment an `Auth` with H3 middleware. Delegation is written out
 * member-by-member rather than spread so an `Auth` implemented as a
 * class — methods on the prototype, invisible to spread — augments
 * just as well as the object literal the bundle returns today.
 */
function h3Auth<TSubject, TContext>(auth: Auth<TSubject, TContext>): H3Auth<TSubject, TContext> {
  return {
    resource: auth.resource,
    authenticate: (handler, options) => auth.authenticate(handler, options),
    subject: () => auth.subject(),
    context: () => auth.context(),
    scheme: () => auth.scheme(),
    requireScope: (required) => auth.requireScope(required),
    middleware: (options) => authenticate(auth, options),
  };
}
