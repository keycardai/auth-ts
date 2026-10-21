/**
 * Express framework adapter for `@keycardai/auth`.
 *
 * Express is fundamentally different from Hono and H3:
 * - `next()` is fire-and-forget, not a Promise. There's no natural
 *   `await next()` for thrown errors to travel through.
 * - Thrown errors are dispatched through Express's own separate
 *   error-middleware chain via `next(err)` — the auth middleware
 *   itself never sees them.
 * - Requests are Node `IncomingMessage` objects, not WHATWG
 *   `Request`; responses are `ServerResponse`, not `Response`.
 *
 * Targets **Express 5+** — its native async-throw catching lets
 * `throw` inside async handlers propagate to error middleware
 * automatically. On Express 4 that would require wrapping every
 * async handler.
 *
 * ## Two-middleware pattern
 *
 * Because thrown `AuthError` from a handler never reaches our
 * pre-flight middleware, `AuthError → response` translation has
 * to live in a separate Express error middleware:
 *
 * 1. {@link authenticate} — pre-flight middleware. Runs schemes
 *    against the request. On 401 short-circuit, writes to the
 *    Express `res` directly. On success, wraps Express's `next()`
 *    call in a Promise resolved by `res.on('finish' | 'close')`
 *    so the ALS scope stays alive through the downstream chain
 *    (including error dispatch into `authErrorHandler`).
 *
 * 2. {@link authErrorHandler} — Express error middleware installed
 *    AFTER all routes. Catches `AuthError` from anywhere downstream,
 *    reads the successful scheme from ALS, calls its
 *    `challenge(err)`, and writes the response with `err.status`
 *    and (optional) `WWW-Authenticate`.
 *
 * The two must be installed in the right order: `authenticate` before
 * routes; `authErrorHandler` after routes. See {@link authErrorHandler}
 * for the example.
 *
 * ## ALS scope preservation
 *
 * `authErrorHandler` reads `auth.scheme()` — this only works because
 * `authenticate` keeps its `store.run` async block alive across
 * Express's dispatch into the error middleware. The mechanism: the
 * lambda handed to `auth.authenticate()` returns a Promise that only
 * resolves when Express's `res` finishes (via `res.on('finish' | 'close')`).
 * Because `store.run(entry, async () => await handler(req))` is still
 * awaiting that Promise when Express dispatches into `authErrorHandler`,
 * the ALS scope hasn't torn down and the accessors work.
 */

import { isAuthError, type Auth, type AuthenticateOptions } from "@keycardai/auth";
import type { Scheme } from "@keycardai/auth-core";
import type {
  ErrorRequestHandler,
  Request as ExpressRequest,
  RequestHandler,
  Response as ExpressResponse,
} from "express";

/**
 * Pre-flight authentication middleware. Install before routes.
 *
 * On authentication failure (all schemes said no), writes a 401 to
 * the Express `res` directly with the aggregate `WWW-Authenticate`.
 * On success, stashes the subject in ALS and calls Express's `next()`
 * to run the downstream chain — with the ALS scope kept alive across
 * that chain by awaiting `res.on('finish' | 'close')`.
 *
 * Schemes are baked into the `Auth` instance from `@keycardai/auth`.
 * For a hand-composed core+schemes setup, curry a bundle-shaped
 * `Auth` yourself before passing it in.
 *
 * @example See {@link authErrorHandler} for the full setup.
 */
export function authenticate<TSubject, TContext>(
  auth: Auth<TSubject, TContext>,
  options?: AuthenticateOptions,
): RequestHandler {
  return (expressReq, expressRes, expressNext) => {
    const webRequest = toWebRequest(expressReq);

    // Flag set inside the closure once we've called Express's next().
    // Distinguishes two outcomes when `handler(webRequest)` resolves:
    // - didPassthrough=true → downstream ran; res was written by
    //   Express handlers or `authErrorHandler`. We must NOT write
    //   again (writeResponseToExpress would fail on a finished res).
    // - didPassthrough=false → our middleware short-circuited (e.g.
    //   401 aggregate). We need to write that response to res
    //   ourselves — Express won't do it for us.
    let didPassthrough = false;

    const handler = auth.authenticate(() => {
      didPassthrough = true;
      // Convert Express's fire-and-forget next() into an awaitable.
      // The Promise stays pending until Express finishes writing the
      // response (either normally or via error dispatch into
      // `authErrorHandler`). Keeping this Promise alive keeps our
      // core middleware's store.run scope alive — which is how ALS
      // accessors continue to work inside `authErrorHandler`.
      return new Promise<Response>((resolve) => {
        const settle = () =>
          // The Response we return is a placeholder; nothing reads
          // its body. It exists to satisfy our handler's return type.
          resolve(new Response(null, { status: expressRes.statusCode }));
        expressRes.on("finish", settle);
        expressRes.on("close", settle);
        expressNext();
      });
    }, options);

    // handler(webRequest) resolves with either the placeholder (when
    // didPassthrough) or our own short-circuit response (401 with
    // WWW-Authenticate). `Promise.resolve()` normalizes because
    // handler is typed to return `Response | Promise<Response>`.
    Promise.resolve(handler(webRequest))
      .then((response) => {
        if (didPassthrough) return;
        writeResponseToExpress(response, expressRes);
      })
      // Anything that escapes handler (should be nothing under
      // normal flow) hands off to Express's error chain.
      .catch((err) => expressNext(err));
  };
}

/**
 * Express error middleware for translating `AuthError` thrown from
 * downstream handlers into HTTP responses with the appropriate status
 * and `WWW-Authenticate` challenge.
 *
 * **Install AFTER all your routes** — Express only reaches error
 * middleware for a request when a downstream layer calls `next(err)`.
 *
 * Non-`AuthError` values pass through to subsequent error middleware
 * unchanged; this handler only owns the `AuthError` case.
 *
 * @example
 * ```ts
 * import express from 'express'
 * import { createAuth, ForbiddenError } from '@keycardai/auth'
 * import { authenticate, authErrorHandler } from '@keycardai/express-auth'
 *
 * const app = express()
 * const auth = createAuth({
 *   issuer: 'https://accounts.google.com',
 *   resource: 'https://api.example',
 * })
 *
 * app.use(authenticate(auth))
 *
 * app.get('/me', (_req, res) => res.json(auth.subject()))
 * app.get('/admin', () => {
 *   throw new ForbiddenError('admin scope required', {
 *     code: 'insufficient_scope',
 *     scope: ['admin'],
 *   })
 * })
 *
 * // must come after routes:
 * app.use(authErrorHandler(auth))
 * ```
 */
export function authErrorHandler<TSubject, TContext>(
  auth: Auth<TSubject, TContext>,
): ErrorRequestHandler {
  return (err, _req, res, next) => {
    if (!isAuthError(err)) return next(err);

    // Read the successful scheme from ALS so we can ask it for a
    // challenge. The ALS scope is still active here because the
    // authenticate() middleware's store.run block is still awaiting
    // its res.on('finish') Promise. If for some reason it isn't
    // (e.g. someone invoked authErrorHandler outside our chain),
    // `auth.scheme()` throws — swallow and skip the challenge.
    let scheme: Scheme<TSubject, TContext> | undefined;
    try {
      scheme = auth.scheme();
    } catch {
      // ALS scope lost — no scheme available for challenge translation.
    }

    // Scheme's challenge(err) may be async (e.g. OAuth persists PKCE
    // state before returning the redirect Response). We can't `await`
    // in an Express error middleware directly, but we can kick off
    // an async IIFE — Express doesn't await our return, but the
    // response stream write is what the client sees anyway. Errors
    // from the challenge translator fall back to a bare status-only
    // response so the request always terminates.
    void (async () => {
      try {
        const response = await scheme?.challenge?.(err);
        if (response) {
          await writeResponseToExpress(response, res);
        } else {
          res.status(err.status).end();
        }
      } catch {
        if (!res.headersSent) res.status(err.status).end();
      }
    })();
  };
}

/**
 * Convert Express's Node `IncomingMessage`-based request into a
 * standard WHATWG `Request` so our core middleware can consume it.
 *
 * Scope: only enough fields for scheme parsing (URL + method +
 * headers). The body is NOT wired — auth schemes read the
 * Authorization header, not the body. Downstream Express handlers
 * still see the original `req` and read the body normally.
 */
function toWebRequest(req: ExpressRequest): Request {
  // req.protocol is set by Express based on the socket and
  // `trust proxy`. Fallback for edge cases where it's missing.
  const protocol = req.protocol || "http";
  const host = req.get("host") || "localhost";
  const path = req.originalUrl || req.url || "/";
  const url = `${protocol}://${host}${path}`;

  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    // Node parses set-cookie (and a handful of others) as string[];
    // WHATWG Headers handles them via repeated append().
    if (Array.isArray(value)) {
      for (const v of value) headers.append(key, v);
    } else {
      headers.set(key, value);
    }
  }

  return new Request(url, { method: req.method, headers });
}

/**
 * Write a WHATWG `Response` to Express's Node-style `ServerResponse`.
 * Used from the 401 short-circuit path and from `authErrorHandler`.
 *
 * Bodies are buffered (`arrayBuffer()`) before writing rather than
 * streamed — auth-related responses are typically small (a few
 * hundred bytes at most) and the buffered path keeps this function
 * simple. If a scheme ever returns a large body, revisit.
 */
async function writeResponseToExpress(response: Response, res: ExpressResponse): Promise<void> {
  res.status(response.status);
  response.headers.forEach((value, key) => {
    res.setHeader(key, value);
  });
  if (response.body === null) {
    res.end();
    return;
  }
  const buf = await response.arrayBuffer();
  res.end(Buffer.from(buf));
}
