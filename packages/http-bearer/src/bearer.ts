/**
 * The Bearer HTTP authentication scheme (RFC 6750).
 *
 * Bearer is the workhorse of modern web APIs: the client sends an opaque
 * token in the `Authorization: Bearer <token>` header, and the server
 * hands the token to a user-supplied `verify` callback that resolves it
 * to a subject. RFC 6750 defines the specific error codes we emit on
 * failure (`invalid_token`, `insufficient_scope`) and the `scope`
 * parameter used to communicate authorization requirements.
 *
 * This module exports a factory `bearer(options)` that returns a
 * `Scheme<TSubject, TContext>` for use with `createAuth`. Failure
 * paths throw `UnauthorizedError` (or `BadRequestError` for a
 * malformed header, per RFC 6750 §3.1) — the middleware catches and
 * continues iteration, calling `challenge(err)` to build the
 * WWW-Authenticate challenge only if no scheme succeeds. Successes
 * return the subject (with optional context payload).
 */

import { BadRequestError, UnauthorizedError } from "@keycardai/auth-core";
import type { Scheme, Verified } from "@keycardai/auth-core";

/**
 * Matches the `Authorization` header value for the Bearer scheme.
 *
 * Case-insensitive per RFC 7235 §2.1 ("The scheme name is
 * case-insensitive."). The optional whitespace + capture group means
 * both `"Bearer <token>"` and a bare `"Bearer"` (no token) match, but
 * with different capture group contents — the empty case is treated
 * as a malformed request (400, `invalid_request`) rather than
 * `no-credentials`, because the client did announce Bearer but
 * supplied nothing after it.
 */
const BEARER_PATTERN = /^Bearer(?:\s+(.*))?$/i;

/**
 * Wraps `value` in double quotes with `\` and `"` escaped — RFC 7235's
 * `quoted-string` production. Bearer owns its own wire syntax
 * (`Bearer realm=<quoted>, error=<quoted>, ...`, RFC 6750 §3) rather
 * than depending on a general challenge serializer.
 */
function quoteParam(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Valid field content per RFC 9110's field-value grammar as the Fetch
 * `Headers` class enforces it: HTAB and visible/obs-text bytes, no
 * other control characters, nothing beyond 0xFF. Quoting handles `"`
 * and `\`, but no escape exists for a newline or a non-Latin-1 code
 * point — such a value would make the challenge Response throw,
 * turning the 401 into a 500. This is the realm's grammar (RFC 6750
 * §3 defers to RFC 9110's quoted-string), validated at construction,
 * where the misconfiguration is. The dynamic params have narrower
 * grammars of their own; see below.
 */
const VALID_FIELD_CONTENT = /^[\t\x20-\x7e\x80-\xff]*$/;

function assertValidFieldValue(name: string, value: string): void {
  if (!VALID_FIELD_CONTENT.test(value)) {
    throw new TypeError(
      `${name} must contain only header-safe characters (Latin-1, no control characters)`,
    );
  }
}

/**
 * Characters outside RFC 6750 §3's set for `error` and
 * `error_description`: `%x20-21 / %x23-5B / %x5D-7E` — printable ASCII
 * less `"` and `\`. Narrower than field content: no HTAB, no obs-text,
 * and no quote or backslash even escaped, so a strict client parser
 * accepts what we send.
 */
const INVALID_ERROR_CHARS = /[^\x20\x21\x23-\x5b\x5d-\x7e]/g;

/**
 * Characters outside RFC 6750 §3's `scope-token` set (`NQCHAR`:
 * `%x21 / %x23-5B / %x5D-7E`) — the error set less the space, which
 * delimits tokens.
 */
const INVALID_SCOPE_TOKEN_CHARS = /[^\x21\x23-\x5b\x5d-\x7e]/g;

/**
 * Brings a dynamic value — a thrower's `code` or `message` — into the
 * RFC 6750 set by dropping what falls outside it. Dropped, not
 * rejected: a thrower's newline or curly quote must not cost the
 * client its challenge.
 */
function sanitizeErrorParam(value: string): string {
  return value.replace(INVALID_ERROR_CHARS, "");
}

/**
 * Renders scope tokens as RFC 6750 §3's `scope` value. An element
 * carrying whitespace is split rather than fused — `"admin write"`
 * from a JS thrower meant two tokens — and tokens left empty after
 * sanitizing are dropped, as are duplicates the sanitizing exposed.
 */
function renderScope(tokens: readonly string[]): string {
  const sanitized = tokens
    .flatMap((token) => (typeof token === "string" ? token.split(/\s+/) : []))
    .map((token) => token.replace(INVALID_SCOPE_TOKEN_CHARS, ""))
    .filter((token) => token !== "");
  return [...new Set(sanitized)].join(" ");
}

/**
 * User-supplied verify callback: given the parsed bearer token, resolve
 * to a subject (a user, service account, etc.) or return `null` /
 * `undefined` if the token is invalid.
 *
 * Return shapes accepted — always the `{ subject, context? }` wrapper,
 * core's `Verified` contract, never the bare subject:
 * - `{ subject }` — the simple case.
 * - `{ subject, context }` — when you want to surface additional
 *   payload alongside the subject (granted scope, expiry, etc.).
 *   Retrieved downstream via `auth.context()`.
 * - `null` or `undefined` — token is invalid. Emits a 401 with an
 *   `invalid_token` challenge.
 *
 * For richer failure signaling — carrying an `error_description` or
 * distinguishing sub-causes — throw `UnauthorizedError` with a
 * message (e.g. `new UnauthorizedError('token expired')`). The
 * message surfaces on the challenge as `error_description=` — it is
 * sent to the client, so write it for the client developer: no
 * identifiers, internals, or a wrapped library error's text. Any
 * *other* thrown error is treated as unexpected (e.g. token DB down)
 * and propagates through the core middleware to the deployment's
 * error boundary.
 */
export type BearerVerify<TSubject, TContext = void> = (
  token: string,
) => Promise<Verified<TSubject, TContext>>;

/**
 * Options for constructing a Bearer scheme instance.
 *
 * @property realm - Optional realm string emitted as `realm="..."` in
 *   the WWW-Authenticate challenge. Purely informational; clients rarely
 *   act on it. Omit if you don't have a meaningful realm.
 * @property verify - The credential resolver. See {@link BearerVerify}.
 */
export type BearerOptions<TSubject, TContext = void> = {
  realm?: string;
  verify: BearerVerify<TSubject, TContext>;
};

/**
 * The status codes Bearer's challenge vocabulary answers with —
 * RFC 6750 §3.1 maps its error codes onto exactly these:
 * `invalid_request` → 400, `invalid_token` → 401,
 * `insufficient_scope` → 403. Outside them the translator abstains.
 */
const CHALLENGEABLE_STATUS_CODES = new Set([400, 401, 403]);

/**
 * Constructs a Bearer authentication scheme instance.
 *
 * @example
 * ```ts
 * import { createAuth } from '@keycardai/auth-core'
 * import { bearer } from '@keycardai/auth-http-bearer'
 *
 * const auth = createAuth<User>()
 * const scheme = bearer({
 *   realm: 'api',
 *   verify: async (token) => {
 *     const user = await db.userByToken(token)  // User | null
 *     return user ? { subject: user } : null
 *   },
 * })
 *
 * export default auth.authenticate([scheme], async (req) => {
 *   return Response.json(auth.subject())
 * })
 * ```
 */
export function bearer<TSubject, TContext = void>(
  options: BearerOptions<TSubject, TContext>,
): Scheme<TSubject, TContext> {
  if (options.realm) assertValidFieldValue("realm", options.realm);
  const baseParams: Record<string, string> = options.realm ? { realm: options.realm } : {};

  return {
    async authenticate(req) {
      const header = req.headers.get("authorization");
      const match = header ? BEARER_PATTERN.exec(header) : null;

      // No Authorization header, or a different scheme's header. This
      // is the fast path for unauthenticated crawlers — return
      // `undefined` to signal "no credentials attempted" without
      // paying the throw cost. If no scheme succeeds, the middleware
      // calls `challenge(undefined)` — no error, no `code` — and the
      // bare Bearer challenge is emitted (no `error` param per
      // RFC 6750 §3).
      if (!match) {
        return undefined;
      }

      // Header matched Bearer but the token portion is empty or
      // whitespace-only ("Bearer" alone, or "Bearer   "). The client
      // DID attempt Bearer but the request is malformed, so per
      // RFC 6750 §3.1 this is `error="invalid_request"` at 400, not a
      // 401 — the credentials weren't rejected, they were never
      // syntactically present. We use the RFC value directly as the
      // internal `code`.
      const token = (match[1] ?? "").trim();
      if (token.length === 0) {
        throw new BadRequestError("Missing access token", {
          code: "invalid_request",
        });
      }

      // Hand the token to the user's verify. `null`/`undefined` mean
      // "credentials invalid." Users who want to carry additional
      // failure context can throw `UnauthorizedError` themselves; the
      // throw propagates up to the middleware's run loop, which calls
      // `challenge(err)` on us to build the challenge. If they set
      // `code` on the throw, it must be an RFC 6750 error value
      // (`invalid_token`, `invalid_request`, `insufficient_scope`).
      const verified = await options.verify(token);
      if (verified == null) {
        throw new UnauthorizedError("Invalid access token", {
          code: "invalid_token",
        });
      }

      return verified;
    },

    /**
     * Builds the Bearer challenge for an outgoing failure Response.
     * Called by the middleware whenever `authenticate()` returned
     * `undefined` (no credentials attempted) or an `AuthError` reached
     * the response boundary.
     *
     * Bearer speaks 400 (malformed request, RFC 6750 §3.1's
     * `invalid_request`), 401 (invalid/absent credentials), and 403
     * (authenticated but under-privileged). RFC 9110 only *requires*
     * `WWW-Authenticate` on 401, but §3 of RFC 6750 expects a
     * challenge on any failed protected-resource request, so we
     * include one on the 400 as well. For any other status, we return
     * `undefined` and the caller emits the response without a
     * `WWW-Authenticate` header.
     *
     * This is where the scheme-neutral `scope` statement becomes
     * RFC 6750 wire output: a declared scope requirement on a 403
     * renders as `error="insufficient_scope"` with the `scope` param
     * (§3). Only the *declared* requirement triggers the inference —
     * a bare 403 still carries no `error` param, per §3's "SHOULD NOT
     * include an error code" guidance, and an explicit `err.code`
     * always wins over the inference.
     *
     * The auth-params are composed uniformly from the error:
     * - `err.code` → `error=`.
     * - `err.message` → `error_description=`.
     * - `err.scope`, or the mount's `options.scope` → `scope=`.
     *
     * The emitted `scope` is the union of the error's own `scope` (the
     * ungranted tokens) and the mount's declared scope (listed first —
     * the same stable prefix the bare challenge advertises)
     * — §3's attribute names what is "necessary to access the
     * protected resource," and the mount's tokens are necessary by
     * definition, so a client retrying with only the
     * ungranted tokens would bounce off the mount's gate. Only the
     * error-declared scope triggers the `insufficient_scope`
     * inference — the mount's says what the route needs, not that
     * this request fell short of it.
     *
     */
    challenge(err, options) {
      const status = err?.status ?? 401;
      if (!CHALLENGEABLE_STATUS_CODES.has(status)) return undefined;

      const params: Record<string, string> = { ...baseParams };

      // The type is the contract, but a thrower outside TypeScript can
      // put anything in `code`, `message`, or `scope` (and a JS mount
      // in `options.scope`); shape checks on each dynamic input keep a
      // junk value from costing the client its challenge.
      // Both sources default to empty, and emptiness is judged where
      // it means something: ungranted scope drives the inference, a
      // non-empty union gets emitted. Only the throw site can know
      // grantedness — the mount's configured scope could never be
      // called ungranted — which is why the inference keys on it alone.
      const ungrantedScope = err !== undefined && Array.isArray(err.scope) ? err.scope : [];
      const scope = [
        ...new Set([...(Array.isArray(options?.scope) ? options.scope : []), ...ungrantedScope]),
      ];

      // Each dynamic param is sanitized to its RFC 6750 grammar before
      // the emptiness check, so a value that sanitizes to nothing is
      // omitted rather than emitted as `error=""`.
      const code = typeof err?.code === "string" ? sanitizeErrorParam(err.code) : "";
      if (code !== "") {
        params.error = code;
      } else if (status === 403 && ungrantedScope.length > 0) {
        params.error = "insufficient_scope";
      }
      const description = typeof err?.message === "string" ? sanitizeErrorParam(err.message) : "";
      if (description !== "") {
        params.error_description = description;
      }
      const renderedScope = renderScope(scope);
      if (renderedScope !== "") {
        params.scope = renderedScope;
      }

      // Every value is now within its grammar — the realm validated at
      // construction, the rest sanitized above — so quoting is all
      // that's left.
      const authParams = Object.entries(params)
        .map(([key, value]) => `${key}=${quoteParam(value)}`)
        .join(", ");
      const challenge = authParams.length > 0 ? `Bearer ${authParams}` : "Bearer";
      return new Response(null, {
        status,
        headers: { "WWW-Authenticate": challenge },
      });
    },
  };
}
