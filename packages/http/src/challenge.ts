/**
 * HTTP Authentication challenge helpers (RFC 7235).
 *
 * The `WWW-Authenticate` header carries one or more scheme challenges
 * (RFC 7235 §4.1) — a scheme name optionally followed by either a
 * `token68` blob (rare, mostly historical) or a comma-separated list
 * of `key=value` auth parameters. This module models the structured
 * shape, formats one or many into the wire form with correct quoting,
 * and wraps the result in a `Response` for schemes to emit.
 *
 * These helpers are transport-specific (RFC 7235), so they live in
 * `@keycardai/http-auth` rather than the transport-agnostic core
 * `@keycardai/auth-core` package. Schemes that use `WWW-Authenticate` —
 * Bearer (RFC 6750), Basic (RFC 7617), Digest, etc. — import from
 * here; schemes with non-HTTP-standard challenge shapes (OAuth
 * authorization-code redirects, SAML, custom JSON bodies) don't need
 * this package.
 */

/**
 * The structured form of one challenge as it appears in a
 * `WWW-Authenticate` header. Either `params` (key/value auth-params)
 * or `token68` (an opaque token, rare) may be set — most schemes use
 * `params`.
 */
export type Challenge = {
  scheme: string;
  params?: Record<string, string>;
  token68?: string;
};

/**
 * Renders one or more `Challenge` objects into the comma-joined form
 * that goes on the wire as the `WWW-Authenticate` header value
 * (RFC 7235 §4.1's `#challenge` production). Preserves caller order.
 */
export function composeChallenges(challenges: readonly Challenge[]): string {
  return challenges.map(formatChallenge).join(", ");
}

/**
 * Renders a single `Challenge` to its serialized form:
 * `<scheme>[ <token68 | k=v, k=v...>]`. All param values are quoted;
 * embedded `"` and `\` are escaped per RFC 7235's `quoted-string`.
 */
export function formatChallenge(challenge: Challenge): string {
  if (challenge.token68 !== undefined) {
    return `${challenge.scheme} ${challenge.token68}`;
  }
  const entries = challenge.params ? Object.entries(challenge.params) : [];
  if (entries.length === 0) return challenge.scheme;
  const params = entries.map(([key, value]) => `${key}=${quoteString(value)}`).join(", ");
  return `${challenge.scheme} ${params}`;
}

/**
 * Wraps `value` in double quotes with `\` and `"` escaped, matching
 * RFC 7235's `quoted-string` production. Values without whitespace or
 * separators technically don't require quoting, but quoting
 * unconditionally is always legal and simpler than tracking edge
 * cases.
 */
export function quoteString(value: string): string {
  const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  return `"${escaped}"`;
}

/**
 * Convenience for schemes that return `Response` from `challenge(err)`
 * but only want the compact `Challenge` builder for the common case.
 * Wraps `composeChallenges(...)` in a `WWW-Authenticate` header on a
 * 401 (by default) Response.
 *
 * Overrides via `init`:
 * - `status` — override the default 401 (e.g. Digest schemes emitting
 *   407 for proxy auth).
 * - `headers` — extra headers merged in; `WWW-Authenticate` set by
 *   this helper wins over any in `init.headers`.
 * - `statusText` — pass through.
 *
 * For custom bodies or non-standard responses (redirects, JSON error
 * bodies), construct a `Response` directly.
 */
export function challengeResponse(challenges: readonly Challenge[], init?: ResponseInit): Response {
  const headers = new Headers(init?.headers);
  if (challenges.length > 0) {
    headers.set("WWW-Authenticate", composeChallenges(challenges));
  }
  return new Response(null, { status: 401, ...init, headers });
}
