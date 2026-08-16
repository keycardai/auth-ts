/**
 * Session tokens: the `AAuth-Access` response header and the
 * `Authorization: AAuth` request credential (§AAuth-Access Response
 * Header).
 *
 * This is the one AAuth credential a resource issues for its own
 * consumption. In resource-managed (two-party) access the resource
 * runs its own authorization — an existing OAuth flow, a consent page,
 * internal policy — and wraps the result in an opaque token it hands
 * back via `AAuth-Access`. The agent cannot read it; it just presents
 * it again on subsequent requests via `Authorization: AAuth <token>`.
 *
 * The security property that makes this not-a-bearer-token is that the
 * agent MUST include `authorization` in its signature's covered
 * components. A stolen session token replayed without a valid AAuth
 * signature from the agent's key is worthless. That check is not
 * optional politeness — a resource that accepts the token without
 * confirming the signature covered it has built a plain bearer token
 * with extra steps. {@link parseSessionToken} therefore takes the
 * covered component list and refuses to return a token that was not
 * signed over.
 *
 * A resource MAY return a new `AAuth-Access` on any response,
 * replacing the agent's current token — rolling refresh with no
 * explicit refresh flow.
 */

/**
 * Matches `AAuth <token68>` in an `Authorization` header.
 *
 * The scheme name is case-insensitive per RFC 7235 §2.1. The token68
 * production (RFC 9110 §11.2) is the alphanumeric set plus `-._~+/`
 * with optional trailing `=` padding — notably no whitespace and no
 * control characters, which is what §AAuth-Access requires recipients
 * to reject. Anchoring at both ends means a value with embedded
 * whitespace fails to match rather than being silently truncated at
 * the space.
 */
const AAUTH_CREDENTIAL_PATTERN = /^AAuth\s+([A-Za-z0-9\-._~+/]+=*)$/i;

/** The covered component that must be present for a session token to count. */
const AUTHORIZATION_COMPONENT = "authorization";

/**
 * Why an `Authorization: AAuth` credential was refused.
 *
 * `unsigned` is the interesting one: the credential is well-formed but
 * the signature did not cover the `authorization` header, so the token
 * is unbound and replayable. Treat it as an attack signal rather than
 * a client bug.
 */
export type SessionTokenRejection = "malformed" | "multiple" | "unsigned";

export type SessionTokenResult =
  /** No `Authorization` header, or one belonging to another scheme. */
  | { present: false }
  /** A usable, signature-bound session token. */
  | { present: true; token: string }
  /** An AAuth credential was offered but cannot be honored. */
  | { present: true; rejected: SessionTokenRejection };

/**
 * Extract and validate the session token from a request's
 * `Authorization` header.
 *
 * `coveredComponents` is the list from the verified
 * `Signature-Input` — pass the components the signature actually
 * covered, not the ones you hope it did.
 *
 * Returns `{ present: false }` when there is no AAuth credential to
 * consider, which includes an `Authorization` header for some other
 * scheme. AAuth's own credentials travel in `Signature-Key`, so a
 * request with `Authorization: Bearer ...` is an ordinary AAuth
 * request that happens to carry an unrelated header, not an error.
 */
export function parseSessionToken(
  headers: Headers,
  coveredComponents: readonly string[],
): SessionTokenResult {
  // `Headers.get` joins repeated fields with ", ". §AAuth-Access
  // requires rejecting more than one credential, and a joined value is
  // how two `Authorization` headers arrive here.
  const raw = headers.get("authorization");
  if (raw === null) return { present: false };

  const value = raw.trim();
  if (!/^AAuth(?:\s|$)/i.test(value)) return { present: false };

  // Two credentials joined by the Headers API, or a comma-separated
  // list. Either way more than one was offered.
  if (value.includes(",")) return { present: true, rejected: "multiple" };

  const match = AAUTH_CREDENTIAL_PATTERN.exec(value);
  if (!match?.[1]) {
    // Covers the bare `AAuth` with no credential, an empty value, and
    // anything containing whitespace or control characters.
    return { present: true, rejected: "malformed" };
  }

  // The binding check. Component identifiers are lowercase in the
  // signature base, but compare case-insensitively so a signer that
  // emitted a differently-cased identifier is not silently treated as
  // having sent an unbound token.
  const covered = coveredComponents.some(
    (component) => component.toLowerCase() === AUTHORIZATION_COMPONENT,
  );
  if (!covered) return { present: true, rejected: "unsigned" };

  return { present: true, token: match[1] };
}

/**
 * Validate a session token a resource is about to emit in an
 * `AAuth-Access` header.
 *
 * The same token68 rules apply in the response direction, and getting
 * this wrong is easy: an internal credential being wrapped — an OAuth
 * access token, a signed cookie value — may legitimately contain
 * characters token68 does not permit. Checking here turns that into an
 * error at the resource rather than a token the agent cannot parse.
 */
export function isValidSessionToken(token: string): boolean {
  return AAUTH_CREDENTIAL_PATTERN.test(`AAuth ${token}`);
}
