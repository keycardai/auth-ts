/**
 * The Basic HTTP authentication scheme (RFC 7617).
 *
 * Basic is the oldest of the standard HTTP auth schemes: the client
 * sends `Authorization: Basic <base64(username:password)>`, and the
 * server decodes and verifies the credentials. It's useful for local
 * development, internal tooling, and legacy integrations. In production,
 * prefer Bearer (RFC 6750) over the network — Basic sends the password
 * on every request and clients typically cache it aggressively.
 *
 * Failure paths mirror Bearer's: return `undefined` for the fast-path
 * "no credentials attempted" (missing header, wrong scheme), throw
 * `BadRequestError` for syntactically malformed credentials, and let
 * verify signal rejection — `UnauthorizedError` — with
 * `null`/`undefined` or by throwing.
 */

import { BadRequestError, UnauthorizedError } from "@keycardai/auth-core";
import type { Scheme, Verified } from "@keycardai/auth-core";

/**
 * Matches the `Authorization` header value for the Basic scheme.
 * Case-insensitive per RFC 7235 §2.1.
 */
const BASIC_PATTERN = /^Basic(?:\s+(.*))?$/i;

/**
 * Wraps `value` in double quotes with `\` and `"` escaped — RFC 7235's
 * `quoted-string` production. Basic owns its one line of wire syntax
 * (`Basic realm=<quoted>[, charset=<quoted>]`, RFC 7617 §2) rather
 * than depending on a general challenge serializer; the realm is the
 * one param whose value needs the quoting rules.
 */
function quoteParam(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Valid field content per RFC 9110's field-value grammar as the Fetch
 * `Headers` class enforces it: HTAB and visible/obs-text bytes, no other control
 * characters, nothing beyond 0xFF. Quoting handles `"` and `\`, but
 * no escape exists for a newline or a non-Latin-1 code point — such a
 * value would make every challenge Response throw, turning each 401
 * into a 500 at request time. Validated at construction instead, so a
 * bad realm fails at startup where the misconfiguration is.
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
 * User-supplied verify callback for Basic. Given the decoded username
 * and password, resolve to a subject or return `null`/`undefined` if
 * the credentials are invalid.
 *
 * Always the `{ subject, context? }` wrapper — core's `Verified`
 * contract — or `null`/`undefined` for rejection; never the bare
 * subject. Thrown errors propagate to the middleware — an `UnauthorizedError` is
 * treated as an intentional auth failure; anything else is unexpected
 * (e.g. the credential store is down) and propagates to the
 * deployment's error boundary.
 */
export type BasicVerify<TSubject, TContext = void> = (
  username: string,
  password: string,
) => Promise<Verified<TSubject, TContext>>;

/**
 * Options for constructing a Basic scheme instance.
 *
 * @property realm - Optional realm string emitted as `realm="..."` in
 *   the challenge. Some clients display this to the user when
 *   prompting for credentials.
 * @property charset - RFC 7617 §2.1's opt-in to UTF-8 credentials,
 *   advertised in the challenge and honored by the decoder: set, bytes
 *   are decoded as UTF-8 (falling back to Latin-1 for sequences that
 *   are not — a credential for `verify` to reject, not a malformed
 *   request); unset, bytes are read as Latin-1, the historical
 *   default. ASCII is identical under both. Deployments expecting
 *   non-ASCII credentials should set this: modern browsers send UTF-8
 *   unconditionally, and declaring it keeps the advertisement and the
 *   decode in agreement.
 * @property verify - The credential resolver. See {@link BasicVerify}.
 */
export type BasicOptions<TSubject, TContext = void> = {
  realm?: string;
  charset?: "UTF-8";
  verify: BasicVerify<TSubject, TContext>;
};

/**
 * Constructs a Basic authentication scheme instance.
 *
 * @example
 * ```ts
 * import { createAuth } from '@keycardai/auth-core'
 * import { basic } from '@keycardai/auth-http-basic'
 *
 * const auth = createAuth<User>()
 * const scheme = basic({
 *   realm: 'admin',
 *   charset: 'UTF-8',
 *   verify: async (username, password) => {
 *     const user = await db.userByName(username)
 *     return user && await bcrypt.compare(password, user.hash) ? { subject: user } : null
 *   },
 * })
 * ```
 */
export function basic<TSubject, TContext = void>(
  options: BasicOptions<TSubject, TContext>,
): Scheme<TSubject, TContext> {
  const params: Record<string, string> = {};
  if (options.realm) {
    assertValidFieldValue("realm", options.realm);
    params.realm = options.realm;
  }
  if (options.charset) params.charset = options.charset;

  // Basic's challenge is the same for every 401 (RFC 7617 defines no
  // scheme-specific error codes): realm, optional charset, nothing
  // else. The header value is a pure function of the options, rendered
  // once here; the Response is constructed fresh per challenge —
  // Responses are single-use objects, and schemes should not share
  // instances across requests.
  const authParams = Object.entries(params)
    .map(([key, value]) => `${key}=${quoteParam(value)}`)
    .join(", ");
  const challenge = authParams.length > 0 ? `Basic ${authParams}` : "Basic";

  return {
    async authenticate(req) {
      const header = req.headers.get("authorization");
      const match = header ? BASIC_PATTERN.exec(header) : null;

      // No Authorization header, or a different scheme's header — fast
      // path for the unauthenticated majority. Middleware synthesizes
      // the equivalent no-credentials error and calls challenge() below.
      if (!match) {
        return undefined;
      }

      const encoded = (match[1] ?? "").trim();
      if (encoded.length === 0) {
        throw new BadRequestError("Missing credentials");
      }

      const decoded = decodeCredentials(encoded, options.charset === "UTF-8");
      if (decoded === null) {
        throw new BadRequestError("Malformed credentials");
      }

      // Split on the first colon; per RFC 7617 the username cannot
      // contain a colon but the password may. `indexOf(':') === -1`
      // means the base64 payload didn't carry the mandatory separator.
      const idx = decoded.indexOf(":");
      if (idx === -1) {
        throw new BadRequestError("Malformed credentials");
      }

      const username = decoded.slice(0, idx);
      const password = decoded.slice(idx + 1);

      const verified = await options.verify(username, password);
      if (verified == null) {
        throw new UnauthorizedError("Invalid credentials");
      }

      return verified;
    },

    /**
     * Emits the Basic challenge for 401 responses (or the "no
     * credentials attempted" fast-path, when the middleware calls
     * with `err === undefined`). RFC 7617 doesn't define scheme-
     * specific error codes (unlike Bearer's `invalid_token` /
     * `insufficient_scope`), so we emit the same plain challenge
     * regardless of failure cause — realm, optional charset, and
     * nothing else.
     *
     * Returns `undefined` for non-401 AuthError statuses (e.g. a
     * downstream handler throws `ForbiddenError`): RFC 7235 doesn't
     * require `WWW-Authenticate` on 403 and Basic has nothing
     * meaningful to add there.
     */
    challenge(err) {
      // Abstain from statuses Basic has no vocabulary for; `undefined`
      // is "no credentials attempted," which gets the challenge.
      if (err && err.status !== 401) return undefined;
      return new Response(null, {
        status: 401,
        headers: { "WWW-Authenticate": challenge },
      });
    },
  };
}

/**
 * Decodes base64-encoded credentials in a fetch-native way. Returns
 * `null` only for invalid base64 — the one malformation this layer can
 * judge. The byte encoding is RFC 7617's open question, and the server
 * answers it on the wire rather than by sniffing: Latin-1 — the
 * historical default, which every byte sequence satisfies; atob's
 * binary string IS the Latin-1 reading — unless the deployment opted
 * into UTF-8 via `charset`, in which case strict UTF-8 is tried and
 * non-UTF-8 sequences still fall back to Latin-1. Either way a
 * decodable payload is a credential, not a malformed request; whether
 * it matches is `verify`'s question.
 */
function decodeCredentials(encoded: string, utf8: boolean): string | null {
  let binary: string;
  try {
    binary = atob(encoded);
  } catch {
    return null;
  }
  if (!utf8) return binary;
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return binary;
  }
}
