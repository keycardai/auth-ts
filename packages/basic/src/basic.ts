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
 * `UnauthorizedError` for malformed credentials, and let verify signal
 * rejection with `null`/`undefined` or by throwing.
 */

import { UnauthorizedError } from "@keycardai/auth-core";
import type { Scheme, SchemeResult, Verified, VerifyContext } from "@keycardai/auth-core";
import { challengeResponse } from "@keycardai/http-auth";
import type { Challenge } from "@keycardai/http-auth";

/**
 * Matches the `Authorization` header value for the Basic scheme.
 * Case-insensitive per RFC 7235 §2.1.
 */
const BASIC_PATTERN = /^Basic(?:\s+(.*))?$/i;

/**
 * User-supplied verify callback for Basic. Given the decoded username
 * and password, resolve to a subject or return `null`/`undefined` if
 * the credentials are invalid.
 *
 * Same return-shape contract as {@link BearerVerify}: raw subject, rich
 * `{ subject, context }`, or `null`/`undefined` for rejection. Thrown
 * errors propagate to the middleware — an `UnauthorizedError` is
 * treated as an intentional auth failure; anything else is unexpected
 * (e.g. the credential store is down) and hits `onError`.
 */
export type BasicVerify<TSubject, TContext = void> = (
  username: string,
  password: string,
  ctx: VerifyContext,
) => Promise<Verified<TSubject, TContext>>;

/**
 * Options for constructing a Basic scheme instance.
 *
 * @property realm - Optional realm string emitted as `realm="..."` in
 *   the challenge. Some clients display this to the user when
 *   prompting for credentials.
 * @property charset - RFC 7617 defines the `charset="UTF-8"` parameter
 *   as a hint that credentials are UTF-8 encoded. Our decoder always
 *   uses UTF-8; set this to `"UTF-8"` to advertise that in the challenge.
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
 *     return user && await bcrypt.compare(password, user.hash) ? user : null
 *   },
 * })
 * ```
 */
export function basic<TSubject, TContext = void>(
  options: BasicOptions<TSubject, TContext>,
): Scheme<TSubject, TContext> {
  const baseParams: Record<string, string> = {};
  if (options.realm) baseParams.realm = options.realm;
  if (options.charset) baseParams.charset = options.charset;

  // Basic's challenge is the same for every 401 (RFC 7617 defines no
  // scheme-specific error codes), so we build one Response at factory
  // time and reuse it. Note: Response bodies are single-use streams,
  // but this one has a null body so re-emission from the middleware
  // is safe.
  const defaultChallenge: Challenge = {
    scheme: "Basic",
    ...(Object.keys(baseParams).length > 0 ? { params: baseParams } : {}),
  };
  const default401 = challengeResponse([defaultChallenge]);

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
        throw new UnauthorizedError();
      }

      const decoded = safeDecodeUtf8Base64(encoded);
      if (decoded === null) {
        throw new UnauthorizedError();
      }

      // Split on the first colon; per RFC 7617 the username cannot
      // contain a colon but the password may. `indexOf(':') === -1`
      // means the base64 payload didn't carry the mandatory separator.
      const separatorIdx = decoded.indexOf(":");
      if (separatorIdx === -1) {
        throw new UnauthorizedError();
      }

      const username = decoded.slice(0, separatorIdx);
      const password = decoded.slice(separatorIdx + 1);

      const verified = await options.verify(username, password, { req });
      if (verified == null) {
        throw new UnauthorizedError();
      }

      return toSuccess<TSubject, TContext>(verified);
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
      if (!err || err.status === 401) return default401;
      return undefined;
    },
  };
}

/**
 * Decodes a base64-encoded UTF-8 string in a fetch-native way.
 * Returns `null` on malformed input (invalid base64 alphabet, bad
 * UTF-8 sequences, etc.) so the caller can translate to
 * `invalid-credentials` without dealing with exceptions.
 */
function safeDecodeUtf8Base64(encoded: string): string | null {
  try {
    const binary = atob(encoded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Normalizes the `Verified` union returned by a user's verify callback
 * into a `SchemeResult` (`{ subject, context? }`). Mirrors the helper
 * in Bearer.
 */
function toSuccess<TSubject, TContext>(
  verified: TSubject | { subject: TSubject; context?: TContext },
): SchemeResult<TSubject, TContext> {
  if (isRichVerified<TSubject, TContext>(verified)) {
    return verified.context === undefined
      ? { subject: verified.subject }
      : { subject: verified.subject, context: verified.context };
  }
  return { subject: verified };
}

function isRichVerified<TSubject, TContext>(
  v: TSubject | { subject: TSubject; context?: TContext },
): v is { subject: TSubject; context?: TContext } {
  return typeof v === "object" && v !== null && "subject" in v;
}
