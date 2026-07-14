/**
 * `via` — a factory that instantiates authentication schemes wired
 * against a single OIDC issuer.
 *
 * The intended use is the "auth via <identity provider>" shape:
 *
 * ```ts
 * const auth = createAuth<JwtClaims>()
 * export default auth.authenticate(
 *   via({
 *     issuer: 'https://accounts.google.com',
 *     audience: 'my-client-id',
 *     schemes: ['bearer'],
 *   }),
 *   async (req) => Response.json(auth.getSubject()),
 * )
 * ```
 *
 * Each scheme's `verify` callback resolves the issuer's JWKS via OIDC
 * discovery (`${issuer}/.well-known/openid-configuration` →
 * `jwks_uri`), verifies the presented token's signature against the
 * JWKS, validates the standard RFC 7519 claims (`iss`, `aud`, `exp`,
 * `nbf`), and returns `{ subject, context }` where `context` is the
 * full claims payload. Discovery + JWKS both cached in-process by
 * `JWKSOAuthKeyring` — no per-request round trip once the keys are
 * warm.
 *
 * Verification currently targets RFC 9068 OAuth 2.0 access tokens:
 * the token must carry `iss`, `sub`, `aud`, `exp`, `iat`, and
 * `client_id`, and the JWT header must carry `kid`. Signatures are
 * verified with RS256. This matches what Keycard-issued tokens
 * present; ID tokens from providers that don't emit `client_id`
 * (e.g. Google's OIDC ID tokens) will fail verification.
 */

import { UnauthorizedError } from '@keycardai/auth-core'
import type { Scheme } from '@keycardai/auth-core'
import { bearer } from '@keycardai/auth-http-bearer'
import { InvalidTokenError } from '@keycardai/oauth/errors'
import { JWTVerifier } from '@keycardai/oauth/jwt/verifier'
import { JWKSOAuthKeyring } from '@keycardai/oauth/keyring'

/**
 * The standard RFC 7519 §4.1 registered JWT claims, plus an escape
 * hatch (`[claim: string]: unknown`) for private/custom claims the
 * issuer emits (`email`, `name`, application-specific fields).
 *
 * The `iss`, `aud`, `exp`, `nbf` values are what the OIDC verifier
 * checks against the issuer / audience config. Everything else rides
 * along and is available downstream via `auth.getContext()`.
 */
export type JwtClaims = {
  iss?: string
  sub?: string
  aud?: string | readonly string[]
  exp?: number
  nbf?: number
  iat?: number
  jti?: string
  [claim: string]: unknown
}

/**
 * The set of schemes `via` knows how to instantiate. Currently just
 * `'bearer'` — a redirect-based scheme for OIDC authorization-code
 * would be a natural future addition (`'oidc'` or similar).
 */
export type ViaScheme = 'bearer'

/**
 * Options for the `via` factory.
 *
 * @property issuer - The OIDC issuer URL. The factory resolves the
 *   JWKS endpoint via OIDC discovery
 *   (`${issuer}/.well-known/openid-configuration` → `jwks_uri`).
 *   Must not be a `jwks_uri` directly — for non-OIDC issuers, use
 *   `bearer` from `@keycardai/auth-http-bearer` and wire your own
 *   verify.
 * @property audience - Expected `aud` claim value; tokens whose
 *   audience doesn't match are rejected. Typically your OIDC
 *   `client_id` (for ID tokens) or the resource server identifier
 *   (for access tokens).
 * @property schemes - Which schemes to instantiate. Order is
 *   preserved in the returned array — matters when the middleware
 *   iterates and when the aggregated `WWW-Authenticate` header is
 *   composed on failure.
 */
export type ViaOptions = {
  issuer: string
  audience?: string
  schemes: readonly ViaScheme[]
}

/**
 * Instantiates a bundle of authentication schemes wired against a
 * single OIDC issuer.
 *
 * The return is a spread-ready `readonly Scheme<...>[]` — pass it
 * straight into `auth.authenticate(...)`:
 *
 * ```ts
 * auth.authenticate(
 *   via({ issuer: '...', audience: '...', schemes: ['bearer'] }),
 *   handler,
 * )
 * ```
 *
 * The default `TSubject` is `JwtClaims` — the resolved subject IS
 * the claims payload. Callers that want a narrower subject shape
 * can supply an explicit type parameter and (eventually — TBD) a
 * claims mapper option.
 */
export function via<TSubject = JwtClaims>(
  options: ViaOptions,
): readonly Scheme<TSubject, JwtClaims>[] {
  return options.schemes.map((s): Scheme<TSubject, JwtClaims> => {
    switch (s) {
      case 'bearer':
        return buildBearer<TSubject>(options)
      default:
        s satisfies never
        throw new Error(`@keycardai/auth-via: unknown scheme '${String(s)}'`)
    }
  })
}

/**
 * Constructs the Bearer scheme with a JWKS-backed verify.
 *
 * The keyring and verifier are constructed once per factory call and
 * closed over by the returned scheme, so all requests share the
 * `JWKSOAuthKeyring`'s discovery + key caches.
 *
 * Verification maps to the Bearer verify contract as follows:
 * - Success → `{ subject: claims, context: claims }`. The claims
 *   payload doubles as both subject and context; a claims-mapper
 *   option is TBD for callers who want a narrower `TSubject`.
 * - `InvalidTokenError` (bad signature, wrong issuer, expired,
 *   audience mismatch, malformed JWT, etc.) → throw
 *   `UnauthorizedError` with the OAuth 6750 §3.1 `invalid_token`
 *   code. The specific reason surfaces to the client as
 *   `error_description=` on the `WWW-Authenticate` challenge.
 * - Anything else (JWKS discovery failure, network timeout,
 *   underlying keyring exception) — let it propagate. The core
 *   middleware treats these as unexpected (fail-forward via
 *   `onError`), so a downed IdP doesn't get papered over as an
 *   authentication failure.
 */
function buildBearer<TSubject>(
  options: ViaOptions,
): Scheme<TSubject, JwtClaims> {
  const keyring = new JWKSOAuthKeyring()
  const verifier = new JWTVerifier(keyring, {
    issuers: options.issuer,
    ...(options.audience !== undefined ? { audiences: options.audience } : {}),
  })

  return bearer<TSubject, JwtClaims>({
    verify: async (token) => {
      let claims
      try {
        claims = await verifier.verify(token)
      } catch (err) {
        if (err instanceof InvalidTokenError) {
          throw new UnauthorizedError(err.message, { code: 'invalid_token' })
        }
        throw err
      }
      // Cast: without a claims-mapper the resolved TSubject can only
      // safely be JwtClaims. Callers who narrow via the type
      // parameter today are responsible for the shape mismatch until
      // the mapper lands.
      return {
        subject: claims as unknown as TSubject,
        context: claims,
      }
    },
  })
}
