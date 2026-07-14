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
 * full claims payload.
 *
 * This module is currently a stub — the JWKS/JWT verification will
 * be plugged in from a separate dependency. Attempting to
 * authenticate a request through a scheme returned here throws
 * loudly so integration is caught early rather than silently 401ing.
 */

import type { Scheme } from '@keycardai/auth-core'
import { bearer } from '@keycardai/auth-http-bearer'
import { fetchAuthorizationServerMetadata } from '@keycardai/oauth/discovery'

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
 * **STUB** — the verify body is a placeholder that throws. The real
 * implementation will pull in a JWT/JWKS dependency (jose, or a
 * Keycard-side wrapper) and:
 *
 * 1. Perform OIDC discovery on `options.issuer` (cached).
 * 2. Fetch and cache the JWKS from the discovery document's
 *    `jwks_uri`.
 * 3. Verify the token's signature against the JWKS, honoring `kid`.
 * 4. Validate `iss` (matches `options.issuer`), `aud` (matches
 *    `options.audience` if set), `exp`, and `nbf`.
 * 5. Return `{ subject, context }` — subject shaped per `TSubject`,
 *    context = the full claims.
 *
 * For now, calling this scheme's `verify` throws loudly so partial
 * integrations don't silently 401 every request.
 */
function buildBearer<TSubject>(
  _options: ViaOptions,
): Scheme<TSubject, JwtClaims> {
  return bearer<TSubject, JwtClaims>({
    verify: async () => {
      const metadata = await fetchAuthorizationServerMetadata("https://www.example.com");
      console.log(metadata);

      //throw new Error(
      //  '@keycardai/auth-via: JWKS verification not yet integrated — the JWT verifier dependency is pending',
      //)
    },
  })
}
