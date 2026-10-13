/**
 * The `bearer` via scheme: RFC 9068 OAuth 2.0 access tokens, verified
 * with `@keycardai/oauth`'s JWKS-backed `JWTVerifier` (discovery and
 * JWKS both cached in-process) and mapped onto via's {@link Entity} /
 * {@link AuthContext} pair.
 *
 * This module owns presentation and verification only. The mapping
 * from verified claims to `Entity` / `AuthContext` — including
 * dialect detection — lives in `./tokens/at/`, shared with any
 * future scheme that presents the same JWT claims another way (DPoP).
 */

import { UnauthorizedError } from '@keycardai/auth-core'
import type { Scheme } from '@keycardai/auth-core'
import { bearer } from '@keycardai/auth-http-bearer'
import { InvalidTokenError } from '@keycardai/oauth/errors'
import { JWTVerifier } from '@keycardai/oauth/jwt/verifier'
import { JWKSOAuthKeyring } from '@keycardai/oauth/keyring'
import { dialectOf } from './tokens/at/index.js'
import type { VerifiedAccessClaims } from './tokens/at/index.js'
import type { AuthContext, Entity } from './entity.js'

/**
 * Constructs the Bearer scheme with a JWKS-backed verify.
 *
 * The keyring and verifier are constructed once per factory call and
 * closed over by the returned scheme, so all requests share the
 * `JWKSOAuthKeyring`'s discovery + key caches.
 *
 * Verification maps to the Bearer verify contract as follows:
 * - Success → `{ subject: Entity, context: AuthContext }` derived by
 *   the dialect `dialectOf` detects from the verified claims payload.
 * - `InvalidTokenError` (bad signature, wrong issuer, expired,
 *   audience mismatch, malformed JWT, etc.) → throw
 *   `UnauthorizedError` with the RFC 6750 §3.1 `invalid_token` code.
 *   The specific reason surfaces to the client as
 *   `error_description=` on the `WWW-Authenticate` challenge.
 * - Anything else (JWKS discovery failure, network timeout,
 *   underlying keyring exception) — let it propagate. The core
 *   middleware treats these as unexpected (fail-forward via
 *   `onError`), so a downed IdP doesn't get papered over as an
 *   authentication failure.
 */
export function buildBearer(options: {
  issuer: string
  audience: string
}): Scheme<Entity, AuthContext> {
  const keyring = new JWKSOAuthKeyring()
  const verifier = new JWTVerifier(keyring, {
    issuers: options.issuer,
    audiences: options.audience,
  })

  return bearer<Entity, AuthContext>({
    verify: async (token) => {
      let claims: VerifiedAccessClaims
      try {
        // The cast is the verifier's postcondition: RFC 9068 §2.2
        // claims are required, and `verify` rejects tokens missing
        // any of them. Narrowing once here is what lets the mapping
        // functions avoid fallbacks for states that cannot occur.
        claims = (await verifier.verify(token)) as VerifiedAccessClaims
      } catch (err) {
        if (err instanceof InvalidTokenError) {
          throw new UnauthorizedError(err.message, { code: 'invalid_token' })
        }
        throw err
      }
      const dialect = dialectOf(claims)
      return {
        subject: dialect.toEntity(claims),
        context: dialect.toAuthContext(claims, token),
      }
    },
  })
}
