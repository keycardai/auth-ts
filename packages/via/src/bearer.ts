/**
 * The `bearer` via scheme: RFC 9068 OAuth 2.0 access tokens, verified
 * with `@keycardai/oauth`'s JWKS-backed `JWTVerifier` (discovery and
 * JWKS both cached in-process) and mapped onto via's {@link Entity} /
 * {@link AuthContext} pair.
 */

import { UnauthorizedError } from '@keycardai/auth-core'
import type { Scheme } from '@keycardai/auth-core'
import { bearer } from '@keycardai/auth-http-bearer'
import { InvalidTokenError } from '@keycardai/oauth/errors'
import type { JWTClaims } from '@keycardai/oauth/jwt/signer'
import { JWTVerifier } from '@keycardai/oauth/jwt/verifier'
import { JWKSOAuthKeyring } from '@keycardai/oauth/keyring'
import { clientEntity, userEntity } from './entity.js'
import type { AuthContext, Entity } from './entity.js'

/**
 * Constructs the Bearer scheme with a JWKS-backed verify.
 *
 * The keyring and verifier are constructed once per factory call and
 * closed over by the returned scheme, so all requests share the
 * `JWKSOAuthKeyring`'s discovery + key caches.
 *
 * Verification maps to the Bearer verify contract as follows:
 * - Success → `{ subject: Entity, context: AuthContext }` produced
 *   by {@link toEntity} + {@link toAuthContext} from the verified
 *   claims payload.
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
        // functions below avoid fallbacks for states that cannot
        // occur.
        claims = (await verifier.verify(token)) as VerifiedAccessClaims
      } catch (err) {
        if (err instanceof InvalidTokenError) {
          throw new UnauthorizedError(err.message, { code: 'invalid_token' })
        }
        throw err
      }
      return {
        subject: toEntity(claims),
        context: toAuthContext(claims, token),
      }
    },
  })
}

/**
 * `JWTClaims` after `JWTVerifier.verify` has enforced RFC 9068 §2.2:
 * the claims the type marks optional but the verifier requires.
 */
type VerifiedAccessClaims = JWTClaims & {
  iss: string
  sub: string
  aud: string | string[]
  exp: number
  client_id: string
}

/**
 * Derive an {@link Entity} from an OAuth 2.0 access token's JWT
 * claims. RFC 9068 §2.1: when `sub === client_id`, the token was
 * issued to a client acting on its own behalf (client-credentials).
 * Otherwise `sub` identifies a delegated user.
 */
function toEntity(claims: VerifiedAccessClaims): Entity {
  return claims.sub === claims.client_id
    ? clientEntity(claims.iss, claims.client_id)
    : userEntity(claims.iss, claims.sub)
}

/**
 * Derive an {@link AuthContext} from an OAuth 2.0 access token's JWT
 * claims. Normalizes `scope` / `exp` into idiomatic JS shapes
 * (space-split array, `Date`); carries the presented token on
 * `token`; stashes the raw claims on `raw` for callers who need
 * scheme-specific access. The token's `aud` is deliberately not
 * surfaced: the scheme already enforced it, so downstream it is
 * post-decision metadata, reachable via `raw` by the rare consumer.
 */
function toAuthContext(claims: VerifiedAccessClaims, token: string): AuthContext {
  const rawScope = typeof claims.scope === 'string' ? claims.scope : ''

  return {
    issuer: claims.iss,
    client: clientEntity(claims.iss, claims.client_id),
    scope: rawScope.split(' ').filter(Boolean),
    expiresAt: new Date(claims.exp * 1000),
    token,
    raw: claims,
  }
}
