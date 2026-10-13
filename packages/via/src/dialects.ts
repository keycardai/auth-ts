/**
 * Access-token claims → {@link Entity} / {@link AuthContext}, with
 * dialect detection.
 *
 * The conventional reading of an OAuth 2.0 access token is RFC 9068
 * §2.1: `sub === client_id` marks a client acting on its own behalf,
 * anything else is a delegated user. Real issuers speak dialects that
 * the convention misreads — a Keycard token for an application
 * carries `sub: urn:fetch` with a distinct `client_id`, which the
 * convention would call a user. A dialect is a recognizer for one
 * such claims family plus its subject rule; {@link toEntity} runs the
 * chain and falls back to the convention when no dialect recognizes
 * the claims.
 *
 * This module is presentation-agnostic on purpose: the same claims
 * arrive as a Bearer token today and would arrive via DPoP or any
 * other JWT-presenting scheme tomorrow, so dialects live beneath the
 * scheme modules (`./bearer.ts` and friends call in here after
 * verification) rather than inside one of them.
 */

import type { JWTClaims } from '@keycardai/oauth/jwt/signer'
import { clientEntity, issSubEntity, userEntity } from './entity.js'
import type { AuthContext, Entity } from './entity.js'

/**
 * `JWTClaims` after `JWTVerifier.verify` has enforced RFC 9068 §2.2:
 * the claims the type marks optional but the verifier requires.
 */
export type VerifiedAccessClaims = JWTClaims & {
  iss: string
  sub: string
  aud: string | string[]
  exp: number
  client_id: string
}

/**
 * One claims dialect: recognizes a family of access-token claims and
 * derives the subject they denote.
 */
type ClaimsDialect = {
  name: string
  /**
   * The subject these claims denote, or `undefined` when the claims
   * are not in this dialect — including a recognized family whose
   * discriminating value is unknown, which falls through to the
   * convention rather than being guessed at.
   */
  subject(claims: VerifiedAccessClaims): Entity | undefined
}

/**
 * The Keycard dialect, detected by the `keycard_app_id` claim.
 *
 * `sub_profile` says what kind of principal `sub` names:
 * - `'app'` — the application itself; an agent named by `sub` within
 *   the issuer's namespace. This is the case the convention misreads:
 *   the token's `client_id` is the OAuth client registration the app
 *   presented through, so `sub !== client_id` even though no user is
 *   anywhere in the picture.
 * - `'user'` — a person; same reading the convention would reach,
 *   stated explicitly.
 *
 * Unknown `sub_profile` values fall through to the convention: a
 * future profile this code has not learned should degrade to the
 * standard reading, not to a guess about Keycard's intent.
 */
const keycard: ClaimsDialect = {
  name: 'keycard',
  subject(claims) {
    if (typeof claims.keycard_app_id !== 'string') return undefined
    switch (claims.sub_profile) {
      case 'app':
        return issSubEntity('agent', claims.iss, claims.sub)
      case 'user':
        return userEntity(claims.iss, claims.sub)
      default:
        return undefined
    }
  },
}

/**
 * Dialects in detection order. First recognizer wins; the RFC 9068
 * convention in {@link toEntity} is the unconditional floor, so a
 * dialect only ever needs to express where it *differs* from the
 * standard reading.
 */
const DIALECTS: readonly ClaimsDialect[] = [keycard]

/**
 * Derive an {@link Entity} from an access token's verified JWT
 * claims: the first dialect that recognizes the claims decides,
 * otherwise RFC 9068 §2.1 — when `sub === client_id`, the token was
 * issued to a client acting on its own behalf (client-credentials);
 * otherwise `sub` identifies a delegated user.
 */
export function toEntity(claims: VerifiedAccessClaims): Entity {
  for (const dialect of DIALECTS) {
    const subject = dialect.subject(claims)
    if (subject !== undefined) return subject
  }
  return claims.sub === claims.client_id
    ? clientEntity(claims.iss, claims.client_id)
    : userEntity(claims.iss, claims.sub)
}

/**
 * Derive an {@link AuthContext} from an access token's verified JWT
 * claims. Normalizes `scope` / `exp` into idiomatic JS shapes
 * (space-split array, `Date`); carries the presented token on
 * `token`; stashes the raw claims on `raw` for callers who need
 * scheme-specific access. The token's `aud` is deliberately not
 * surfaced: the scheme already enforced it, so downstream it is
 * post-decision metadata, reachable via `raw` by the rare consumer.
 *
 * `client` is always the `client_id` entity, dialect or no dialect:
 * whatever `sub` turns out to name, the OAuth client registration it
 * presented through is the same fact.
 */
export function toAuthContext(
  claims: VerifiedAccessClaims,
  token: string,
): AuthContext {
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
