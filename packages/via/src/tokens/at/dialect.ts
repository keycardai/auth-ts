/**
 * The dialect contract for access-token ("at") claims: what a file in
 * this directory implements, and the narrowed claims shape it
 * operates on.
 */

import type { JWTClaims } from '@keycardai/oauth/jwt/signer'
import type { AuthContext, Entity } from '../../entity.js'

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
 * One claims dialect: a recognizer for a family of access-token
 * claims, and the derivations that family calls for. A scheme detects
 * once with `dialectOf` and derives both the subject and the context
 * from the returned object.
 */
export type Dialect = {
  name: string
  /** Whether these claims are in this dialect. */
  detect(claims: VerifiedAccessClaims): boolean
  /** The subject these claims denote. */
  toEntity(claims: VerifiedAccessClaims): Entity
  /** The authentication artifact these claims carry. */
  toAuthContext(claims: VerifiedAccessClaims, token: string): AuthContext
}
