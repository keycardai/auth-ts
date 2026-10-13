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
export type VerifiedJWTClaims = JWTClaims & {
  iss: string
  sub: string
  aud: string | string[]
  exp: number
  client_id: string
}

/**
 * One claims dialect: a recognizer for a family of access-token
 * claims, and the derivations that family calls for — who the subject
 * is, what client it acts through, and what the authentication
 * carries.
 *
 * The derivations are deliberately independent, with assembly living
 * in `toVerified` alone: a dialect may borrow any of them from
 * another by reference (`toClient: standard.toClient`) and every
 * combination composes correctly, because no derivation reaches into
 * a sibling. The cost of that independence is that `toAuthContext`
 * yields everything *except* the entities — `client` is merged in by
 * the assembler — so schemes go through `toVerified` rather than
 * calling a dialect's methods piecemeal.
 */
export type Dialect = {
  name: string
  /** Whether these claims are in this dialect. */
  detect(claims: VerifiedJWTClaims): boolean
  /** The subject these claims denote. */
  toSubject(claims: VerifiedJWTClaims): Entity
  /**
   * The client the subject acts through, or `undefined` when the
   * claims name none.
   */
  toClient(claims: VerifiedJWTClaims): Entity | undefined
  /**
   * The authentication artifact these claims carry — every field
   * except the entities, which the assembler supplies from
   * {@link Dialect.toSubject} and {@link Dialect.toClient}.
   */
  toAuthContext(claims: VerifiedJWTClaims, token: string): AuthContext
}
