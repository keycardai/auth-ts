/**
 * Access-token ("at") claims → `Entity` / `AuthContext`, with dialect
 * detection. One file per dialect, named for the token format it
 * reads: `standard.ts` is the spec-conventional reading, and vendor
 * files (`kc-202608.ts`, shorthand for `vnd.kc.at-202608` — the
 * vendor tree and `at` are implied by this directory) each cover one
 * issuer family's deviation from it.
 *
 * The conventional reading of an OAuth 2.0 access token is RFC 9068
 * §2.1: `sub === client_id` marks a client acting on its own behalf,
 * anything else is a delegated user. Real issuers speak dialects that
 * the convention misreads — a Keycard token for an application
 * carries `sub: urn:fetch` with a distinct `client_id`, which the
 * convention would call a user. A `Dialect` is a recognizer for one
 * such claims family plus its derivations; {@link dialectOf} detects
 * once and returns the dialect that applies, with the standard
 * reading as the fallback — so there is exactly one kind of thing
 * here, and one of them always answers.
 *
 * This directory is presentation-agnostic on purpose: the same claims
 * arrive as a Bearer token today and would arrive via DPoP or any
 * other JWT-presenting scheme tomorrow, so dialects live beneath the
 * scheme modules (`../../bearer.ts` and friends call in here after
 * verification) rather than inside one of them.
 */

import type { AuthContext, AuthMechanism, Entity } from '../../entity.js'
import type { Dialect, VerifiedJWTClaims } from './dialect.js'
import { standard } from './standard.js'
import { keycard202608 } from './kc-202608.js'

export type { Dialect, VerifiedJWTClaims } from './dialect.js'

/**
 * Dialects in detection order, most specific first. The standard
 * dialect detects unconditionally, so it is the floor and the find is
 * total — a dialect earlier in the list only ever needs to express
 * where it *differs* from the standard reading.
 */
const DIALECTS: readonly Dialect[] = [keycard202608, standard]

/**
 * Detect which dialect `claims` are in. Total: the standard dialect
 * recognizes everything, so the caller always gets an answer.
 */
export function dialectOf(claims: VerifiedJWTClaims): Dialect {
  // The non-null assertion is the list's invariant: `standard`
  // detects unconditionally and is always present as the last entry.
  return DIALECTS.find((dialect) => dialect.detect(claims))!
}

/**
 * The directory's front door: detect the dialect once and assemble
 * the verify result from its three derivations. Assembly lives here
 * alone so that dialect methods stay independently borrowable — no
 * derivation reaches into a sibling — and so that every scheme
 * presenting these claims composes `client` the same way instead of
 * re-remembering to merge it.
 *
 * The presentation facts — the token as presented and the
 * {@link AuthMechanism} that presented it — are the caller's to
 * supply, because they are exactly what differs between schemes
 * sharing these claims: Bearer passes `('http', 'bearer')`, a future
 * DPoP scheme would pass its own pair.
 */
export function toVerified(
  claims: VerifiedJWTClaims,
  mechanism: AuthMechanism,
  token: string,
): { subject: Entity; context: AuthContext } {
  const dialect = dialectOf(claims)
  const client = dialect.toClient(claims)
  return {
    subject: dialect.toSubject(claims),
    context: {
      ...dialect.toAuthContext(claims),
      ...mechanism,
      // OAuth has no capability vocabulary, so nothing was declared.
      capabilities: new Set<string>(),
      token,
      ...(client !== undefined && { client }),
    },
  }
}
