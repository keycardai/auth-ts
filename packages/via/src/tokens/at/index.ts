/**
 * Access-token ("at") claims → `Entity` / `AuthContext`, with dialect
 * detection. One file per dialect, named for the token format it
 * reads: `standard.ts` is the spec-conventional reading, and vendor
 * files (`kc-202606.ts`, shorthand for `vnd.kc.at-202606` — the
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

import type { Dialect, VerifiedAccessClaims } from './dialect.js'
import { standard } from './standard.js'
import { keycard202606 } from './kc-202606.js'

export type { Dialect, VerifiedAccessClaims } from './dialect.js'

/**
 * Dialects in detection order, most specific first. The standard
 * dialect detects unconditionally, so it is the floor and the find is
 * total — a dialect earlier in the list only ever needs to express
 * where it *differs* from the standard reading.
 */
const DIALECTS: readonly Dialect[] = [keycard202606, standard]

/**
 * Detect which dialect `claims` are in. Total: the standard dialect
 * recognizes everything, so the caller always gets an answer and
 * derives both the subject and the context from it.
 */
export function dialectOf(claims: VerifiedAccessClaims): Dialect {
  // The non-null assertion is the list's invariant: `standard`
  // detects unconditionally and is always present as the last entry.
  return DIALECTS.find((dialect) => dialect.detect(claims))!
}
