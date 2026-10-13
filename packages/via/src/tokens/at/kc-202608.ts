/**
 * The Keycard access-token dialect, `vnd.kc.at-202608` — vendor-tree
 * naming for Keycard's access-token claims as of the 2026-08
 * revision. The file is named by the shorthand: the vendor tree and
 * `at` are implied by living in `tokens/at/`.
 */

import { clientEntity, userEntity } from '../../entity.js'
import type { Dialect } from './dialect.js'
import { standard } from './standard.js'

/**
 * Keycard's access-token claims, detected by the `keycard_app_id`
 * claim.
 *
 * `sub_profile` says what kind of principal the token names:
 * - `'app'` — the application acting on its own behalf; the subject
 *   is the `client_id` entity, exactly as in the standard
 *   client-credentials reading. This is the case the standard rule
 *   misses on its own: the token's `sub` carries a Keycard-internal
 *   app identifier with no standard representation, so
 *   `sub !== client_id` even though no user is anywhere in the
 *   picture — the profile claim, not the `sub`/`client_id`
 *   comparison, is what says "self-acting" here.
 * - `'user'` — a person named by `sub`; same reading the standard
 *   would reach, stated explicitly.
 * - anything else — a profile this code has not learned, delegated to
 *   the standard reading rather than guessed at. The token is still
 *   Keycard's; we just don't know this profile yet.
 *
 * The client and context derivations are the standard ones, by
 * reference: this dialect has nothing to say about the client,
 * scope, or expiry — for an `'app'` token the client therefore
 * equals the subject, the client-credentials equality.
 */
export const keycard202608: Dialect = {
  name: 'vnd.kc.at-202608',
  detect: (claims) => typeof claims.keycard_app_id === 'string',
  toSubject(claims) {
    switch (claims.sub_profile) {
      case 'app':
        return clientEntity(claims.iss, claims.client_id)
      case 'user':
        return userEntity(claims.iss, claims.sub)
      default:
        return standard.toSubject(claims)
    }
  },
  toClient: standard.toClient,
  toAuthContext: standard.toAuthContext,
}
