/**
 * The Keycard access-token dialect, `vnd.kc.at-202606` — vendor-tree
 * naming for Keycard's access-token claims as of the 2026-06
 * revision. The file is named by the shorthand: the vendor tree and
 * `at` are implied by living in `tokens/at/`.
 */

import { issSubEntity, userEntity } from '../../entity.js'
import type { Dialect } from './dialect.js'
import { standard } from './standard.js'

/**
 * Keycard's access-token claims, detected by the `keycard_app_id`
 * claim.
 *
 * `sub_profile` says what kind of principal `sub` names:
 * - `'app'` — the application itself; an agent named by `sub` within
 *   the issuer's namespace. This is the case the standard reading
 *   misreads: the token's `client_id` is the OAuth client
 *   registration the app presented through, so `sub !== client_id`
 *   even though no user is anywhere in the picture.
 * - `'user'` — a person; same reading the standard would reach,
 *   stated explicitly.
 * - anything else — a profile this code has not learned, delegated to
 *   the standard reading rather than guessed at. The token is still
 *   Keycard's; we just don't know this profile yet.
 *
 * The client and context derivations are the standard ones, by
 * reference: this dialect has nothing to say about the client,
 * scope, or expiry.
 */
export const keycard202606: Dialect = {
  name: 'vnd.kc.at-202606',
  detect: (claims) => typeof claims.keycard_app_id === 'string',
  toSubject(claims) {
    switch (claims.sub_profile) {
      case 'app':
        return issSubEntity('agent', claims.iss, claims.sub)
      case 'user':
        return userEntity(claims.iss, claims.sub)
      default:
        return standard.toSubject(claims)
    }
  },
  toClient: standard.toClient,
  toAuthContext: standard.toAuthContext,
}
