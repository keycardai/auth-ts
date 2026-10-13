/**
 * The standard access-token dialect — what the specs say, and the
 * floor every other dialect degrades to.
 */

import { clientEntity, userEntity } from '../../entity.js'
import type { Dialect } from './dialect.js'

/**
 * The standard reading of an OAuth 2.0 access token.
 *
 * The subject rule is RFC 9068 §2.1: when `sub === client_id`, the
 * token was issued to a client acting on its own behalf
 * (client-credentials); otherwise `sub` identifies a delegated user.
 *
 * The client is always the `client_id` entity — whatever `sub` turns
 * out to name, the OAuth client registration it presented through is
 * the same fact. RFC 9068 §2.2 makes `client_id` mandatory, so the
 * standard reading never returns `undefined` here.
 *
 * The context derivation normalizes `scope` / `exp` into idiomatic JS
 * shapes (space-split array, `Date`); carries the presented token on
 * `token`; stashes the raw claims on `raw` for callers who need
 * scheme-specific access. The token's `aud` is deliberately not
 * surfaced: the scheme already enforced it, so downstream it is
 * post-decision metadata, reachable via `raw` by the rare consumer.
 *
 * Detects unconditionally: this dialect is the registry's last entry,
 * which is what makes `dialectOf` total.
 */
export const standard: Dialect = {
  name: 'standard',
  detect: () => true,
  toSubject(claims) {
    return claims.sub === claims.client_id
      ? clientEntity(claims.iss, claims.client_id)
      : userEntity(claims.iss, claims.sub)
  },
  toClient(claims) {
    return clientEntity(claims.iss, claims.client_id)
  },
  toAuthContext(claims, token) {
    const rawScope = typeof claims.scope === 'string' ? claims.scope : ''

    return {
      issuer: claims.iss,
      scope: rawScope.split(' ').filter(Boolean),
      expiresAt: new Date(claims.exp * 1000),
      token,
      raw: claims,
    }
  },
}
