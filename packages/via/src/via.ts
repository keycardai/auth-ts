/**
 * `via` — a factory that instantiates authentication schemes wired
 * against an identity provider.
 *
 * The intended use is the "auth via <identity provider>" shape:
 *
 * ```ts
 * const auth = createAuth<Entity, AuthContext>()
 * export default auth.authenticate(
 *   via({
 *     issuer: 'https://accounts.google.com',
 *     audience: 'my-client-id',
 *     schemes: ['bearer'],
 *   }),
 *   async (req) => Response.json(auth.getSubject()),
 * )
 * ```
 *
 * The types this factory exposes — {@link Entity} and
 * {@link AuthContext} — are transport-agnostic. `Entity` describes
 * WHO is authenticated (a user or an application); `AuthContext`
 * describes what the authentication itself carries (scope, issuer,
 * expiration). Neither type leaks that the current implementation
 * happens to verify JWTs. `AuthContext.raw` is an `unknown` escape
 * hatch for callers who know their via is JWT-backed and want to
 * reach scheme-specific data (import `JWTClaims` from
 * `@keycardai/oauth/jwt/signer` to type the cast).
 *
 * Today's bearer implementation targets RFC 9068 OAuth 2.0 access
 * tokens verified with `@keycardai/oauth`'s JWKS-backed
 * `JWTVerifier` (discovery + JWKS both cached in-process). Future
 * `via` implementations (session-backed, opaque token introspection,
 * SAML) would produce the same `Entity` / `AuthContext` shapes with
 * different underlying transports.
 */

import { UnauthorizedError } from '@keycardai/auth-core'
import type { Scheme } from '@keycardai/auth-core'
import { bearer } from '@keycardai/auth-http-bearer'
import { InvalidTokenError } from '@keycardai/oauth/errors'
import type { JWTClaims } from '@keycardai/oauth/jwt/signer'
import { JWTVerifier } from '@keycardai/oauth/jwt/verifier'
import { JWKSOAuthKeyring } from '@keycardai/oauth/keyring'

/**
 * The type of authenticated principal.
 *
 * - `'user'` — a human identity acting through a client (typical
 *   OAuth authorization-code / OIDC login flow).
 * - `'application'` — a client acting on its own behalf (OAuth
 *   client-credentials, service-to-service). RFC 9068 §2.1 identifies
 *   this case by `sub === client_id` on the access token.
 */
export type EntityType = 'user' | 'application'

/**
 * The authenticated principal — who this request is for.
 *
 * Deliberately minimal: just a `type` discriminator and an opaque
 * `id`. Anything scheme-specific (email, service metadata, granted
 * roles) lives on {@link AuthContext} — either on a normalized field
 * or reachable via `context.raw`.
 */
export class Entity {
  readonly type: EntityType
  readonly id: string

  constructor(type: EntityType, id: string) {
    this.type = type
    this.id = id
  }
}

/**
 * The authentication artifact — the "what does this authentication
 * carry" companion to {@link Entity}. Field names and types are
 * transport-agnostic so that non-JWT via implementations can populate
 * the same shape.
 *
 * @property scope - Granted scope tokens. Empty array if none. Named
 *   after the OAuth 2.0 `scope` parameter (RFC 6749 §3.3) but
 *   normalized to a native array of individual tokens.
 * @property clientId - The client (application) associated with this
 *   authentication, when applicable.
 * @property issuer - The identity provider that vouches for this
 *   authentication.
 * @property audience - The intended recipient(s) — the resource
 *   server(s) this authentication is valid for.
 * @property expiresAt - When this authentication expires. Absent for
 *   non-expiring authentications.
 * @property raw - Escape hatch. The underlying scheme's raw payload.
 *   For the OIDC-backed bearer via this holds the JWT claims object
 *   (`import type { JWTClaims } from '@keycardai/oauth/jwt/signer'`
 *   for typing). Typed as `unknown` because via is not committed to
 *   any single transport.
 */
export type AuthContext = {
  scope: readonly string[]
  clientId?: string
  issuer: string
  audience: string | readonly string[]
  expiresAt?: Date
  raw: unknown
}

/**
 * The set of schemes `via` knows how to instantiate. Currently just
 * `'bearer'` — a redirect-based scheme for OIDC authorization-code
 * would be a natural future addition (`'oidc'` or similar).
 */
export type ViaScheme = 'bearer'

/**
 * Options for the `via` factory.
 *
 * @property issuer - The OIDC issuer URL. The factory resolves the
 *   JWKS endpoint via OIDC discovery
 *   (`${issuer}/.well-known/openid-configuration` → `jwks_uri`).
 * @property audience - Expected `aud` claim value; tokens whose
 *   audience doesn't match are rejected. Typically your OIDC
 *   `client_id` (for ID tokens) or the resource server identifier
 *   (for access tokens).
 * @property schemes - Which schemes to instantiate. Order is
 *   preserved in the returned array — matters when the middleware
 *   iterates and when the aggregated `WWW-Authenticate` header is
 *   composed on failure.
 */
export type ViaOptions = {
  issuer: string
  audience?: string
  schemes: readonly ViaScheme[]
}

/**
 * Instantiates a bundle of authentication schemes wired against a
 * single OIDC issuer. Every returned scheme resolves credentials to
 * an {@link Entity} + {@link AuthContext} — the transport-agnostic
 * shape that lives on the ALS store.
 *
 * The return is a spread-ready `readonly Scheme[]`:
 *
 * ```ts
 * auth.authenticate(
 *   via({ issuer: '...', audience: '...', schemes: ['bearer'] }),
 *   handler,
 * )
 * ```
 */
export function via(
  options: ViaOptions,
): readonly Scheme<Entity, AuthContext>[] {
  return options.schemes.map((s): Scheme<Entity, AuthContext> => {
    switch (s) {
      case 'bearer':
        return buildBearer(options)
      default:
        s satisfies never
        throw new Error(`@keycardai/auth-via: unknown scheme '${String(s)}'`)
    }
  })
}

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
function buildBearer(options: ViaOptions): Scheme<Entity, AuthContext> {
  const keyring = new JWKSOAuthKeyring()
  const verifier = new JWTVerifier(keyring, {
    issuers: options.issuer,
    ...(options.audience !== undefined ? { audiences: options.audience } : {}),
  })

  return bearer<Entity, AuthContext>({
    verify: async (token) => {
      let claims: JWTClaims
      try {
        claims = await verifier.verify(token)
      } catch (err) {
        if (err instanceof InvalidTokenError) {
          throw new UnauthorizedError(err.message, { code: 'invalid_token' })
        }
        throw err
      }
      return {
        subject: toEntity(claims),
        context: toAuthContext(claims),
      }
    },
  })
}

/**
 * Derive an {@link Entity} from an OAuth 2.0 access token's JWT
 * claims. RFC 9068 §2.1: when `sub === client_id`, the token was
 * issued to a client acting on its own behalf (client-credentials).
 * Otherwise `sub` identifies a delegated user.
 */
function toEntity(claims: JWTClaims): Entity {
  const clientId =
    typeof claims.client_id === 'string' ? claims.client_id : undefined
  const sub = claims.sub ?? ''
  const kind: EntityType =
    clientId !== undefined && sub === clientId ? 'application' : 'user'
  return new Entity(kind, sub)
}

/**
 * Derive an {@link AuthContext} from an OAuth 2.0 access token's JWT
 * claims. Normalizes `scope` / `exp` into idiomatic JS shapes
 * (space-split array, `Date`); stashes the raw claims on `raw` for
 * callers who need scheme-specific access.
 */
function toAuthContext(claims: JWTClaims): AuthContext {
  const rawScope = typeof claims.scope === 'string' ? claims.scope : ''
  const scope = rawScope.split(' ').filter(Boolean)

  const context: AuthContext = {
    scope,
    issuer: claims.iss ?? '',
    audience: claims.aud ?? '',
    raw: claims,
  }
  if (typeof claims.client_id === 'string') {
    context.clientId = claims.client_id
  }
  if (typeof claims.exp === 'number') {
    context.expiresAt = new Date(claims.exp * 1000)
  }
  return context
}
