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
 *     schemes: { bearer: true },
 *   }),
 *   async (req) => Response.json(auth.subject()),
 * )
 * ```
 *
 * The types this factory exposes — {@link Entity} and
 * {@link AuthContext} — are transport-agnostic. `Entity` describes
 * WHO is authenticated (a user, or an agent acting on its own
 * behalf — a service, application, or autonomous agent);
 * `AuthContext` describes what the authentication itself carries
 * (scope, issuer, expiration). Neither type leaks which wire protocol
 * produced it. `AuthContext.raw` is an `unknown` escape hatch for
 * callers who want to reach scheme-specific data — JWT claims for
 * bearer, the verified {@link AAuthCredential} for AAuth.
 *
 * Two schemes ship today:
 *
 * - `bearer` — RFC 9068 OAuth 2.0 access tokens verified with
 *   `@keycardai/oauth`'s JWKS-backed `JWTVerifier` (discovery + JWKS
 *   both cached in-process).
 * - `aauth` — the AAuth protocol (`@keycardai/auth-aauth`): an
 *   HTTP-message-signed request presenting an agent, person, or auth
 *   token.
 *
 * They are deliberately composable. A resource that serves both
 * browser-delegated OAuth clients and AAuth agents mounts both, and
 * the core middleware tries each in declaration order, aggregating
 * every scheme's contribution into one `WWW-Authenticate` header on
 * failure.
 *
 * Future `via` implementations (session-backed, opaque token
 * introspection, SAML) would produce the same `Entity` /
 * `AuthContext` shapes with different underlying transports.
 */

import { personIdentity } from '@keycardai/aauth'
import type { AuthTokenClaims, KeyResolver, PersonTokenClaims } from '@keycardai/aauth'
import { aauth } from '@keycardai/auth-aauth'
import type {
  AAuthCredential,
  AAuthOptions,
  AAuthTokenKind,
  ResourceTokenOptions,
} from '@keycardai/auth-aauth'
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
 *   OAuth authorization-code / OIDC login flow, or an AAuth person or
 *   auth token, both of which name a person).
 * - `'agent'` — any party acting on its own behalf: a service or
 *   application presenting OAuth client-credentials (RFC 9068 §2.1
 *   identifies this case by `sub === client_id` on the access token),
 *   or an autonomous agent established by an AAuth agent token.
 *
 * One non-human kind, not two: which protocol authenticated the actor
 * is not a property of the actor — the same agent is the same entity
 * whether it presented an OAuth client-credentials token or an AAuth
 * agent token. The credential's provenance lives on the identifier
 * (`iss_sub` vs `aauth` format) and on `context.raw`; what carries no
 * authorization is the *token*, which is `context.scope`'s job to
 * say. The type answers what kind of thing this is; role — the
 * subject, or the client it acts through — is encoded by position on
 * {@link AuthContext}, never by the type.
 */
export type EntityType = 'user' | 'agent'

/**
 * A Subject Identifier (RFC 9493) — a structured, format-tagged
 * identifier for an {@link Entity}.
 *
 * - `iss_sub` (RFC 9493 §3.2.3) identifies a subject within an
 *   issuer's namespace. The pair is the identifier: the same `sub`
 *   from a different `iss` is a different subject.
 * - `aauth` identifies an agent by its AAuth agent identifier
 *   (`aauth:local@domain`), which is globally unique on its own —
 *   the domain names the vouching provider. The member is `uri`,
 *   matching RFC 9493's `account` format (§3.2.1), since an agent
 *   identifier is a URI. Not yet in the IANA Security Event Subject
 *   Identifier Formats registry; registration is AAuth's problem,
 *   not this package's.
 */
export type SubjectIdentifier =
  | { format: 'iss_sub'; iss: string; sub: string }
  | { format: 'aauth'; uri: string }

/**
 * The authenticated principal — who this request is for.
 *
 * `id` is opaque and unqualified: the subject identifier as its
 * issuer minted it, unique within that issuer's namespace and no
 * further. The namespace is {@link AuthContext.issuer} for most
 * tokens; `identifiers` carries it exactly — including the one case
 * where they differ, a four-party AAuth auth token, whose person
 * belongs to the `ps` claim's namespace rather than the vouching
 * access server's. Anything keying records across issuers should key
 * on an identifier, not on `id` alone.
 *
 * Anything scheme-specific beyond identity (email, service metadata,
 * granted roles) lives on {@link AuthContext} — either on a
 * normalized field or reachable via `context.raw`.
 */
export type Entity = {
  readonly type: EntityType
  readonly id: string
  readonly identifiers: readonly SubjectIdentifier[]
}

/**
 * The authentication artifact — the "what does this authentication
 * carry" companion to {@link Entity}. Field names and types are
 * transport-agnostic so that non-JWT via implementations can populate
 * the same shape.
 *
 * @property scope - Granted scope tokens. Empty array if none. Named
 *   after the OAuth 2.0 `scope` parameter (RFC 6749 §3.3) but
 *   normalized to a native array of individual tokens. Always empty
 *   for an AAuth agent or person token: neither carries authorization.
 * @property client - The client the subject acts through: the OAuth
 *   client for bearer (always present — RFC 9068 §2.2 makes
 *   `client_id` mandatory), the calling agent for an AAuth agent
 *   token. Equals the subject when the client acts on its own behalf
 *   (client-credentials, agent identity access). Absent for AAuth
 *   person and auth tokens by design: AAuth keeps the agent
 *   identifier out of them — it is the same at every resource and
 *   would correlate the person across all of them.
 * @property issuer - The identity provider that vouches for this
 *   authentication.
 * @property audience - The intended recipient(s) — the resource
 *   server(s) this authentication is valid for. Normalized to an
 *   array, like `scope`.
 * @property expiresAt - When this authentication expires. Absent for
 *   non-expiring authentications.
 * @property token - The presented credential's compact serialization,
 *   verbatim: the Bearer access token, or the AAuth token (agent,
 *   person, or auth). Populated by every token-based scheme; a future
 *   non-token via implementation (session-cookie, SAML) would leave it
 *   absent. Carrying the verified token forward is what lets a
 *   resource act as a client in turn — delegation chains, token
 *   exchange (RFC 8693), audit trails.
 * @property raw - Escape hatch. The underlying scheme's raw payload:
 *   the JWT claims object for bearer
 *   (`import type { JWTClaims } from '@keycardai/oauth/jwt/signer'`
 *   for typing), the verified {@link AAuthCredential} for AAuth.
 *   Typed as `unknown` because via is not committed to any single
 *   transport.
 */
export type AuthContext = {
  scope: readonly string[]
  client?: Entity
  issuer: string
  audience: readonly string[]
  expiresAt?: Date
  token?: string
  raw: unknown
}

/**
 * The set of schemes `via` knows how to instantiate.
 *
 * A redirect-based scheme for the OIDC authorization-code flow would
 * be a natural future addition (`'oidc'` or similar).
 */
export type ViaScheme = 'bearer' | 'aauth'

/**
 * AAuth configuration. Every field but `resource` is optional, and
 * the defaults land on identity-only agent access — the mode that
 * replaces an API key and needs neither a person server nor an access
 * server.
 *
 * These mirror `AAuthOptions` from `@keycardai/auth-aauth` minus
 * `verify`, which `via` owns: resolving a credential to an
 * {@link Entity} is precisely what makes this a `via` scheme rather
 * than a hand-wired one. See that package for the full semantics of
 * each field; the summaries here are deliberately short.
 */
export type ViaAAuthOptions = {
  /**
   * This resource's own identifier, as a bare https origin — no port,
   * path, or trailing slash. Every person and auth token must name it
   * in `aud`.
   *
   * Required, and deliberately not inferred from the request: taking
   * it from the `Host` header would let a caller behind a permissive
   * proxy choose which audience we accept.
   */
  resource: string

  /**
   * Token types this resource honors. Defaults to `['agent-token']`.
   */
  accept?: readonly AAuthTokenKind[]

  /**
   * What to challenge for when no acceptable credential was
   * presented. Defaults to the first entry in `accept`.
   */
  require?: AAuthTokenKind

  /**
   * Resource token issuance, enabling a spec-complete
   * `requirement=auth-token` challenge.
   *
   * Without it the scheme can name the requirement but encloses no
   * resource token, which tells an agent what kind of credential is
   * missing while giving it no way to go and get one. Requires
   * `accept` to include `'auth-token'`.
   */
  resourceToken?: ResourceTokenOptions

  /**
   * Component identifiers the signature must cover beyond AAuth's
   * four mandates. A resource that reads request bodies should
   * require `content-digest`.
   */
  additionalComponents?: readonly string[]

  /**
   * How far the signature's `created` timestamp may be from our
   * clock, in seconds. Default 60.
   */
  signatureWindow?: number

  /**
   * Signature algorithms this resource accepts, as fully-specified
   * JOSE identifiers. Defaults to `['Ed25519', 'ES256']`.
   */
  algorithms?: NonNullable<AAuthOptions<Entity, AuthContext>['algorithms']>

  /**
   * Resolver for issuer signing keys. Pass a shared instance when
   * several schemes coexist so they share one JWKS cache.
   */
  resolver?: KeyResolver
}

/**
 * Which schemes to instantiate, and how.
 *
 * A record rather than a list because the two schemes do not need the
 * same configuration — AAuth cannot be enabled without a `resource` —
 * and because "enabled or not" then reads literally at the call site:
 *
 * ```ts
 * schemes: { bearer: true, aauth: false }
 * ```
 *
 * Declaration order is preserved. It matters twice: the core
 * middleware tries schemes in order and the first to authenticate
 * wins, and the aggregated `WWW-Authenticate` header lists each
 * scheme's challenge in the same order, which is what a client reads
 * to decide what to present next.
 *
 * @property bearer - Enable the JWKS-backed Bearer scheme. Requires
 *   {@link ViaOptions.issuer}.
 * @property aauth - Enable the AAuth scheme with this configuration,
 *   or `false` to disable it. There is no `true` form: AAuth has no
 *   usable default for `resource`.
 */
export type ViaSchemes = {
  bearer?: boolean
  aauth?: ViaAAuthOptions | false
}

/**
 * Options for the `via` factory.
 *
 * @property issuer - The OIDC issuer URL. The factory resolves the
 *   JWKS endpoint via OIDC discovery
 *   (`${issuer}/.well-known/openid-configuration` → `jwks_uri`).
 *   Required when `bearer` is enabled; AAuth discovers issuer keys
 *   per token instead, so an AAuth-only `via` has no use for it.
 * @property audience - Expected `aud` claim value for bearer tokens;
 *   tokens whose audience doesn't match are rejected. Typically your
 *   OIDC `client_id` (for ID tokens) or the resource server
 *   identifier (for access tokens). AAuth takes its audience from
 *   {@link ViaAAuthOptions.resource}, which is mandatory, so this
 *   does not apply to it.
 * @property schemes - Which schemes to instantiate. See
 *   {@link ViaSchemes}.
 */
export type ViaOptions = {
  issuer?: string
  audience?: string
  schemes: ViaSchemes
}

/**
 * Instantiates a bundle of authentication schemes wired against a
 * single identity provider. Every returned scheme resolves
 * credentials to an {@link Entity} + {@link AuthContext} — the
 * transport-agnostic shape that lives on the ALS store.
 *
 * The return is a spread-ready `readonly Scheme[]`:
 *
 * ```ts
 * auth.authenticate(
 *   via({
 *     issuer: 'https://id.example',
 *     audience: 'https://api.example',
 *     schemes: {
 *       bearer: true,
 *       aauth: { resource: 'https://api.example' },
 *     },
 *   }),
 *   handler,
 * )
 * ```
 *
 * @throws Error when the configuration cannot produce a working
 *   scheme — no scheme enabled, or `bearer` without an `issuer`.
 *   These are startup misconfigurations, so they fail at
 *   construction rather than on the first request.
 */
export function via(
  options: ViaOptions,
): readonly Scheme<Entity, AuthContext>[] {
  const schemes: Scheme<Entity, AuthContext>[] = []

  // Iterate the caller's keys, not a fixed list, so declaration order
  // survives into the scheme array — and so into both the middleware's
  // try order and the aggregated challenge.
  for (const name of Object.keys(options.schemes) as ViaScheme[]) {
    switch (name) {
      case 'bearer': {
        if (!options.schemes.bearer) break
        if (options.issuer === undefined) {
          throw new Error(
            '@keycardai/auth-via: the bearer scheme requires an `issuer`',
          )
        }
        schemes.push(
          buildBearer({
            issuer: options.issuer,
            ...(options.audience !== undefined ? { audience: options.audience } : {}),
          }),
        )
        break
      }
      case 'aauth': {
        const config = options.schemes.aauth
        if (!config) break
        schemes.push(buildAAuth(config))
        break
      }
      default:
        name satisfies never
        throw new Error(`@keycardai/auth-via: unknown scheme '${String(name)}'`)
    }
  }

  if (schemes.length === 0) {
    // An empty scheme list is not a permissive configuration — the
    // middleware would reject every request with a challenge naming
    // nothing, which no client can act on. Far more likely the caller
    // disabled everything by accident.
    throw new Error('@keycardai/auth-via: `schemes` enabled no schemes')
  }

  return schemes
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
function buildBearer(options: {
  issuer: string
  audience?: string
}): Scheme<Entity, AuthContext> {
  const keyring = new JWKSOAuthKeyring()
  const verifier = new JWTVerifier(keyring, {
    issuers: options.issuer,
    ...(options.audience !== undefined ? { audiences: options.audience } : {}),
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
 * Constructs the AAuth scheme, mapping verified credentials onto
 * via's `Entity` / `AuthContext` pair.
 *
 * Everything in `config` is forwarded verbatim; only `verify` is
 * supplied here. The scheme itself decides whether a credential is
 * trustworthy — signature, issuer keys, audience, claim rules — so by
 * the time this callback runs the question is purely one of mapping.
 */
function buildAAuth(config: ViaAAuthOptions): Scheme<Entity, AuthContext> {
  return aauth<Entity, AuthContext>({
    ...config,
    verify: async (credential) => ({
      subject: toAAuthEntity(credential),
      context: toAAuthContext(credential, config.resource),
    }),
  })
}

/**
 * The single {@link Entity} construction rule, shared by every scheme
 * mapping below so the subject shape cannot drift between schemes:
 * the id is the subject identifier as the issuer minted it, and the
 * issuer-qualified form rides along on `identifiers`.
 *
 * The id is deliberately not issuer-qualified — no synthetic
 * composite. The namespace is already on the context (`issuer`) and
 * on the identifier (`iss`); a consumer that needs a cross-issuer
 * key builds it from the `iss_sub` pair, which RFC 9493 §3.2.3
 * defines as jointly identifying the subject.
 */
function issSubEntity(type: EntityType, iss: string, sub: string): Entity {
  return {
    type,
    id: sub,
    identifiers: [{ format: 'iss_sub', iss, sub }],
  }
}

/** A human subject, identified within an issuer's namespace. */
function userEntity(iss: string, sub: string): Entity {
  return issSubEntity('user', iss, sub)
}

/**
 * An OAuth client, as an agent — a non-human actor named by its
 * `client_id` within the issuer's namespace. `iss_sub` is used one
 * step off-label — RFC 9493 defines it over the `iss`/`sub` *claims*,
 * and this is the issuer's `client_id` namespace — but a client id is
 * only meaningful within its issuer, and in the client-credentials
 * case `sub === client_id` makes the reading literal (RFC 9068 §2.1).
 */
function clientEntity(iss: string, clientId: string): Entity {
  return issSubEntity('agent', iss, clientId)
}

/**
 * An autonomous agent. The AAuth agent identifier
 * (`aauth:local@domain`) is globally unique on its own — the domain
 * names the vouching provider — and stable across the agent's key
 * rotations, so it is the id verbatim. Never decomposed: §Agent
 * Identifiers forbids parsing `local` for protocol decisions, and
 * the local part alone collides across providers.
 */
function agentEntity(agentId: string): Entity {
  return {
    type: 'agent',
    id: agentId,
    identifiers: [{ format: 'aauth', uri: agentId }],
  }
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
 * claims. Normalizes `scope` / `aud` / `exp` into idiomatic JS shapes
 * (space-split array, array, `Date`); carries the presented token on
 * `token`; stashes the raw claims on `raw` for callers who need
 * scheme-specific access.
 */
function toAuthContext(claims: VerifiedAccessClaims, token: string): AuthContext {
  const rawScope = typeof claims.scope === 'string' ? claims.scope : ''

  return {
    scope: rawScope.split(' ').filter(Boolean),
    client: clientEntity(claims.iss, claims.client_id),
    issuer: claims.iss,
    audience: typeof claims.aud === 'string' ? [claims.aud] : claims.aud,
    expiresAt: new Date(claims.exp * 1000),
    token,
    raw: claims,
  }
}

/**
 * Derive an {@link Entity} from a verified AAuth credential.
 *
 * An agent token names an agent. A person or auth token names a
 * person, whose identifier namespace is the *person server* — which
 * for a four-party auth token is the `ps` claim, not the token's
 * `iss` (the access server); `personIdentity` encodes that rule.
 */
function toAAuthEntity(credential: AAuthCredential): Entity {
  if (credential.type === 'agent') {
    return agentEntity(credential.claims.sub)
  }
  const person = personIdentity(credential.claims)
  return userEntity(person.issuer, person.subject)
}

/**
 * Derive an {@link AuthContext} from a verified AAuth credential.
 *
 * Three mappings are worth stating outright:
 *
 * - `issuer` is the token's `iss` — the party that vouches for this
 *   authentication, which is the agent provider, person server, or
 *   access server depending on the token type. For a four-party auth
 *   token that is the access server, while the *person's* namespace
 *   is `ps`; the latter is carried as the `iss` of the subject's
 *   `iss_sub` identifier, and both are on `raw` for anyone who needs
 *   them apart.
 * - `audience` falls back to this resource's own identifier. An agent
 *   token has no `aud` — it is the one AAuth token not directed at a
 *   single resource — but it was nonetheless accepted *here*, so
 *   naming this resource is more useful than an empty string and no
 *   less true.
 * - `client` carries the calling agent for an agent token, which is
 *   the only token that names one: AAuth deliberately keeps the agent
 *   identifier out of person and auth tokens — it is the same at
 *   every resource and so would correlate the person across all of
 *   them — so the field is absent there rather than guessed at. For
 *   an agent token the client *is* the subject, the same equality
 *   bearer's client-credentials case has.
 *
 * `scope` is populated only from an auth token. Agent and person
 * tokens carry no authorization at all, and reporting anything but an
 * empty array for them would invite `requireScope` to pass on a
 * credential that grants nothing.
 */
function toAAuthContext(
  credential: AAuthCredential,
  resource: string,
): AuthContext {
  const claims = credential.claims
  const scope =
    credential.type === 'auth' && typeof claims.scope === 'string'
      ? claims.scope.split(' ').filter(Boolean)
      : []

  const context: AuthContext = {
    scope,
    issuer: claims.iss,
    audience: [audienceOf(credential, resource)],
    expiresAt: new Date(claims.exp * 1000),
    token: credential.token,
    raw: credential,
  }

  if (credential.type === 'agent') {
    context.client = agentEntity(credential.claims.sub)
  }

  return context
}

/**
 * The resource this credential is directed at. Person and auth tokens
 * carry it in `aud`, which the scheme has already checked against our
 * own identifier; agent tokens have no `aud`, so we report the
 * resource that accepted it.
 */
function audienceOf(credential: AAuthCredential, resource: string): string {
  if (credential.type === 'agent') return resource
  const aud = (credential.claims as PersonTokenClaims | AuthTokenClaims).aud
  return typeof aud === 'string' ? aud : resource
}
