/**
 * Tests for the `via` factory.
 *
 * Two things are under test here and they want different treatment.
 *
 * **Scheme selection** is pure configuration, so it is asserted
 * directly on the returned array — which schemes, in which order, and
 * which misconfigurations fail at construction rather than on the
 * first request.
 *
 * **Credential mapping** is only meaningful end to end, so the AAuth
 * cases drive genuinely signed requests through the core middleware
 * using the harness `@keycardai/aauth` and `@keycardai/auth-aauth`
 * already share. The mapping from a verified credential to an
 * `Entity` is the part `via` owns, and mapping the wrong claim is
 * exactly the kind of bug a stubbed verifier would hide.
 */

import { createAuth } from '@keycardai/auth-core'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import type { AgentKey, Issuer } from '../../aauth/test/harness.js'
import {
  createAgentKey,
  createIssuer,
  DWK,
  installFetchStub,
  mintToken,
  signRequest,
} from '../../aauth/test/harness.js'
import { via } from '../src/index.js'
import type { AuthContext, Entity, ViaOptions } from '../src/index.js'

const ISSUER = 'https://id.example'
const RESOURCE = 'https://api.example'
const URL_UNDER_TEST = 'https://api.example/v1/things'

let ap: Issuer
let ps: Issuer
let as: Issuer
let agent: AgentKey
let restore: () => void

beforeEach(async () => {
  ap = await createIssuer('https://ap.example', DWK.agent)
  ps = await createIssuer('https://ps.example', DWK.person)
  as = await createIssuer('https://as.example', DWK.access)
  agent = await createAgentKey()
  restore = installFetchStub([ap, ps, as])
})

afterEach(() => restore())

/**
 * Which scheme a given instance is, read off the challenge it emits.
 * Bearer speaks `WWW-Authenticate` (RFC 6750 §3); AAuth speaks
 * `AAuth-Requirement` and nothing else. Identifying them this way
 * rather than by reference keeps the assertion about observable
 * behaviour.
 */
async function kindOf(scheme: {
  challenge?: (err: undefined) => unknown
}): Promise<'bearer' | 'aauth' | 'unknown'> {
  const res = (await scheme.challenge?.(undefined)) as Response | undefined
  if (res?.headers.get('www-authenticate')?.startsWith('Bearer')) return 'bearer'
  if (res?.headers.has('aauth-requirement')) return 'aauth'
  return 'unknown'
}

async function kinds(schemes: ReturnType<typeof via>): Promise<string[]> {
  return Promise.all(schemes.map((s) => kindOf(s)))
}

describe('scheme selection', () => {
  it('instantiates only the schemes that are enabled', async () => {
    const schemes = via({
      issuer: ISSUER,
      resource: RESOURCE,
      schemes: ['bearer', 'aauth'],
    })
    expect(await kinds(schemes)).toEqual(['bearer', 'aauth'])
  })

  // Order is not cosmetic: the middleware tries schemes in order and
  // the first to authenticate wins, so a resource that prefers one
  // credential over another expresses that here.
  it('preserves declaration order', async () => {
    const schemes = via({
      issuer: ISSUER,
      resource: RESOURCE,
      schemes: ['aauth', 'bearer'],
    })
    expect(await kinds(schemes)).toEqual(['aauth', 'bearer'])
  })

  it('refuses a scheme named twice', () => {
    expect(() =>
      via({ issuer: ISSUER, resource: RESOURCE, schemes: ['bearer', 'bearer'] }),
    ).toThrow(/twice/)
  })

  // Dangling configuration reads as intent — the caller expects AAuth
  // to be on, and silently ignoring the options would make presence
  // and absence of the scheme look alike.
  it('refuses aauth options when aauth is not enabled', () => {
    expect(() =>
      via({
        issuer: ISSUER,
        resource: RESOURCE,
        schemes: ['bearer'],
        aauth: { accept: ['auth-token'] },
      }),
    ).toThrow(/does not name 'aauth'/)
  })

  it('needs no issuer when only AAuth is enabled', async () => {
    const schemes = via({ resource: RESOURCE, schemes: ['aauth'] })
    expect(await kinds(schemes)).toEqual(['aauth'])
  })

  // A startup failure, not a per-request one: a resource whose auth
  // cannot work should not come up.
  it('refuses to build Bearer without an issuer', () => {
    expect(() => via({ resource: RESOURCE, schemes: ['bearer'] })).toThrow(/requires an `issuer`/)
  })

  it('refuses a configuration that enables nothing', () => {
    expect(() => via({ issuer: ISSUER, resource: RESOURCE, schemes: [] })).toThrow(/no schemes/)
  })
})

/**
 * Run a request through the middleware and hand back what landed on
 * the store — which is the whole observable surface of the mapping.
 */
async function resolve(
  request: Request,
  options: ViaOptions,
): Promise<{ status: number; subject?: Entity; context?: AuthContext }> {
  const auth = createAuth<Entity, AuthContext>({ onError: () => undefined })
  let captured: { subject: Entity; context: AuthContext | undefined } | undefined
  const res = await auth.authenticate(via(options), async () => {
    captured = { subject: auth.subject(), context: auth.context() }
    return new Response('ok')
  })(request)
  return {
    status: res.status,
    ...(captured && { subject: captured.subject, ...(captured.context && { context: captured.context }) }),
  }
}

describe('AAuth credentials map onto Entity and AuthContext', () => {
  const agentToken = (claims: Record<string, unknown> = {}) =>
    mintToken(ap, {
      typ: 'aa-agent+jwt',
      claims: { sub: 'aauth:bot@ap.example', cnf: { jwk: agent.publicJwk }, ...claims },
    })

  const personToken = (claims: Record<string, unknown> = {}) =>
    mintToken(ps, {
      typ: 'aa-person+jwt',
      claims: { aud: RESOURCE, sub: 'person-42', cnf: { jwk: agent.publicJwk }, ...claims },
    })

  const authToken = (issuer: Issuer, claims: Record<string, unknown> = {}) =>
    mintToken(issuer, {
      typ: 'aa-auth+jwt',
      claims: {
        aud: RESOURCE,
        sub: 'person-42',
        ps: ps.url,
        cnf: { jwk: agent.publicJwk },
        ...claims,
      },
    })

  it('resolves an agent token to an agent Entity', async () => {
    const token = await agentToken()
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token,
      headers: { 'aauth-capabilities': 'interaction, payment' },
    })
    const { status, subject, context } = await resolve(request, {
      resource: RESOURCE,
      schemes: ['aauth'],
    })

    expect(status).toBe(200)
    // The id is the agent identifier verbatim — stable across the
    // agent's key rotations, never decomposed into its local part —
    // and the structured form rides on `identifiers`.
    expect(subject).toEqual({
      type: 'agent',
      id: 'aauth:bot@ap.example',
      identifiers: [{ format: 'aauth', uri: 'aauth:bot@ap.example' }],
    })
    // The mechanism, not the profile: an RFC 9421 signature whose key
    // arrived via the `jwt` Signature-Key scheme — AAuth is the trust
    // profile on top, a scheme in neither registry.
    expect(context?.protocol).toBe('signature')
    expect(context?.scheme).toBe('jwt')
    // Possession: the key that actually signed this request.
    expect(context?.proof?.jwkThumbprint).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(context?.proof?.publicKey).toMatchObject({ kty: 'OKP' })
    expect(context?.proof?.createdAt).toBeInstanceOf(Date)
    // The presented token, verbatim — what a delegation chain forwards.
    expect(context?.token).toBe(token)
    expect(context?.issuer).toBe(ap.url)
    // An agent acts on its own behalf, so the client IS the subject.
    expect(context?.client).toEqual(subject)
    // Identity, never authorization.
    expect(context?.scope).toEqual([])
    // Declared, not granted — carried for what it is.
    expect(context?.capabilities).toEqual(new Set(['interaction', 'payment']))
    expect(context?.expiresAt).toBeInstanceOf(Date)
  })

  // §Person Token Verification: `sub` is unique only within its
  // issuer, so the `iss_sub` identifier carries both halves.
  it('resolves a person token to a user Entity with an iss_sub identifier', async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await personToken() })
    const { status, subject, context } = await resolve(request, {
      resource: RESOURCE,
      schemes: ['aauth'],
      aauth: { accept: ['person-token'] },
    })

    expect(status).toBe(200)
    expect(subject).toEqual({
      type: 'user',
      // The id is `sub` as the person server minted it; the issuer
      // qualification lives on the identifier.
      id: 'person-42',
      identifiers: [{ format: 'iss_sub', iss: ps.url, sub: 'person-42' }],
    })
    expect(context?.scope).toEqual([])
    // AAuth keeps the agent identifier out of person and auth tokens,
    // so there is nothing to report.
    expect(context?.client).toBeUndefined()
  })

  it('resolves an auth token to a user Entity and surfaces its scope', async () => {
    const token = await authToken(as, { scope: 'data.read data.write' })
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token })
    const { status, subject, context } = await resolve(request, {
      resource: RESOURCE,
      schemes: ['aauth'],
      aauth: { accept: ['auth-token'] },
    })

    expect(status).toBe(200)
    // Four-party: the access server vouches, but the person belongs
    // to the person server's namespace — the identifier's `iss` is
    // the `ps` claim, not the token's `iss`.
    expect(context?.issuer).toBe(as.url)
    expect(subject?.id).toBe('person-42')
    expect(subject?.identifiers).toEqual([
      { format: 'iss_sub', iss: ps.url, sub: 'person-42' },
    ])
    expect(context?.scope).toEqual(['data.read', 'data.write'])
    expect(context?.token).toBe(token)
  })
})

describe('Bearer credentials map onto Entity and AuthContext', () => {
  let idp: Issuer
  let restoreIdp: () => void

  // The harness's key generator covers AAuth's algorithms
  // (Ed25519/ES*), but `JWTVerifier` implements RS256 only, so the
  // bearer issuer's pair is generated here. `mintToken` signs with
  // whatever the issuer's `publicJwk.alg` names, and the fetch stub
  // serves RFC 8414 metadata under whatever well-known name `dwk`
  // gives it — which is exactly where `JWKSOAuthKeyring` discovers.
  beforeEach(async () => {
    const kid = 'key-1'
    const pair = (await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair
    const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
    idp = {
      url: ISSUER,
      dwk: 'oauth-authorization-server',
      kid,
      privateKey: pair.privateKey,
      publicJwk: { ...jwk, alg: 'RS256', kid },
    }
    restoreIdp = installFetchStub([idp])
  })

  afterEach(() => restoreIdp())

  const accessToken = (claims: Record<string, unknown>) =>
    mintToken(idp, { typ: 'at+jwt', claims: { aud: RESOURCE, ...claims } })

  const bearerRequest = (token: string) =>
    new Request(URL_UNDER_TEST, { headers: { authorization: `Bearer ${token}` } })

  const options: ViaOptions = {
    issuer: ISSUER,
    resource: RESOURCE,
    schemes: ['bearer'],
  }

  it('resolves a delegated-user token to a user Entity', async () => {
    const token = await accessToken({ sub: 'user-7', client_id: 'client-1', scope: 'data.read' })
    const { status, subject, context } = await resolve(bearerRequest(token), options)

    expect(status).toBe(200)
    expect(subject).toEqual({
      type: 'user',
      id: 'user-7',
      identifiers: [{ format: 'iss_sub', iss: ISSUER, sub: 'user-7' }],
    })
    // Classic RFC 9110 §11 framework authentication, Bearer scheme.
    expect(context?.protocol).toBe('http')
    expect(context?.scheme).toBe('bearer')
    // Bearer proves nothing about possession, so there is no proof.
    expect(context?.proof).toBeUndefined()
    // OAuth has no capability vocabulary, so nothing was declared.
    expect(context?.capabilities).toEqual(new Set())
    // The presented token, verbatim — what a delegation chain forwards.
    expect(context?.token).toBe(token)
    expect(context?.scope).toEqual(['data.read'])
    // The client the user acts through, distinct from the subject.
    expect(context?.client).toEqual({
      type: 'agent',
      id: 'client-1',
      identifiers: [{ format: 'iss_sub', iss: ISSUER, sub: 'client-1' }],
    })
    expect(context?.issuer).toBe(ISSUER)
    expect(context?.expiresAt).toBeInstanceOf(Date)
  })

  // RFC 9068 §4: audience validation is not optional, and `resource`
  // being required is what makes the unvalidated configuration
  // unrepresentable. A token from the right issuer minted for a
  // different resource must not authenticate here.
  it('rejects a token whose audience names a different resource', async () => {
    const token = await mintToken(idp, {
      typ: 'at+jwt',
      claims: { aud: 'https://other.example', sub: 'user-7', client_id: 'client-1' },
    })
    const { status, subject } = await resolve(bearerRequest(token), options)

    expect(status).toBe(401)
    expect(subject).toBeUndefined()
  })

  // RFC 9068 §2.1: `sub === client_id` marks a client acting on its
  // own behalf.
  it('resolves a client-credentials token to an agent Entity', async () => {
    const token = await accessToken({ sub: 'client-1', client_id: 'client-1' })
    const { status, subject, context } = await resolve(bearerRequest(token), options)

    expect(status).toBe(200)
    expect(subject).toEqual({
      type: 'agent',
      id: 'client-1',
      identifiers: [{ format: 'iss_sub', iss: ISSUER, sub: 'client-1' }],
    })
    // The client acts on its own behalf, so the client IS the subject.
    expect(context?.client).toEqual(subject)
    expect(context?.token).toBe(token)
  })

  // Dialects: issuers whose claims the RFC 9068 convention misreads.
  // Detection and mapping live in src/tokens/at/; these drive them
  // through the full bearer path.
  describe('keycard dialect (detected by keycard_app_id)', () => {
    // The motivating case: an application acting on its own behalf,
    // but with a Keycard-internal identifier in `sub` — so the
    // standard sub === client_id rule would call this a delegated
    // user. The profile claim, not the comparison, says self-acting,
    // and the subject is the client_id entity: `sub` has no standard
    // representation and names nothing portable.
    it("maps sub_profile 'app' to the client_id agent", async () => {
      const token = await accessToken({
        sub: 'urn:fetch',
        sub_profile: 'app',
        keycard_app_id: 'urn:fetch',
        client_id: 'oplY4cV5jj0noRKhUxRtL',
      })
      const { status, subject, context } = await resolve(bearerRequest(token), options)

      expect(status).toBe(200)
      expect(subject).toEqual({
        type: 'agent',
        id: 'oplY4cV5jj0noRKhUxRtL',
        identifiers: [
          { format: 'iss_sub', iss: ISSUER, sub: 'oplY4cV5jj0noRKhUxRtL' },
        ],
      })
      // Self-acting, so the client IS the subject — the same equality
      // as standard client-credentials.
      expect(context?.client).toEqual(subject)
    })

    it("maps sub_profile 'user' to a user subject", async () => {
      const token = await accessToken({
        sub: 'user-7',
        sub_profile: 'user',
        keycard_app_id: 'urn:fetch',
        client_id: 'client-1',
      })
      const { subject } = await resolve(bearerRequest(token), options)

      expect(subject).toEqual({
        type: 'user',
        id: 'user-7',
        identifiers: [{ format: 'iss_sub', iss: ISSUER, sub: 'user-7' }],
      })
    })

    // A profile this code has not learned degrades to the standard
    // reading, not to a guess about the dialect's intent.
    it('falls back to the convention for an unknown sub_profile', async () => {
      const token = await accessToken({
        sub: 'something-new',
        sub_profile: 'org',
        keycard_app_id: 'urn:fetch',
        client_id: 'client-1',
      })
      const { subject } = await resolve(bearerRequest(token), options)

      expect(subject?.type).toBe('user')
      expect(subject?.id).toBe('something-new')
    })
  })
})
