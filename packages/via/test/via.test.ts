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
import { Entity, via } from '../src/via.js'
import type { AuthContext, ViaSchemes } from '../src/via.js'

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
      schemes: { bearer: true, aauth: { resource: RESOURCE } },
    })
    expect(await kinds(schemes)).toEqual(['bearer', 'aauth'])
  })

  // Order is not cosmetic: the middleware tries schemes in order and
  // the first to authenticate wins, so a resource that prefers one
  // credential over another expresses that here.
  it('preserves declaration order', async () => {
    const schemes = via({
      issuer: ISSUER,
      schemes: { aauth: { resource: RESOURCE }, bearer: true },
    })
    expect(await kinds(schemes)).toEqual(['aauth', 'bearer'])
  })

  it('treats `false` and omission alike as disabled', async () => {
    const off = via({ issuer: ISSUER, schemes: { bearer: true, aauth: false } })
    const absent = via({ issuer: ISSUER, schemes: { bearer: true } })
    expect(await kinds(off)).toEqual(['bearer'])
    expect(await kinds(absent)).toEqual(['bearer'])
  })

  it('needs no issuer when only AAuth is enabled', async () => {
    const schemes = via({ schemes: { aauth: { resource: RESOURCE } } })
    expect(await kinds(schemes)).toEqual(['aauth'])
  })

  // A startup failure, not a per-request one: a resource whose auth
  // cannot work should not come up.
  it('refuses to build Bearer without an issuer', () => {
    expect(() => via({ schemes: { bearer: true } })).toThrow(/requires an `issuer`/)
  })

  it('refuses a configuration that enables nothing', () => {
    expect(() => via({ issuer: ISSUER, schemes: {} })).toThrow(/no schemes/)
    expect(() =>
      via({ issuer: ISSUER, schemes: { bearer: false, aauth: false } }),
    ).toThrow(/no schemes/)
  })
})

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

  /**
   * Run a signed request through the middleware and hand back what
   * landed on the store — which is the whole observable surface of
   * the mapping.
   */
  async function resolve(
    request: Request,
    schemes: ViaSchemes,
  ): Promise<{ status: number; subject?: Entity; context?: AuthContext }> {
    const auth = createAuth<Entity, AuthContext>({ onError: () => undefined })
    let captured: { subject: Entity; context: AuthContext | undefined } | undefined
    const res = await auth.authenticate(via({ schemes }), async () => {
      captured = { subject: auth.subject(), context: auth.context() }
      return new Response('ok')
    })(request)
    return {
      status: res.status,
      ...(captured && { subject: captured.subject, ...(captured.context && { context: captured.context }) }),
    }
  }

  it('resolves an agent token to an agent Entity', async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await agentToken() })
    const { status, subject, context } = await resolve(request, {
      aauth: { resource: RESOURCE },
    })

    expect(status).toBe(200)
    expect(subject).toBeInstanceOf(Entity)
    expect(subject?.type).toBe('agent')
    // The agent identifier, stable across the agent's key rotations.
    expect(subject?.id).toBe('aauth:bot@ap.example')
    expect(context?.issuer).toBe(ap.url)
    // An agent token has no `aud`; the resource that accepted it is
    // the honest answer.
    expect(context?.audience).toBe(RESOURCE)
    expect(context?.clientId).toBe('aauth:bot@ap.example')
    // Identity, never authorization.
    expect(context?.scope).toEqual([])
    expect(context?.expiresAt).toBeInstanceOf(Date)
  })

  // §Person Token Verification: `sub` is unique only within its
  // issuer, so the id has to carry both halves or it is unsafe to key
  // records by.
  it('resolves a person token to a user Entity keyed by (issuer, sub)', async () => {
    const request = await signRequest(URL_UNDER_TEST, { key: agent, token: await personToken() })
    const { status, subject, context } = await resolve(request, {
      aauth: { resource: RESOURCE, accept: ['person-token'] },
    })

    expect(status).toBe(200)
    expect(subject?.type).toBe('user')
    expect(subject?.id).toBe(`${ps.url}#person-42`)
    expect(context?.scope).toEqual([])
    // Difference 9: the editor's draft keeps the agent identifier out
    // of person and auth tokens, so there is nothing to report.
    expect(context?.clientId).toBeUndefined()
  })

  it('resolves an auth token to a user Entity and surfaces its scope', async () => {
    const request = await signRequest(URL_UNDER_TEST, {
      key: agent,
      token: await authToken(as, { scope: 'data.read data.write' }),
    })
    const { status, subject, context } = await resolve(request, {
      aauth: { resource: RESOURCE, accept: ['auth-token'] },
    })

    expect(status).toBe(200)
    // Four-party: the access server vouches, but the person belongs
    // to the person server's namespace.
    expect(context?.issuer).toBe(as.url)
    expect(subject?.id).toBe(`${ps.url}#person-42`)
    expect(context?.scope).toEqual(['data.read', 'data.write'])
    expect(context?.audience).toBe(RESOURCE)
  })

  describe('draft-10 auth tokens', () => {
    const d10AuthToken = (claims: Record<string, unknown> = {}) =>
      mintToken(as, {
        typ: 'aa-auth+jwt',
        claims: { aud: RESOURCE, cnf: { jwk: agent.publicJwk }, ...claims },
      })

    it('reports the agent `-10` names in the token', async () => {
      const request = await signRequest(URL_UNDER_TEST, {
        key: agent,
        token: await d10AuthToken({ sub: 'person-42', agent: 'aauth:bot@ap.example' }),
      })
      const { status, subject, context } = await resolve(request, {
        aauth: { resource: RESOURCE, draft: '10', accept: ['auth-token'] },
      })

      expect(status).toBe(200)
      expect(subject?.id).toBe(`${as.url}#person-42`)
      expect(context?.clientId).toBe('aauth:bot@ap.example')
    })

    // Difference 8: a `-10` auth token may carry a scope and no `sub`,
    // authorizing an action without naming anyone. Valid AAuth, but
    // there is no honest Entity for it, and inventing a placeholder
    // would seat an unidentified caller in `auth.subject()`.
    it('refuses a token that names nobody rather than inventing a subject', async () => {
      const request = await signRequest(URL_UNDER_TEST, {
        key: agent,
        token: await d10AuthToken({ scope: 'data.read' }),
      })
      const { status, subject } = await resolve(request, {
        aauth: { resource: RESOURCE, draft: '10', accept: ['auth-token'] },
      })

      expect(status).toBe(401)
      expect(subject).toBeUndefined()
    })
  })
})
