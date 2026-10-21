/**
 * Tests for the bundle's `createAuth`.
 *
 * The bundle's job is composition, so these assert on which schemes
 * got wired rather than on how any of them verifies — that belongs to
 * the scheme packages. Each scheme is identified by the challenge it
 * contributes to an unauthenticated response: Bearer speaks
 * `WWW-Authenticate` (RFC 6750 §3), AAuth speaks `AAuth-Requirement`.
 */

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
import { createAuth, ForbiddenError } from '../src/index.js'
import type { AuthContext, CreateAuthOptions, Entity } from '../src/index.js'

const ISSUER = 'https://id.example'
const RESOURCE = 'https://api.example'
const URL_UNDER_TEST = 'https://api.example/v1/things'

async function challenged(options: CreateAuthOptions): Promise<Headers> {
  const auth = createAuth(options)
  const res = await auth.authenticate(async () => new Response('ok'))(
    new Request('https://api.example/v1/things'),
  )
  expect(res.status).toBe(401)
  return res.headers
}

describe('scheme wiring', () => {
  it('defaults to Bearer alone', async () => {
    const headers = await challenged({ issuer: ISSUER, resource: RESOURCE })
    expect(headers.get('www-authenticate')).toMatch(/^Bearer/)
    expect(headers.has('aauth-requirement')).toBe(false)
  })

  it('wires both when asked, so one resource serves clients and agents', async () => {
    const headers = await challenged({
      issuer: ISSUER,
      resource: RESOURCE,
      schemes: ['bearer', 'aauth'],
    })
    expect(headers.get('www-authenticate')).toMatch(/^Bearer/)
    expect(headers.get('aauth-requirement')).toContain('agent-token')
  })

  it('serves AAuth alone, with no OIDC issuer to name', async () => {
    const headers = await challenged({ resource: RESOURCE, schemes: ['aauth'] })
    expect(headers.has('www-authenticate')).toBe(false)
    expect(headers.get('aauth-requirement')).toContain('agent-token')
  })

  // Misconfigurations surface at construction, so a deployment that
  // cannot authenticate anyone fails to start rather than failing
  // every request.
  it('throws when Bearer is enabled without an issuer', () => {
    expect(() => createAuth({ resource: RESOURCE, schemes: ['bearer'] })).toThrow(/requires an `issuer`/)
  })

  it('throws when every scheme is disabled', () => {
    expect(() => createAuth({ issuer: ISSUER, resource: RESOURCE, schemes: [] })).toThrow(
      /no schemes/,
    )
  })
})

/**
 * `context()` declares `AuthContext` once on the instance rather than
 * taking a per-call generic, so these read it with no type argument
 * and no cast. That is the contract under test as much as the values
 * are: a regression to `context<T>()` would let every call site
 * assert a different shape over the same store.
 */
describe('the resource identifier', () => {
  it('is readable off the instance, verbatim', () => {
    expect(createAuth({ issuer: ISSUER, resource: RESOURCE }).resource).toBe(RESOURCE)
  })

  // Consumers that advertise the identifier — RFC 9728 metadata, a
  // challenge's `resource_metadata`, an RFC 8707 indicator — must name
  // what the schemes enforce. Reading it outside a request is the point:
  // mounting happens before any request exists.
  it('is readable outside an authenticated request, unlike subject()', () => {
    const auth = createAuth({ issuer: ISSUER, resource: RESOURCE })
    expect(auth.resource).toBe(RESOURCE)
    expect(() => auth.subject()).toThrow()
  })
})

describe('the unauthenticated challenge', () => {
  // RFC 6750 §3: the scope attribute names what to ask for. A
  // mount-level scope exists before authentication — unlike a
  // requireScope call, which only runs after a scheme succeeds — so
  // the bare challenge can advertise it.
  it('advertises a mount-level scope', async () => {
    const auth = createAuth({ issuer: ISSUER, resource: RESOURCE })
    const res = await auth.authenticate(async () => new Response('never'), {
      scope: ['roll'],
    })(new Request(URL_UNDER_TEST))
    expect(res.status).toBe(401)
    expect(res.headers.get('WWW-Authenticate')).toBe('Bearer scope="roll"')
  })
})

describe('the authenticated request', () => {
  let ps: Issuer
  let as: Issuer
  let agent: AgentKey
  let restore: () => void

  beforeEach(async () => {
    ps = await createIssuer('https://ps.example', DWK.person)
    as = await createIssuer('https://as.example', DWK.access)
    agent = await createAgentKey()
    restore = installFetchStub([ps, as])
  })

  afterEach(() => restore())

  async function authorized(scope: string) {
    const token = await mintToken(as, {
      typ: 'aa-auth+jwt',
      claims: {
        aud: RESOURCE,
        sub: 'person-42',
        ps: ps.url,
        scope,
        cnf: { jwk: agent.publicJwk },
      },
    })
    return signRequest(URL_UNDER_TEST, { key: agent, token })
  }

  const serving = () =>
    createAuth({ resource: RESOURCE, schemes: ['aauth'], aauth: { accept: ['auth-token'] } })

  it('carries an Entity and an AuthContext through to the handler', async () => {
    const auth = serving()
    let seen: { subject: Entity; context: AuthContext | undefined } | undefined

    const res = await auth.authenticate(async () => {
      seen = { subject: auth.subject(), context: auth.context() }
      return new Response('ok')
    })(await authorized('data.read data.write'))

    expect(res.status).toBe(200)
    expect(seen?.subject.type).toBe('user')
    expect(seen?.context?.scope).toEqual(['data.read', 'data.write'])
    expect(seen?.context?.issuer).toBe(as.url)
  })

  it('requireScope reads the same context', async () => {
    const auth = serving()
    const request = await authorized('data.read')

    await expect(
      auth.authenticate(async () => {
        auth.requireScope(['data.read'])
        return new Response('ok')
      })(request),
    ).resolves.toMatchObject({ status: 200 })
  })

  // RFC 6750 §3: the challenge names the scope the resource needs, so
  // a client learns what to ask for rather than guessing.
  it('requireScope refuses with the missing tokens when scope falls short', async () => {
    const auth = serving()
    let thrown: unknown

    await auth.authenticate(async () => {
      try {
        auth.requireScope(['data.read', 'admin.write'])
      } catch (err) {
        thrown = err
        throw err
      }
      return new Response('ok')
    })(await authorized('data.read'))

    expect(thrown).toBeInstanceOf(ForbiddenError)
    // Scheme-neutral: the fact, not Bearer's rendering of it.
    expect((thrown as ForbiddenError).scope).toEqual(['admin.write'])
    expect((thrown as ForbiddenError).code).toBeUndefined()
  })

  // The declarative twin of requireScope: the same check, stated at
  // the mount instead of called in the handler.
  it('a mount-level scope admits a request that carries it', async () => {
    const auth = serving()
    const res = await auth.authenticate(async () => new Response('ok'), {
      scope: ['data.read'],
    })(await authorized('data.read'))
    expect(res.status).toBe(200)
  })

  it('a mount-level scope refuses a request that falls short, before the handler', async () => {
    const auth = serving()
    let ranHandler = false
    const res = await auth.authenticate(
      async () => {
        ranHandler = true
        return new Response('never')
      },
      { scope: ['data.read', 'admin.write'] },
    )(await authorized('data.read'))
    expect(res.status).toBe(403)
    expect(ranHandler).toBe(false)
  })
})
