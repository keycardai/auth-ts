import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createAuth } from '../src/createAuth.js'
import { AuthorizationError } from '../src/errors.js'
import type { Challenge, Scheme, SchemeResult } from '../src/types.js'

type User = { id: string; name: string }
const alice: User = { id: 'a1', name: 'Alice' }

function schemeThatSucceeds(
  subject: User = alice,
  metadata?: unknown,
): Scheme<User, unknown> {
  return {
    authenticate: async (): Promise<SchemeResult<User, unknown>> =>
      metadata === undefined
        ? { status: 'success', subject }
        : { status: 'success', subject, metadata },
  }
}

function schemeThatFails(challenge: Challenge): Scheme<User, unknown> {
  return {
    authenticate: async () => ({ status: 'fail', challenge }),
  }
}

function schemeThatThrows(error: unknown): Scheme<User, unknown> {
  return {
    authenticate: async () => {
      throw error
    },
  }
}

function bearerLike(realm: string): Scheme<User, unknown> {
  return {
    authenticate: async () => ({ status: 'success', subject: alice }),
    challengeForAuthorizationError: (err) => ({
      scheme: 'Bearer',
      params: {
        realm,
        error: 'insufficient_scope',
        ...(err.reason.requiredScope
          ? { scope: err.reason.requiredScope.join(' ') }
          : {}),
      },
    }),
  }
}

const req = () => new Request('https://example.test/resource')

describe('createAuth — happy path', () => {
  it('invokes handler when scheme succeeds and returns handler response', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [schemeThatSucceeds()],
      async () => new Response('ok', { status: 200 }),
    )
    const res = await handler(req())
    expect(res.status).toBe(200)
    expect(await res.text()).toBe('ok')
  })

  it('does not try later schemes once one succeeds', async () => {
    const laterSpy = vi.fn(async () => ({
      status: 'fail',
      challenge: { scheme: 'Basic' },
    })) as Scheme<User, unknown>['authenticate']

    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [schemeThatSucceeds(), { authenticate: laterSpy }],
      async () => new Response('ok'),
    )
    await handler(req())
    expect(laterSpy).not.toHaveBeenCalled()
  })
})

describe('createAuth — 401 emission', () => {
  it('returns 401 with WWW-Authenticate when all schemes fail', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [
        schemeThatFails({ scheme: 'Bearer', params: { realm: 'api' } }),
        schemeThatFails({ scheme: 'Basic', params: { realm: 'admin' } }),
      ],
      async () => new Response('should not reach'),
    )
    const res = await handler(req())
    expect(res.status).toBe(401)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", Basic realm="admin"',
    )
  })

  it('preserves caller order in the WWW-Authenticate header', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [
        schemeThatFails({ scheme: 'Basic', params: { realm: 'a' } }),
        schemeThatFails({ scheme: 'Bearer', params: { realm: 'b' } }),
      ],
      async () => new Response('x'),
    )
    const res = await handler(req())
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Basic realm="a", Bearer realm="b"',
    )
  })

  it('emits a single WWW-Authenticate header, not multiple', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [
        schemeThatFails({ scheme: 'Bearer' }),
        schemeThatFails({ scheme: 'Basic' }),
      ],
      async () => new Response('x'),
    )
    const res = await handler(req())
    const collected: string[] = []
    res.headers.forEach((v, k) => {
      if (k.toLowerCase() === 'www-authenticate') collected.push(v)
    })
    expect(collected).toHaveLength(1)
  })
})

describe('createAuth — fail-forward on scheme throw', () => {
  it('skips a throwing scheme and continues to the next', async () => {
    const auth = createAuth<User>({ onError: () => {} })
    const handler = auth.authenticate(
      [
        schemeThatThrows(new Error('db is down')),
        schemeThatSucceeds(),
      ],
      async () => new Response('recovered'),
    )
    const res = await handler(req())
    expect(res.status).toBe(200)
    expect(await res.text()).toBe('recovered')
  })

  it('a throwing scheme does not contribute a challenge to 401', async () => {
    const auth = createAuth<User>({ onError: () => {} })
    const handler = auth.authenticate(
      [
        schemeThatThrows(new Error('boom')),
        schemeThatFails({ scheme: 'Basic', params: { realm: 'a' } }),
      ],
      async () => new Response('x'),
    )
    const res = await handler(req())
    expect(res.status).toBe(401)
    expect(res.headers.get('WWW-Authenticate')).toBe('Basic realm="a"')
  })

  it('invokes user onError with scheme, error, and request', async () => {
    const onError = vi.fn()
    const auth = createAuth<User>({ onError })
    const boom = new Error('boom')
    const throwingScheme = schemeThatThrows(boom)
    const request = req()
    const handler = auth.authenticate(
      [throwingScheme, schemeThatSucceeds()],
      async () => new Response('ok'),
    )
    await handler(request)
    expect(onError).toHaveBeenCalledTimes(1)
    expect(onError).toHaveBeenCalledWith({
      scheme: throwingScheme,
      error: boom,
      request,
    })
  })

  it('swallows throws from the onError hook itself', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const auth = createAuth<User>({
      onError: () => {
        throw new Error('logger crashed')
      },
    })
    const handler = auth.authenticate(
      [schemeThatThrows(new Error('boom')), schemeThatSucceeds()],
      async () => new Response('still fine'),
    )
    const res = await handler(req())
    expect(res.status).toBe(200)
    expect(warnSpy).toHaveBeenCalled()
    warnSpy.mockRestore()
  })
})

describe('createAuth — default onError', () => {
  let errorSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
  })

  afterEach(() => {
    errorSpy.mockRestore()
  })

  it('logs to console.error when no onError is configured', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [schemeThatThrows(new Error('boom')), schemeThatSucceeds()],
      async () => new Response('ok'),
    )
    await handler(req())
    expect(errorSpy).toHaveBeenCalledTimes(1)
  })
})

describe('createAuth — AuthorizationError → 403', () => {
  it('returns 403 when downstream throws AuthorizationError', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [schemeThatSucceeds()],
      async () => {
        throw new AuthorizationError()
      },
    )
    const res = await handler(req())
    expect(res.status).toBe(403)
  })

  it('includes WWW-Authenticate when the successful scheme translates the error', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [bearerLike('api')],
      async () => {
        throw new AuthorizationError({ requiredScope: ['admin', 'write'] })
      },
    )
    const res = await handler(req())
    expect(res.status).toBe(403)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin write"',
    )
  })

  it('omits WWW-Authenticate when the scheme returns undefined from the translator', async () => {
    const noTranslate: Scheme<User, unknown> = {
      authenticate: async () => ({ status: 'success', subject: alice }),
      challengeForAuthorizationError: () => undefined,
    }
    const auth = createAuth<User>()
    const handler = auth.authenticate([noTranslate], async () => {
      throw new AuthorizationError()
    })
    const res = await handler(req())
    expect(res.status).toBe(403)
    expect(res.headers.get('WWW-Authenticate')).toBe(null)
  })

  it('omits WWW-Authenticate when the scheme has no translator', async () => {
    const bareSuccess: Scheme<User, unknown> = {
      authenticate: async () => ({ status: 'success', subject: alice }),
    }
    const auth = createAuth<User>()
    const handler = auth.authenticate([bareSuccess], async () => {
      throw new AuthorizationError()
    })
    const res = await handler(req())
    expect(res.status).toBe(403)
    expect(res.headers.get('WWW-Authenticate')).toBe(null)
  })

  it('rethrows non-AuthorizationError from downstream handler', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate([schemeThatSucceeds()], async () => {
      throw new Error('unrelated crash')
    })
    await expect(handler(req())).rejects.toThrow('unrelated crash')
  })
})

describe('createAuth — ALS context', () => {
  it('exposes subject, scheme, and metadata inside the handler', async () => {
    const scheme = schemeThatSucceeds(alice, { scope: ['read'] })
    const auth = createAuth<User>()
    let observed: {
      subject: User
      scheme: unknown
      metadata: unknown
    } | null = null
    const handler = auth.authenticate([scheme], async () => {
      observed = {
        subject: auth.getSubject(),
        scheme: auth.getScheme(),
        metadata: auth.getMetadata(),
      }
      return new Response('ok')
    })
    await handler(req())
    expect(observed).not.toBeNull()
    expect(observed!.subject).toBe(alice)
    expect(observed!.scheme).toBe(scheme)
    expect(observed!.metadata).toEqual({ scope: ['read'] })
  })

  it('preserves context across await boundaries', async () => {
    const auth = createAuth<User>()
    let observed: User | null = null
    const handler = auth.authenticate([schemeThatSucceeds()], async () => {
      await new Promise((r) => setTimeout(r, 5))
      await new Promise((r) => setImmediate(r))
      observed = auth.getSubject()
      return new Response('ok')
    })
    await handler(req())
    expect(observed).toBe(alice)
  })

  it('isolates contexts between concurrent requests', async () => {
    const auth = createAuth<User>()
    const bob: User = { id: 'b1', name: 'Bob' }
    function schemeFor(user: User): Scheme<User, unknown> {
      return {
        authenticate: async () => ({ status: 'success', subject: user }),
      }
    }
    const handlerA = auth.authenticate([schemeFor(alice)], async () => {
      await new Promise((r) => setTimeout(r, 10))
      return new Response(auth.getSubject().id)
    })
    const handlerB = auth.authenticate([schemeFor(bob)], async () => {
      await new Promise((r) => setTimeout(r, 5))
      return new Response(auth.getSubject().id)
    })
    const [ra, rb] = await Promise.all([handlerA(req()), handlerB(req())])
    expect(await ra.text()).toBe('a1')
    expect(await rb.text()).toBe('b1')
  })

  it('throws when getters are called outside an authenticated handler', () => {
    const auth = createAuth<User>()
    expect(() => auth.getSubject()).toThrow(/no auth context/)
    expect(() => auth.getScheme()).toThrow(/no auth context/)
    expect(() => auth.getMetadata()).toThrow(/no auth context/)
  })
})

describe('createAuth — middleware form', () => {
  it('invokes next() when a scheme succeeds', async () => {
    const auth = createAuth<User>()
    const mw = auth.middleware([schemeThatSucceeds()])
    const nextRes = new Response('downstream', { status: 200 })
    const res = await mw(req(), async () => nextRes)
    expect(res.status).toBe(200)
    expect(await res.text()).toBe('downstream')
  })

  it('returns 401 without calling next() when all schemes fail', async () => {
    const auth = createAuth<User>()
    const nextSpy = vi.fn(async () => new Response('nope'))
    const mw = auth.middleware([
      schemeThatFails({ scheme: 'Bearer', params: { realm: 'api' } }),
    ])
    const res = await mw(req(), nextSpy)
    expect(res.status).toBe(401)
    expect(nextSpy).not.toHaveBeenCalled()
  })

  it('translates AuthorizationError thrown from downstream via next()', async () => {
    const auth = createAuth<User>()
    const mw = auth.middleware([bearerLike('api')])
    const res = await mw(req(), async () => {
      throw new AuthorizationError({ requiredScope: ['write'] })
    })
    expect(res.status).toBe(403)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="write"',
    )
  })

  it('preserves ALS context so getSubject works inside next()', async () => {
    const auth = createAuth<User>()
    const mw = auth.middleware([schemeThatSucceeds()])
    let observed: User | null = null
    const res = await mw(req(), async () => {
      observed = auth.getSubject()
      return new Response('ok')
    })
    expect(res.status).toBe(200)
    expect(observed).toBe(alice)
  })
})
