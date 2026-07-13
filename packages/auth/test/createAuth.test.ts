import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { challengeResponse } from '../src/challenge.js'
import { createAuth } from '../src/createAuth.js'
import {
  AuthError,
  BadRequestError,
  ForbiddenError,
  UnauthorizedError,
} from '../src/errors.js'
import type { Challenge, Scheme, SchemeResult } from '../src/types.js'

type User = { id: string; name: string }
const alice: User = { id: 'a1', name: 'Alice' }

function schemeThatSucceeds(
  subject: User = alice,
  context?: unknown,
): Scheme<User, unknown> {
  return {
    authenticate: async (): Promise<SchemeResult<User, unknown>> =>
      context === undefined ? { subject } : { subject, context },
  }
}

function schemeThatFails(challenge: Challenge): Scheme<User, unknown> {
  // Fast-path: return undefined (no credentials attempted) and let
  // challenge() supply the Response the test expects on the aggregate.
  return {
    authenticate: async () => undefined,
    challenge: () => challengeResponse([challenge]),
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
    authenticate: async () => ({ subject: alice }),
    challenge: (err) => {
      if (err.status === 401) {
        return challengeResponse([
          { scheme: 'Bearer', params: { realm, error: 'invalid_token' } },
        ])
      }
      if (err.status === 403) {
        const scope = (err as { scope?: string[] }).scope
        return challengeResponse(
          [
            {
              scheme: 'Bearer',
              params: {
                realm,
                error: 'insufficient_scope',
                ...(scope ? { scope: scope.join(' ') } : {}),
              },
            },
          ],
          { status: 403 },
        )
      }
      return undefined
    },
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
    const laterSpy = vi.fn(
      async () => undefined,
    ) as Scheme<User, unknown>['authenticate']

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

describe('createAuth — undefined-return fast path (no credentials)', () => {
  it('passes a 401 AuthError with no code to scheme.challenge()', async () => {
    let received: { status?: number; code?: unknown } = {}
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: (err) => {
        received = { status: err.status, code: err.code }
        return challengeResponse([
          { scheme: 'Bearer', params: { realm: 'api' } },
        ])
      },
    }
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [scheme],
      async () => new Response('never'),
    )
    const res = await handler(req())
    expect(res.status).toBe(401)
    expect(res.headers.get('WWW-Authenticate')).toBe('Bearer realm="api"')
    // The sentinel is a bare UnauthorizedError — status 401, no code.
    // Schemes interpret the missing code as "no credentials attempted."
    expect(received.status).toBe(401)
    expect(received.code).toBeUndefined()
  })

  it('does not invoke onError for undefined return', async () => {
    const onError = vi.fn()
    const auth = createAuth<User>({ onError })
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => undefined,
    }
    const handler = auth.authenticate(
      [scheme],
      async () => new Response('never'),
    )
    await handler(req())
    expect(onError).not.toHaveBeenCalled()
  })

  it('does not stop iteration — later schemes still run', async () => {
    const auth = createAuth<User>()
    const passing: Scheme<User, unknown> = {
      authenticate: async () => undefined,
    }
    const handler = auth.authenticate(
      [passing, schemeThatSucceeds()],
      async () => new Response('ok'),
    )
    const res = await handler(req())
    expect(res.status).toBe(200)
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

describe('createAuth — AuthError thrown from scheme.authenticate()', () => {
  it('treats 4xx AuthError as a failure, not fail-forward', async () => {
    const onError = vi.fn()
    const auth = createAuth<User>({ onError })
    const scheme = bearerLike('api')
    // Override authenticate to throw UnauthorizedError (as if verify did)
    const throwing: Scheme<User, unknown> = {
      ...scheme,
      authenticate: async () => {
        throw new UnauthorizedError()
      },
    }
    const handler = auth.authenticate(
      [throwing],
      async () => new Response('never'),
    )
    const res = await handler(req())
    expect(res.status).toBe(401)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", error="invalid_token"',
    )
    // onError must NOT fire — 4xx is intentional, not unexpected
    expect(onError).not.toHaveBeenCalled()
  })

  it('accepts other 4xx codes (e.g. 400 BadRequest)', async () => {
    const onError = vi.fn()
    const auth = createAuth<User>({ onError })
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new BadRequestError()
      },
      // no challenge translator for 400 — contributes nothing
    }
    const handler = auth.authenticate(
      [scheme],
      async () => new Response('never'),
    )
    const res = await handler(req())
    expect(res.status).toBe(401)
    expect(onError).not.toHaveBeenCalled()
  })

  it("uses the successful-scheme's challenge output for the aggregate 401", async () => {
    // 4xx from one scheme, another scheme fails via normal fail result —
    // both contribute to the aggregate.
    const auth = createAuth<User>()
    const throwing: Scheme<User, unknown> = {
      ...bearerLike('bearer-realm'),
      authenticate: async () => {
        throw new UnauthorizedError()
      },
    }
    const handler = auth.authenticate(
      [
        throwing,
        schemeThatFails({ scheme: 'Basic', params: { realm: 'basic' } }),
      ],
      async () => new Response('never'),
    )
    const res = await handler(req())
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="bearer-realm", error="invalid_token", Basic realm="basic"',
    )
  })

  it('fails forward (invokes onError) when AuthError has a 5xx status', async () => {
    const onError = vi.fn()
    const auth = createAuth<User>({ onError })
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new AuthError(undefined, { status: 503 })
      },
    }
    const handler = auth.authenticate(
      [scheme, schemeThatSucceeds()],
      async () => new Response('ok'),
    )
    const res = await handler(req())
    expect(res.status).toBe(200)
    expect(onError).toHaveBeenCalledTimes(1)
  })
})

describe('createAuth — duck-typed AuthError interop', () => {
  it('accepts a third-party error that has status but does not extend AuthError', async () => {
    class ThirdPartyError extends Error {
      readonly status = 401
    }
    const auth = createAuth<User>({ onError: vi.fn() })
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new ThirdPartyError('nope')
      },
      challenge: (err) =>
        err.status === 401
          ? challengeResponse([
              {
                scheme: 'Bearer',
                params: { realm: 'api', error: 'invalid_token' },
              },
            ])
          : undefined,
    }
    const handler = auth.authenticate(
      [scheme],
      async () => new Response('never'),
    )
    const res = await handler(req())
    expect(res.status).toBe(401)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", error="invalid_token"',
    )
  })

  it('accepts a plain object thrown with a status property', async () => {
    const auth = createAuth<User>({ onError: vi.fn() })
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        // biome-ignore lint/suspicious/noExplicitAny: intentional
        throw { status: 401 } as any
      },
    }
    const handler = auth.authenticate(
      [scheme],
      async () => new Response('never'),
    )
    const res = await handler(req())
    expect(res.status).toBe(401)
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

describe('createAuth — AuthError from downstream', () => {
  it('returns 403 when downstream throws ForbiddenError', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [schemeThatSucceeds()],
      async () => {
        throw new ForbiddenError()
      },
    )
    const res = await handler(req())
    expect(res.status).toBe(403)
  })

  it("uses the error's status for the response (e.g. 401)", async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [schemeThatSucceeds()],
      async () => {
        throw new UnauthorizedError()
      },
    )
    const res = await handler(req())
    expect(res.status).toBe(401)
  })

  it('includes WWW-Authenticate when the successful scheme translates the error', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate(
      [bearerLike('api')],
      async () => {
        throw new ForbiddenError('admin/write scope required', {
          scope: ['admin', 'write'],
        })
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
      authenticate: async () => ({ subject: alice }),
      challenge: () => undefined,
    }
    const auth = createAuth<User>()
    const handler = auth.authenticate([noTranslate], async () => {
      throw new ForbiddenError()
    })
    const res = await handler(req())
    expect(res.status).toBe(403)
    expect(res.headers.get('WWW-Authenticate')).toBe(null)
  })

  it('omits WWW-Authenticate when the scheme has no translator', async () => {
    const bareSuccess: Scheme<User, unknown> = {
      authenticate: async () => ({ subject: alice }),
    }
    const auth = createAuth<User>()
    const handler = auth.authenticate([bareSuccess], async () => {
      throw new ForbiddenError()
    })
    const res = await handler(req())
    expect(res.status).toBe(403)
    expect(res.headers.get('WWW-Authenticate')).toBe(null)
  })

  it('rethrows non-AuthError from downstream handler', async () => {
    const auth = createAuth<User>()
    const handler = auth.authenticate([schemeThatSucceeds()], async () => {
      throw new Error('unrelated crash')
    })
    await expect(handler(req())).rejects.toThrow('unrelated crash')
  })
})

describe('createAuth — ALS context', () => {
  it('exposes subject, scheme, and context inside the handler', async () => {
    const scheme = schemeThatSucceeds(alice, { scope: ['read'] })
    const auth = createAuth<User>()
    let observed: {
      subject: User
      scheme: unknown
      context: unknown
    } | null = null
    const handler = auth.authenticate([scheme], async () => {
      observed = {
        subject: auth.getSubject(),
        scheme: auth.getScheme(),
        context: auth.getContext(),
      }
      return new Response('ok')
    })
    await handler(req())
    expect(observed).not.toBeNull()
    expect(observed!.subject).toBe(alice)
    expect(observed!.scheme).toBe(scheme)
    expect(observed!.context).toEqual({ scope: ['read'] })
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
        authenticate: async () => ({ subject: user }),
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
    expect(() => auth.getContext()).toThrow(/no auth context/)
  })
})
