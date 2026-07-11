import {
  AuthError,
  ForbiddenError,
  UnauthorizedError,
} from '@keycardai/auth'
import { describe, expect, it, vi } from 'vitest'
import { bearer } from '../src/bearer.js'

type User = { id: string; name: string }
const alice: User = { id: 'a1', name: 'Alice' }

function bearerReq(headerValue?: string): Request {
  const headers: Record<string, string> = {}
  if (headerValue !== undefined) headers.authorization = headerValue
  return new Request('https://example.test/resource', { headers })
}

describe('bearer — request parsing', () => {
  it('fails with no-credentials when Authorization header is missing', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => alice,
    })
    const result = await scheme.authenticate(bearerReq())
    expect(result).toEqual({
      status: 'fail',
      challenge: { scheme: 'Bearer', params: { realm: 'api' } },
      cause: 'no-credentials',
    })
  })

  it('fails with no-credentials when Authorization uses a different scheme', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => alice,
    })
    const result = await scheme.authenticate(bearerReq('Basic dXNlcjpwYXNz'))
    expect(result).toMatchObject({
      status: 'fail',
      cause: 'no-credentials',
    })
  })

  it('omits realm param from default challenge when realm is not configured', async () => {
    const scheme = bearer<User>({ verify: async () => alice })
    const result = await scheme.authenticate(bearerReq())
    expect(result).toEqual({
      status: 'fail',
      challenge: { scheme: 'Bearer' },
      cause: 'no-credentials',
    })
  })

  it('fails with invalid-credentials when token is empty', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => alice,
    })
    const result = await scheme.authenticate(bearerReq('Bearer '))
    expect(result).toEqual({
      status: 'fail',
      challenge: {
        scheme: 'Bearer',
        params: { realm: 'api', error: 'invalid_token' },
      },
      cause: 'invalid-credentials',
    })
  })
})

describe('bearer — verify integration', () => {
  it('invokes verify with the token and a VerifyContext containing the request', async () => {
    const verify = vi.fn(async () => alice)
    const scheme = bearer<User>({ verify })
    const request = bearerReq('Bearer abc123')
    await scheme.authenticate(request)
    expect(verify).toHaveBeenCalledWith('abc123', { req: request })
  })

  it('trims surrounding whitespace from the token before passing to verify', async () => {
    const verify = vi.fn(async () => alice)
    const scheme = bearer<User>({ verify })
    await scheme.authenticate(bearerReq('Bearer   xyz  '))
    expect(verify).toHaveBeenCalledWith('xyz', expect.anything())
  })

  it('succeeds when verify returns a subject directly', async () => {
    const scheme = bearer<User>({ verify: async () => alice })
    const result = await scheme.authenticate(bearerReq('Bearer good'))
    expect(result).toEqual({ status: 'success', subject: alice })
  })

  it('succeeds with context when verify returns the rich shape', async () => {
    type Meta = { scope: string[] }
    const scheme = bearer<User, Meta>({
      verify: async () => ({
        subject: alice,
        context: { scope: ['read'] },
      }),
    })
    const result = await scheme.authenticate(bearerReq('Bearer good'))
    expect(result).toEqual({
      status: 'success',
      subject: alice,
      context: { scope: ['read'] },
    })
  })

  it('fails with invalid_token challenge when verify returns null', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => null,
    })
    const result = await scheme.authenticate(bearerReq('Bearer bad'))
    expect(result).toEqual({
      status: 'fail',
      challenge: {
        scheme: 'Bearer',
        params: { realm: 'api', error: 'invalid_token' },
      },
      cause: 'invalid-credentials',
    })
  })
})

describe('bearer — verify throws', () => {
  it('lets thrown errors propagate to the middleware', async () => {
    const scheme = bearer<User>({
      verify: async () => {
        throw new Error('db down')
      },
    })
    await expect(scheme.authenticate(bearerReq('Bearer x'))).rejects.toThrow(
      'db down',
    )
  })

  it('treats undefined return the same as null', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => undefined,
    })
    const result = await scheme.authenticate(bearerReq('Bearer bad'))
    expect(result).toEqual({
      status: 'fail',
      challenge: {
        scheme: 'Bearer',
        params: { realm: 'api', error: 'invalid_token' },
      },
      cause: 'invalid-credentials',
    })
  })
})

describe('bearer — challenge', () => {
  it('emits insufficient_scope with scope when requiredScope is provided', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    const challenge = scheme.challenge!(
      new ForbiddenError({ requiredScope: ['admin', 'write'] }),
    )
    expect(challenge).toEqual({
      scheme: 'Bearer',
      params: {
        realm: 'api',
        error: 'insufficient_scope',
        scope: 'admin write',
      },
    })
  })

  it('omits scope param when requiredScope is missing', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    const challenge = scheme.challenge!(
      new ForbiddenError(),
    )
    expect(challenge).toEqual({
      scheme: 'Bearer',
      params: { realm: 'api', error: 'insufficient_scope' },
    })
  })

  it('omits scope param when requiredScope is an empty array', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    const challenge = scheme.challenge!(
      new ForbiddenError({ requiredScope: [] }),
    )
    expect(challenge?.params).not.toHaveProperty('scope')
  })

  it('omits realm param when realm is not configured', () => {
    const scheme = bearer<User>({ verify: async () => alice })
    const challenge = scheme.challenge!(
      new ForbiddenError({ requiredScope: ['admin'] }),
    )
    expect(challenge?.params).not.toHaveProperty('realm')
  })

  it('emits invalid_token for UnauthorizedError (401)', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    const challenge = scheme.challenge!(new UnauthorizedError())
    expect(challenge).toEqual({
      scheme: 'Bearer',
      params: { realm: 'api', error: 'invalid_token' },
    })
  })

  it('returns undefined for AuthError statuses it does not recognize', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    // 402 (Payment Required) — not a Bearer challenge status
    const challenge = scheme.challenge!(new AuthError(402))
    expect(challenge).toBeUndefined()
  })
})
