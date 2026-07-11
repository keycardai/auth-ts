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

async function catchThrown<T>(promise: Promise<T>): Promise<unknown> {
  try {
    await promise
    throw new Error('expected promise to throw')
  } catch (err) {
    return err
  }
}

describe('bearer — request parsing', () => {
  it('throws UnauthorizedError with cause=no-credentials when Authorization header is missing', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => alice,
    })
    const err = await catchThrown(scheme.authenticate(bearerReq()))
    expect(err).toBeInstanceOf(UnauthorizedError)
    expect((err as UnauthorizedError).reason?.cause).toBe('no-credentials')
  })

  it('throws with cause=no-credentials when Authorization uses a different scheme', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => alice,
    })
    const err = await catchThrown(
      scheme.authenticate(bearerReq('Basic dXNlcjpwYXNz')),
    )
    expect(err).toBeInstanceOf(UnauthorizedError)
    expect((err as UnauthorizedError).reason?.cause).toBe('no-credentials')
  })

  it('throws with cause=invalid-credentials when token is empty', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => alice,
    })
    const err = await catchThrown(
      scheme.authenticate(bearerReq('Bearer ')),
    )
    expect(err).toBeInstanceOf(UnauthorizedError)
    expect((err as UnauthorizedError).reason?.cause).toBe(
      'invalid-credentials',
    )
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

  it('throws with cause=invalid-credentials when verify returns null', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => null,
    })
    const err = await catchThrown(
      scheme.authenticate(bearerReq('Bearer bad')),
    )
    expect(err).toBeInstanceOf(UnauthorizedError)
    expect((err as UnauthorizedError).reason?.cause).toBe(
      'invalid-credentials',
    )
  })

  it('throws with cause=invalid-credentials when verify returns undefined', async () => {
    const scheme = bearer<User>({
      realm: 'api',
      verify: async () => undefined,
    })
    const err = await catchThrown(
      scheme.authenticate(bearerReq('Bearer bad')),
    )
    expect(err).toBeInstanceOf(UnauthorizedError)
    expect((err as UnauthorizedError).reason?.cause).toBe(
      'invalid-credentials',
    )
  })
})

describe('bearer — verify throws', () => {
  it('lets unexpected thrown errors propagate to the middleware', async () => {
    const scheme = bearer<User>({
      verify: async () => {
        throw new Error('db down')
      },
    })
    await expect(scheme.authenticate(bearerReq('Bearer x'))).rejects.toThrow(
      'db down',
    )
  })

  it('lets a user-thrown UnauthorizedError propagate to the middleware', async () => {
    const scheme = bearer<User>({
      verify: async () => {
        throw new UnauthorizedError({ message: 'token expired' })
      },
    })
    const err = await catchThrown(
      scheme.authenticate(bearerReq('Bearer x')),
    )
    expect(err).toBeInstanceOf(UnauthorizedError)
    expect((err as UnauthorizedError).reason?.message).toBe('token expired')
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
    const challenge = scheme.challenge!(new ForbiddenError())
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

  it('emits bare Bearer challenge (no error param) for 401 + no-credentials', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    const challenge = scheme.challenge!(
      new UnauthorizedError({ cause: 'no-credentials' }),
    )
    expect(challenge).toEqual({
      scheme: 'Bearer',
      params: { realm: 'api' },
    })
  })

  it('emits invalid_token for 401 without a no-credentials cause', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    const challenge = scheme.challenge!(
      new UnauthorizedError({ cause: 'invalid-credentials' }),
    )
    expect(challenge).toEqual({
      scheme: 'Bearer',
      params: { realm: 'api', error: 'invalid_token' },
    })
  })

  it('surfaces UnauthorizedError message as error_description', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    const challenge = scheme.challenge!(
      new UnauthorizedError({
        cause: 'expired',
        message: 'token expired',
      }),
    )
    expect(challenge).toEqual({
      scheme: 'Bearer',
      params: {
        realm: 'api',
        error: 'invalid_token',
        error_description: 'token expired',
      },
    })
  })

  it('returns undefined for AuthError statuses it does not recognize', () => {
    const scheme = bearer<User>({ realm: 'api', verify: async () => alice })
    // 402 (Payment Required) — not a Bearer challenge status
    const challenge = scheme.challenge!(new AuthError(402))
    expect(challenge).toBeUndefined()
  })
})
