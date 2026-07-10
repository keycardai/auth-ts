import { VerifyRejection } from '@keycardai/authenticate'
import { describe, expect, it, vi } from 'vitest'
import { basic } from './basic.js'

type User = { id: string; name: string }
const alice: User = { id: 'a1', name: 'Alice' }

function basicReq(headerValue?: string): Request {
  const headers: Record<string, string> = {}
  if (headerValue !== undefined) headers.authorization = headerValue
  return new Request('https://example.test/resource', { headers })
}

function encode(userPass: string): string {
  const bytes = new TextEncoder().encode(userPass)
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary)
}

describe('basic — request parsing', () => {
  it('fails with no-credentials when Authorization header is missing', async () => {
    const scheme = basic<User>({
      realm: 'api',
      verify: async () => alice,
    })
    const result = await scheme.authenticate(basicReq())
    expect(result).toEqual({
      status: 'fail',
      challenge: { scheme: 'Basic', params: { realm: 'api' } },
      cause: 'no-credentials',
    })
  })

  it('fails with no-credentials when Authorization uses a different scheme', async () => {
    const scheme = basic<User>({ verify: async () => alice })
    const result = await scheme.authenticate(basicReq('Bearer token'))
    expect(result).toMatchObject({
      status: 'fail',
      cause: 'no-credentials',
    })
  })

  it('omits realm from default challenge when realm is not configured', async () => {
    const scheme = basic<User>({ verify: async () => alice })
    const result = await scheme.authenticate(basicReq())
    expect(result).toEqual({
      status: 'fail',
      challenge: { scheme: 'Basic' },
      cause: 'no-credentials',
    })
  })

  it('surfaces charset param in challenge when configured', async () => {
    const scheme = basic<User>({
      realm: 'api',
      charset: 'UTF-8',
      verify: async () => alice,
    })
    const result = await scheme.authenticate(basicReq())
    expect(result).toEqual({
      status: 'fail',
      challenge: {
        scheme: 'Basic',
        params: { realm: 'api', charset: 'UTF-8' },
      },
      cause: 'no-credentials',
    })
  })

  it('fails with invalid-credentials when encoded payload is empty', async () => {
    const scheme = basic<User>({ verify: async () => alice })
    const result = await scheme.authenticate(basicReq('Basic '))
    expect(result).toMatchObject({
      status: 'fail',
      cause: 'invalid-credentials',
    })
  })

  it('fails with invalid-credentials when payload is not valid base64', async () => {
    const scheme = basic<User>({ verify: async () => alice })
    const result = await scheme.authenticate(basicReq('Basic !!!not-base64!!!'))
    expect(result).toMatchObject({
      status: 'fail',
      cause: 'invalid-credentials',
    })
  })

  it('fails with invalid-credentials when decoded payload has no colon', async () => {
    const scheme = basic<User>({ verify: async () => alice })
    const result = await scheme.authenticate(
      basicReq(`Basic ${encode('nocolon')}`),
    )
    expect(result).toMatchObject({
      status: 'fail',
      cause: 'invalid-credentials',
    })
  })
})

describe('basic — verify integration', () => {
  it('invokes verify with username, password, and VerifyContext', async () => {
    const verify = vi.fn(async () => alice)
    const scheme = basic<User>({ verify })
    const request = basicReq(`Basic ${encode('alice:hunter2')}`)
    await scheme.authenticate(request)
    expect(verify).toHaveBeenCalledWith('alice', 'hunter2', { req: request })
  })

  it('splits on the first colon so password may contain colons', async () => {
    const verify = vi.fn(async () => alice)
    const scheme = basic<User>({ verify })
    await scheme.authenticate(basicReq(`Basic ${encode('alice:a:b:c')}`))
    expect(verify).toHaveBeenCalledWith('alice', 'a:b:c', expect.anything())
  })

  it('decodes UTF-8 credentials correctly', async () => {
    const verify = vi.fn(async () => alice)
    const scheme = basic<User>({ verify })
    await scheme.authenticate(basicReq(`Basic ${encode('ålice:pässwörd')}`))
    expect(verify).toHaveBeenCalledWith('ålice', 'pässwörd', expect.anything())
  })

  it('succeeds when verify returns a subject directly', async () => {
    const scheme = basic<User>({ verify: async () => alice })
    const result = await scheme.authenticate(
      basicReq(`Basic ${encode('alice:pw')}`),
    )
    expect(result).toEqual({ status: 'success', subject: alice })
  })

  it('succeeds with metadata when verify returns the rich shape', async () => {
    type Meta = { roles: string[] }
    const scheme = basic<User, Meta>({
      verify: async () => ({
        subject: alice,
        metadata: { roles: ['admin'] },
      }),
    })
    const result = await scheme.authenticate(
      basicReq(`Basic ${encode('alice:pw')}`),
    )
    expect(result).toEqual({
      status: 'success',
      subject: alice,
      metadata: { roles: ['admin'] },
    })
  })

  it('fails with invalid-credentials when verify returns null', async () => {
    const scheme = basic<User>({
      realm: 'api',
      verify: async () => null,
    })
    const result = await scheme.authenticate(
      basicReq(`Basic ${encode('alice:wrong')}`),
    )
    expect(result).toEqual({
      status: 'fail',
      challenge: { scheme: 'Basic', params: { realm: 'api' } },
      cause: 'invalid-credentials',
    })
  })
})

describe('basic — verify rejections', () => {
  it('translates VerifyRejection into a fail result', async () => {
    const scheme = basic<User>({
      realm: 'api',
      verify: async () => {
        throw new VerifyRejection()
      },
    })
    const result = await scheme.authenticate(
      basicReq(`Basic ${encode('alice:pw')}`),
    )
    expect(result).toMatchObject({
      status: 'fail',
      cause: 'invalid-credentials',
    })
  })

  it('preserves the failCause from VerifyRejection', async () => {
    const scheme = basic<User>({
      verify: async () => {
        throw new VerifyRejection('expired')
      },
    })
    const result = await scheme.authenticate(
      basicReq(`Basic ${encode('alice:pw')}`),
    )
    expect(result).toMatchObject({ status: 'fail', cause: 'expired' })
  })

  it('lets non-VerifyRejection throws propagate', async () => {
    const scheme = basic<User>({
      verify: async () => {
        throw new Error('db down')
      },
    })
    await expect(
      scheme.authenticate(basicReq(`Basic ${encode('alice:pw')}`)),
    ).rejects.toThrow('db down')
  })
})

describe('basic — 403 translation', () => {
  it('does not implement challengeForAuthorizationError', () => {
    const scheme = basic<User>({ verify: async () => alice })
    expect(scheme.challengeForAuthorizationError).toBeUndefined()
  })
})
