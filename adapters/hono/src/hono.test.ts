import { AuthorizationError, createAuth } from '@keycardai/authenticate'
import type { Scheme, SchemeResult } from '@keycardai/authenticate'
import { Hono } from 'hono'
import { describe, expect, it } from 'vitest'
import { authenticate, fromMiddleware } from './hono.js'

type User = { id: string; name: string }
const alice: User = { id: 'a1', name: 'Alice' }

function schemeThatSucceeds(subject: User = alice): Scheme<User, unknown> {
  return {
    authenticate: async (): Promise<SchemeResult<User, unknown>> => ({
      status: 'success',
      subject,
    }),
  }
}

function schemeThatFails(realm: string): Scheme<User, unknown> {
  return {
    authenticate: async () => ({
      status: 'fail',
      challenge: { scheme: 'Bearer', params: { realm } },
    }),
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

describe('hono adapter — happy path', () => {
  it('runs downstream Hono handlers when a scheme succeeds', async () => {
    const auth = createAuth<User>()
    const app = new Hono()
    app.use(authenticate(auth, [schemeThatSucceeds()]))
    app.get('/me', (c) =>
      c.json({ id: auth.getSubject().id, name: auth.getSubject().name }),
    )
    const res = await app.request('/me')
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ id: 'a1', name: 'Alice' })
  })

  it('preserves ALS context inside async Hono handlers', async () => {
    const auth = createAuth<User>()
    const app = new Hono()
    app.use(authenticate(auth, [schemeThatSucceeds()]))
    app.get('/me', async (c) => {
      await new Promise((r) => setTimeout(r, 5))
      return c.text(auth.getSubject().id)
    })
    const res = await app.request('/me')
    expect(await res.text()).toBe('a1')
  })
})

describe('hono adapter — 401 short-circuit', () => {
  it('returns 401 with WWW-Authenticate and does not run downstream', async () => {
    const auth = createAuth<User>()
    const app = new Hono()
    let ranHandler = false
    app.use(
      authenticate(auth, [
        schemeThatFails('api'),
        schemeThatFails('admin'),
      ]),
    )
    app.get('/me', (c) => {
      ranHandler = true
      return c.text('nope')
    })
    const res = await app.request('/me')
    expect(res.status).toBe(401)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", Bearer realm="admin"',
    )
    expect(ranHandler).toBe(false)
  })
})

describe('hono adapter — 403 translation', () => {
  it('translates AuthorizationError from Hono handler into 403 with challenge', async () => {
    const auth = createAuth<User>()
    const app = new Hono()
    app.use(authenticate(auth, [bearerLike('api')]))
    app.get('/admin', () => {
      throw new AuthorizationError({ requiredScope: ['admin'] })
    })
    const res = await app.request('/admin')
    expect(res.status).toBe(403)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin"',
    )
  })

  it('lets non-AuthorizationError throws propagate to Hono', async () => {
    const auth = createAuth<User>()
    const app = new Hono()
    app.use(authenticate(auth, [schemeThatSucceeds()]))
    app.onError((err, c) => c.text(`caught: ${err.message}`, 500))
    app.get('/boom', () => {
      throw new Error('handler crashed')
    })
    const res = await app.request('/boom')
    expect(res.status).toBe(500)
    expect(await res.text()).toBe('caught: handler crashed')
  })
})

describe('hono adapter — fromMiddleware', () => {
  it('accepts a raw middleware from auth.middleware() and adapts it', async () => {
    const auth = createAuth<User>()
    const mw = auth.middleware([schemeThatSucceeds()])
    const app = new Hono()
    app.use(fromMiddleware(mw))
    app.get('/me', (c) => c.text(auth.getSubject().id))
    const res = await app.request('/me')
    expect(res.status).toBe(200)
    expect(await res.text()).toBe('a1')
  })
})

describe('hono adapter — route-level middleware', () => {
  it('works when applied to a single route rather than app-wide', async () => {
    const auth = createAuth<User>()
    const app = new Hono()
    app.get('/public', (c) => c.text('public'))
    app.get(
      '/private',
      authenticate(auth, [schemeThatSucceeds()]),
      (c) => c.text(auth.getSubject().id),
    )
    const pub = await app.request('/public')
    const priv = await app.request('/private')
    expect(await pub.text()).toBe('public')
    expect(await priv.text()).toBe('a1')
  })

  it('leaves other routes uneffected when scheme fails on a protected one', async () => {
    const auth = createAuth<User>()
    const app = new Hono()
    app.get('/public', (c) => c.text('public'))
    app.get(
      '/private',
      authenticate(auth, [schemeThatFails('api')]),
      (c) => c.text('private'),
    )
    const pub = await app.request('/public')
    const priv = await app.request('/private')
    expect(pub.status).toBe(200)
    expect(priv.status).toBe(401)
  })
})
