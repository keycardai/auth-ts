import { AuthorizationError, createAuth } from '@keycardai/authenticate'
import type { Scheme, SchemeResult } from '@keycardai/authenticate'
import { H3 } from 'h3'
import { describe, expect, it } from 'vitest'
import { authenticate, fromMiddleware } from './h3.js'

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

describe('h3 adapter — happy path', () => {
  it('runs downstream handlers when a scheme succeeds', async () => {
    const auth = createAuth<User>()
    const app = new H3()
    app.use(authenticate(auth, [schemeThatSucceeds()]))
    app.on('GET', '/me', () => ({
      id: auth.getSubject().id,
      name: auth.getSubject().name,
    }))
    const res = await app.request('/me')
    expect(res.status).toBe(200)
    expect(await res.json()).toEqual({ id: 'a1', name: 'Alice' })
  })

  it('preserves ALS context across async in handlers', async () => {
    const auth = createAuth<User>()
    const app = new H3()
    app.use(authenticate(auth, [schemeThatSucceeds()]))
    app.on('GET', '/me', async () => {
      await new Promise((r) => setTimeout(r, 5))
      return auth.getSubject().id
    })
    const res = await app.request('/me')
    expect(await res.text()).toBe('a1')
  })
})

describe('h3 adapter — 401 short-circuit', () => {
  it('returns 401 with WWW-Authenticate and skips the handler', async () => {
    const auth = createAuth<User>()
    const app = new H3()
    let ranHandler = false
    app.use(
      authenticate(auth, [
        schemeThatFails('api'),
        schemeThatFails('admin'),
      ]),
    )
    app.on('GET', '/me', () => {
      ranHandler = true
      return 'nope'
    })
    const res = await app.request('/me')
    expect(res.status).toBe(401)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", Bearer realm="admin"',
    )
    expect(ranHandler).toBe(false)
  })
})

describe('h3 adapter — 403 translation', () => {
  it('translates AuthorizationError from a handler into 403 with challenge', async () => {
    const auth = createAuth<User>()
    const app = new H3()
    app.use(authenticate(auth, [bearerLike('api')]))
    app.on('GET', '/admin', () => {
      throw new AuthorizationError({ requiredScope: ['admin'] })
    })
    const res = await app.request('/admin')
    expect(res.status).toBe(403)
    expect(res.headers.get('WWW-Authenticate')).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin"',
    )
  })

  it('lets non-AuthorizationError throws propagate to H3 (500)', async () => {
    const auth = createAuth<User>({ onError: () => {} })
    const app = new H3({ silent: true })
    app.use(authenticate(auth, [schemeThatSucceeds()]))
    app.on('GET', '/boom', () => {
      throw new Error('handler crashed')
    })
    const res = await app.request('/boom')
    expect(res.status).toBe(500)
  })
})

describe('h3 adapter — fromMiddleware', () => {
  it('accepts a raw middleware from auth.middleware() and adapts it', async () => {
    const auth = createAuth<User>()
    const mw = auth.middleware([schemeThatSucceeds()])
    const app = new H3()
    app.use(fromMiddleware(mw))
    app.on('GET', '/me', () => auth.getSubject().id)
    const res = await app.request('/me')
    expect(res.status).toBe(200)
    expect(await res.text()).toBe('a1')
  })
})

describe('h3 adapter — route-level middleware', () => {
  it('protects one route while leaving others public', async () => {
    const auth = createAuth<User>()
    const app = new H3()
    app.on('GET', '/public', () => 'public')
    app.on('GET', '/private', () => auth.getSubject().id, {
      middleware: [authenticate(auth, [schemeThatSucceeds()])],
    })
    const pub = await app.request('/public')
    const priv = await app.request('/private')
    expect(await pub.text()).toBe('public')
    expect(await priv.text()).toBe('a1')
  })

  it('leaves public routes untouched when scheme fails on a protected one', async () => {
    const auth = createAuth<User>()
    const app = new H3()
    app.on('GET', '/public', () => 'public')
    app.on('GET', '/private', () => 'never', {
      middleware: [authenticate(auth, [schemeThatFails('api')])],
    })
    const pub = await app.request('/public')
    const priv = await app.request('/private')
    expect(pub.status).toBe(200)
    expect(priv.status).toBe(401)
  })
})
