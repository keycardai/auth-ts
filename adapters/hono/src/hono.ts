import { AuthorizationError } from '@keycardai/authenticate'
import type { Auth, Middleware, Scheme } from '@keycardai/authenticate'
import type { MiddlewareHandler } from 'hono'

export function authenticate<TSubject>(
  auth: Auth<TSubject>,
  schemes: readonly Scheme<TSubject, any>[],
): MiddlewareHandler {
  return fromMiddleware(auth.middleware(schemes))
}

export function fromMiddleware(mw: Middleware): MiddlewareHandler {
  return async (c, next) => {
    const response = await mw(c.req.raw, async () => {
      await next()
      if (c.error instanceof AuthorizationError) {
        throw c.error
      }
      return c.res
    })
    c.res = response
    return response
  }
}
