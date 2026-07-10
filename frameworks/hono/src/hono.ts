import { AuthorizationError } from '@keycardai/auth'
import type { Auth, Scheme } from '@keycardai/auth'
import type { MiddlewareHandler } from 'hono'

export function authenticate<TSubject>(
  auth: Auth<TSubject>,
  schemes: readonly Scheme<TSubject, any>[],
): MiddlewareHandler {
  return async (c, next) => {
    const handler = auth.authenticate(schemes, async () => {
      await next()
      if (c.error instanceof AuthorizationError) {
        throw c.error
      }
      return c.res
    })
    const response = await handler(c.req.raw)
    c.res = response
    return response
  }
}
