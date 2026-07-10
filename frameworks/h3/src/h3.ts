import type { Auth, Scheme } from '@keycardai/auth'
import { toResponse } from 'h3'
import type { Middleware as H3Middleware } from 'h3'

export function authenticate<TSubject>(
  auth: Auth<TSubject>,
  schemes: readonly Scheme<TSubject, any>[],
): H3Middleware {
  return async (event, next) => {
    const handler = auth.authenticate(schemes, async () =>
      toResponse(await next(), event),
    )
    return handler(event.req)
  }
}
