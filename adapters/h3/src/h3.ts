import type { Auth, Middleware, Scheme } from '@keycardai/authenticate'
import { toResponse } from 'h3'
import type { Middleware as H3Middleware } from 'h3'

export function authenticate<TSubject>(
  auth: Auth<TSubject>,
  schemes: readonly Scheme<TSubject, any>[],
): H3Middleware {
  return fromMiddleware(auth.middleware(schemes))
}

export function fromMiddleware(mw: Middleware): H3Middleware {
  return async (event, next) =>
    mw(event.req, async () => toResponse(await next(), event))
}
