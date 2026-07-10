import {
  AuthorizationError,
  composeChallenges,
} from '@keycardai/auth'
import type { Auth, Scheme } from '@keycardai/auth'
import type {
  ErrorRequestHandler,
  Request as ExpressRequest,
  RequestHandler,
  Response as ExpressResponse,
} from 'express'

export function authenticate<TSubject>(
  auth: Auth<TSubject>,
  schemes: readonly Scheme<TSubject, any>[],
): RequestHandler {
  return (expressReq, expressRes, expressNext) => {
    const webRequest = toWebRequest(expressReq)
    let didPassthrough = false

    const handler = auth.authenticate(schemes, () => {
      didPassthrough = true
      return new Promise<Response>((resolve) => {
        const settle = () =>
          resolve(new Response(null, { status: expressRes.statusCode }))
        expressRes.on('finish', settle)
        expressRes.on('close', settle)
        expressNext()
      })
    })

    Promise.resolve(handler(webRequest))
      .then((response) => {
        if (didPassthrough) return
        writeResponseToExpress(response, expressRes)
      })
      .catch((err) => expressNext(err))
  }
}

export function authorizationErrorHandler<TSubject>(
  auth: Auth<TSubject>,
): ErrorRequestHandler {
  return (err, _req, res, next) => {
    if (!(err instanceof AuthorizationError)) return next(err)

    let scheme: Scheme<TSubject, unknown> | undefined
    try {
      scheme = auth.getScheme()
    } catch {
      // ALS scope lost — no scheme available for challenge translation
    }

    const challenge = scheme?.challengeForAuthorizationError?.(err)
    res.status(403)
    if (challenge) {
      res.setHeader('WWW-Authenticate', composeChallenges([challenge]))
    }
    res.end()
  }
}

function toWebRequest(req: ExpressRequest): Request {
  const protocol = req.protocol || 'http'
  const host = req.get('host') || 'localhost'
  const path = req.originalUrl || req.url || '/'
  const url = `${protocol}://${host}${path}`

  const headers = new Headers()
  for (const [key, value] of Object.entries(req.headers)) {
    if (value === undefined) continue
    if (Array.isArray(value)) {
      for (const v of value) headers.append(key, v)
    } else {
      headers.set(key, value)
    }
  }

  return new Request(url, { method: req.method, headers })
}

function writeResponseToExpress(
  response: Response,
  res: ExpressResponse,
): void {
  res.status(response.status)
  response.headers.forEach((value, key) => {
    res.setHeader(key, value)
  })
  res.end()
}
