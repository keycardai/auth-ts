import { AsyncLocalStorage } from 'node:async_hooks'
import { composeChallenges } from './challenge.js'
import { AuthorizationError } from './errors.js'
import type {
  Auth,
  AuthErrorEvent,
  Challenge,
  CreateAuthOptions,
  Handler,
  Middleware,
  Scheme,
} from './types.js'

type StoreEntry<TSubject> = {
  subject: TSubject
  scheme: Scheme<TSubject, unknown>
  metadata: unknown
}

export function createAuth<TSubject>(
  options: CreateAuthOptions = {},
): Auth<TSubject> {
  const store = new AsyncLocalStorage<StoreEntry<TSubject>>()
  const onError = options.onError ?? defaultOnError

  async function run(
    schemes: readonly Scheme<TSubject, any>[],
    req: Request,
    handler: Handler,
  ): Promise<Response> {
    const challenges: Challenge[] = []

    for (const scheme of schemes) {
      let result
      try {
        result = await scheme.authenticate(req)
      } catch (error) {
        safeInvokeOnError(onError, {
          scheme: scheme as Scheme<unknown, unknown>,
          error,
          request: req,
        })
        continue
      }

      if (result.status === 'success') {
        const entry: StoreEntry<TSubject> = {
          subject: result.subject,
          scheme: scheme as Scheme<TSubject, unknown>,
          metadata: result.metadata,
        }
        return store.run(entry, async () => {
          try {
            return await handler(req)
          } catch (err) {
            if (err instanceof AuthorizationError) {
              return authorizationResponse(err, entry.scheme)
            }
            throw err
          }
        })
      }

      challenges.push(result.challenge)
    }

    return unauthenticatedResponse(challenges)
  }

  const authenticate: Auth<TSubject>['authenticate'] =
    (schemes, handler) => (req) => run(schemes, req, handler)

  const middleware: Auth<TSubject>['middleware'] =
    (schemes) => (req, next) => run(schemes, req, () => next())

  function getEntry(): StoreEntry<TSubject> {
    const entry = store.getStore()
    if (entry === undefined) {
      throw new Error(
        'no auth context — this getter must be called inside an authenticated handler',
      )
    }
    return entry
  }

  return {
    authenticate,
    middleware,
    getSubject: () => getEntry().subject,
    getScheme: () => getEntry().scheme,
    getMetadata: <T = unknown>() => getEntry().metadata as T | undefined,
  }
}

function unauthenticatedResponse(challenges: readonly Challenge[]): Response {
  const headers = new Headers()
  if (challenges.length > 0) {
    headers.set('WWW-Authenticate', composeChallenges(challenges))
  }
  return new Response(null, { status: 401, headers })
}

function authorizationResponse(
  err: AuthorizationError,
  scheme: Scheme<unknown, unknown>,
): Response {
  const headers = new Headers()
  const challenge = scheme.challengeForAuthorizationError?.(err)
  if (challenge) {
    headers.set('WWW-Authenticate', composeChallenges([challenge]))
  }
  return new Response(null, { status: 403, headers })
}

function defaultOnError(event: AuthErrorEvent): void {
  console.error(
    '[@keycardai/authenticate] scheme threw during authentication:',
    event.error,
  )
}

function safeInvokeOnError(
  hook: (event: AuthErrorEvent) => void,
  event: AuthErrorEvent,
): void {
  try {
    hook(event)
  } catch (err) {
    console.warn('[@keycardai/authenticate] onError hook threw:', err)
  }
}
