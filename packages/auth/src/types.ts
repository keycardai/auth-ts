import type { AuthorizationError } from './errors.js'

export type Handler = (req: Request) => Response | Promise<Response>

export type Challenge = {
  scheme: string
  params?: Record<string, string>
  token68?: string
}

export type FailCause =
  | 'no-credentials'
  | 'invalid-credentials'
  | 'expired'
  | { kind: string }

export type SchemeResult<TSubject, TContext = void> =
  | { status: 'success'; subject: TSubject; context?: TContext }
  | { status: 'fail'; challenge: Challenge; cause?: FailCause }

export type VerifyContext = { req: Request }

export type Verified<TSubject, TContext = void> =
  | TSubject
  | null
  | undefined
  | { subject: TSubject; context?: TContext }

export type Scheme<TSubject, TContext = void> = {
  authenticate(req: Request): Promise<SchemeResult<TSubject, TContext>>
  challengeForAuthorizationError?(
    err: AuthorizationError,
  ): Challenge | undefined
}

export type AuthErrorEvent = {
  scheme: Scheme<unknown, unknown>
  error: unknown
  request: Request
}

export type CreateAuthOptions = {
  onError?: (event: AuthErrorEvent) => void
}

export type Auth<TSubject> = {
  authenticate(
    schemes: readonly Scheme<TSubject, any>[],
    handler: Handler,
  ): Handler
  getSubject(): TSubject
  getScheme(): Scheme<TSubject, unknown>
  getContext<T = unknown>(): T | undefined
}
