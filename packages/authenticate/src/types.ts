import type { AuthorizationError } from './errors.js'

export type Handler = (req: Request) => Response | Promise<Response>

export type Middleware = (
  req: Request,
  next: () => Promise<Response>,
) => Promise<Response>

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

export type SchemeResult<TSubject, TMetadata = void> =
  | { status: 'success'; subject: TSubject; metadata?: TMetadata }
  | { status: 'fail'; challenge: Challenge; cause?: FailCause }

export type VerifyContext = { req: Request }

export type Verified<TSubject, TMetadata = void> =
  | TSubject
  | null
  | { subject: TSubject; metadata?: TMetadata }

export type Scheme<TSubject, TMetadata = void> = {
  authenticate(req: Request): Promise<SchemeResult<TSubject, TMetadata>>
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
  middleware(schemes: readonly Scheme<TSubject, any>[]): Middleware
  getSubject(): TSubject
  getScheme(): Scheme<TSubject, unknown>
  getMetadata<T = unknown>(): T | undefined
}
