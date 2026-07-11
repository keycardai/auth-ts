import type { AuthError } from './errors.js'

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
  /**
   * Authenticate the request.
   *
   * Return values:
   * - `{ status: 'success', subject, context? }` — authentication succeeded.
   * - `{ status: 'fail', challenge, cause? }` — authentication failed;
   *   the challenge contributes to the aggregate WWW-Authenticate.
   * - `undefined` — fast-path "no credentials attempted" (missing header,
   *   wrong scheme). Equivalent to throwing
   *   `UnauthorizedError({ cause: 'no-credentials' })`, but without the
   *   allocation and stack-unwind cost. The middleware invokes
   *   `challenge(err)` with a synthetic no-credentials error to build
   *   the challenge contribution.
   *
   * Throw an `AuthError` (4xx) to signal richer failure — the middleware
   * catches, calls `challenge(err)`, and continues iteration.
   */
  authenticate(
    req: Request,
  ): Promise<SchemeResult<TSubject, TContext> | undefined>
  challenge?(err: AuthError): Challenge | undefined
}

export type SchemeErrorEvent = {
  scheme: Scheme<unknown, unknown>
  error: unknown
  request: Request
}

export type CreateAuthOptions = {
  onError?: (event: SchemeErrorEvent) => void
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
