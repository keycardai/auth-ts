import type { FailCause } from './types.js'

export type AuthorizationReason = {
  requiredScope?: string[]
  message?: string
}

export class AuthorizationError extends Error {
  readonly reason: AuthorizationReason

  constructor(reason: AuthorizationReason = {}) {
    super(reason.message ?? 'authorization required')
    this.name = 'AuthorizationError'
    this.reason = reason
  }
}

export class VerifyRejection extends Error {
  readonly failCause: FailCause | undefined

  constructor(failCause?: FailCause) {
    super('verify rejected')
    this.name = 'VerifyRejection'
    this.failCause = failCause
  }
}
