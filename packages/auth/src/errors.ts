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
