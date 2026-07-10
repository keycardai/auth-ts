export type {
  Handler,
  Middleware,
  Challenge,
  FailCause,
  SchemeResult,
  VerifyContext,
  Verified,
  Scheme,
  AuthErrorEvent,
  CreateAuthOptions,
  Auth,
} from './types.js'

export {
  AuthorizationError,
  VerifyRejection,
  type AuthorizationReason,
} from './errors.js'

export { createAuth } from './createAuth.js'

export {
  composeChallenges,
  formatChallenge,
  quoteString,
} from './challenge.js'
