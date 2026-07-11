export type {
  Handler,
  Challenge,
  FailCause,
  SchemeResult,
  VerifyContext,
  Verified,
  Scheme,
  SchemeErrorEvent,
  CreateAuthOptions,
  Auth,
} from './types.js'

export {
  AuthError,
  BadRequestError,
  UnauthorizedError,
  ForbiddenError,
  isAuthError,
  type AuthErrorInit,
  type AuthReason,
  type ForbiddenErrorInit,
} from './errors.js'

export { createAuth } from './createAuth.js'

export {
  composeChallenges,
  formatChallenge,
  quoteString,
} from './challenge.js'
