export type {
  Handler,
  Challenge,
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
  type ForbiddenErrorInit,
} from './errors.js'

export { createAuth } from './createAuth.js'

export {
  challengeResponse,
  composeChallenges,
  formatChallenge,
  quoteString,
} from './challenge.js'
