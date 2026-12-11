export type { AuthenticateOptions, Authenticated, Verified, Scheme } from "./scheme.js";

export {
  AuthError,
  BadRequestError,
  UnauthorizedError,
  ForbiddenError,
  ChallengeError,
  isAuthError,
  type AuthErrorInit,
} from "./errors.js";

export { createAuth } from "./auth.js";
export type { Auth, CreateAuthOptions, Handler } from "./auth.js";
