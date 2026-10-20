export type { SchemeResult, VerifyContext, Verified, Scheme } from "./scheme.js";

export {
  AuthError,
  BadRequestError,
  UnauthorizedError,
  ForbiddenError,
  isAuthError,
  authRequirement,
  type AuthErrorInit,
  type AuthRequirement,
  type ForbiddenErrorInit,
} from "./errors.js";

export { createAuth } from "./auth.js";
export type { Auth, CreateAuthOptions, Handler, SchemeErrorEvent } from "./auth.js";
