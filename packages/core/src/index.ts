export type { Handler, SchemeResult, VerifyContext, Verified, Scheme } from "./types.js";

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
export type { Auth, CreateAuthOptions, SchemeErrorEvent } from "./auth.js";
