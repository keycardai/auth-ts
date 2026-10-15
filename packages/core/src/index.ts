export type {
  Handler,
  SchemeResult,
  VerifyContext,
  Verified,
  Scheme,
  SchemeErrorEvent,
  CreateAuthOptions,
  Auth,
} from "./types.js";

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

export { createAuth } from "./createAuth.js";
