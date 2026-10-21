export { authenticate, authErrorHandler } from "./express.js";
export { createAuth } from "./auth.js";
export type { ExpressAuth } from "./auth.js";

// Re-exported from `@keycardai/auth` so an Express app has a single
// import surface: the factory above, plus the errors and types its
// handlers actually touch. Composing schemes by hand still means
// importing the bundle (or core) directly.
export {
  AuthError,
  BadRequestError,
  ForbiddenError,
  UnauthorizedError,
  isAuthError,
} from "@keycardai/auth";
export type {
  Auth,
  AuthContext,
  AuthenticateOptions,
  AuthErrorInit,
  CreateAuthOptions,
  Entity,
  EntityType,
  SubjectIdentifier,
} from "@keycardai/auth";
