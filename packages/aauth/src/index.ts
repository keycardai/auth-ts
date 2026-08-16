/**
 * `@keycardai/aauth` — AAuth protocol primitives.
 *
 * Token verification, issuer key discovery, and codecs for the headers
 * AAuth defines. Framework-agnostic and independent of
 * `@keycardai/auth-core`: to plug AAuth into an application, reach for
 * `@keycardai/auth-aauth`, which builds a `Scheme` on top of this.
 *
 * What lives here is the half of the resource role that decides
 * whether a credential is trustworthy. What deliberately does not:
 * minting resource tokens, hosting an `authorization_endpoint`,
 * publishing `/.well-known/aauth-resource.json`, and the 202/deferred
 * interaction flows. Those need a signing key and route handlers of
 * their own.
 *
 * AAuth is an active Internet-Draft. Claim names, header shapes, and
 * error codes can change between drafts; this tracks
 * `draft-hardt-oauth-aauth-protocol`.
 */

export { isServerIdentifier, isAgentIdentifier, isSubAgentIdentifier } from "./identifiers.js";

export {
  JwksKeyResolver,
  type KeyResolver,
  type KeyResolverOptions,
  type ResolvedKey,
} from "./discovery.js";

export {
  verifyAgentToken,
  verifyPersonToken,
  verifyAuthToken,
  personIdentity,
  type AgentTokenClaims,
  type PersonTokenClaims,
  type AuthTokenClaims,
  type VerifyTokenOptions,
} from "./tokens.js";

export {
  agentTokenRequired,
  personTokenRequired,
  authTokenRequired,
  interactionRequired,
  formatRequirement,
  parseRequirement,
  type AAuthRequirement,
  type KnownRequirement,
} from "./requirement.js";

export {
  parseSessionToken,
  isValidSessionToken,
  type SessionTokenResult,
  type SessionTokenRejection,
} from "./access.js";

export { parseCapabilities, hasCapability, type KnownCapability } from "./capabilities.js";

export {
  AAuthTokenError,
  isAAuthTokenError,
  problemResponse,
  type AAuthTokenErrorCode,
  type AAuthTokenErrorInit,
  type ProblemDetails,
  type SignatureErrorCode,
} from "./errors.js";
