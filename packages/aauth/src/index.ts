/**
 * `@keycardai/aauth` — AAuth protocol primitives.
 *
 * Token verification, issuer key discovery, and codecs for the headers
 * AAuth defines. Framework-agnostic and independent of
 * `@keycardai/auth-core`: to plug AAuth into an application, reach for
 * `@keycardai/auth-aauth`, which builds a `Scheme` on top of this.
 *
 * What lives here: deciding whether a presented credential is
 * trustworthy, minting the resource tokens a resource encloses in an
 * `auth-token` challenge, and building the metadata documents that let
 * a person server verify them.
 *
 * What deliberately does not: hosting an `authorization_endpoint` and
 * the 202/deferred interaction flows, both of which are route handlers
 * rather than protocol primitives.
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
  type AAuthDraft,
  DEFAULT_DRAFT,
  requiresPersonToken,
  namesAgentInTokens,
} from "./draft.js";

export { parseMission, type MissionReference } from "./mission.js";

export {
  issueResourceToken,
  personReference,
  createResourceSigner,
  type ResourceSigner,
  type PublicJwk,
  type PersonReference,
  type AgentReference,
  type IssueResourceTokenOptions,
} from "./resource-token.js";

export {
  resourceMetadata,
  publishJwks,
  type AccessMode,
  type ResourceMetadataOptions,
} from "./metadata.js";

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
