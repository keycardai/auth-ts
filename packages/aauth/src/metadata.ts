/**
 * Resource metadata and JWKS publishing (§Resource Metadata).
 *
 * A resource token is verified by discovering
 * `{iss}/.well-known/aauth-resource.json`, checking that its `issuer`
 * matches the URL it came from, and following `jwks_uri` to the key
 * that signed the token. A resource that issues resource tokens but
 * publishes neither has minted something nobody can verify — §Resource
 * Metadata makes `jwks_uri` REQUIRED exactly when the resource issues
 * resource tokens or makes signed calls of its own.
 *
 * These are pure document builders, not route handlers: this package
 * has no opinion about your router. Mount the two results at the paths
 * below and issuance works end to end.
 *
 * ```ts
 * app.get('/.well-known/aauth-resource.json', () => resourceMetadata({
 *   issuer: 'https://api.example',
 *   jwksUri: 'https://api.example/.well-known/jwks.json',
 *   scopeDescriptions: { 'data.read': 'Read your documents' },
 * }))
 * app.get('/.well-known/jwks.json', () => publishJwks([signer]))
 * ```
 *
 * The `issuer` value is load-bearing rather than decorative. A verifier
 * rejects a document whose `issuer` does not byte-match the URL it was
 * fetched from, which is what stops an attacker serving metadata for a
 * domain they do not control and pointing `jwks_uri` at their own keys.
 * {@link resourceMetadata} therefore validates it as a server
 * identifier and refuses to build a document that could never be
 * accepted.
 */

import { AAuthTokenError } from "./errors.js";
import { isServerIdentifier } from "./identifiers.js";
import type { PublicJwk, ResourceSigner } from "./resource-token.js";

/**
 * The credential flow an agent should expect, declared so it can plan
 * its first call instead of probing (§Resource Metadata).
 *
 * Advisory only: a resource MAY return any requirement at runtime
 * regardless of what it declares, and MAY apply different modes to
 * different endpoints. An agent that does not recognize the value
 * proceeds as if none was declared.
 */
export type AccessMode = "agent-token" | "person-token" | "session-token" | "auth-token";

export type ResourceMetadataOptions = {
  /** This resource's identifier. MUST equal the URL the document is served from, minus the well-known suffix. */
  issuer: string;
  /**
   * URL of the resource's JWKS.
   *
   * REQUIRED when the resource issues resource tokens or makes signed
   * calls. A resource that only verifies agent signatures has no keys
   * to publish and may omit it.
   */
  jwksUri?: string;
  /** The credential flow agents should expect. Defaults to `agent-token` when absent. */
  accessMode?: AccessMode;
  name?: string;
  /** Markdown. Recipients MUST sanitize before rendering to a user. */
  description?: string;
  logoUri?: string;
  logoDarkUri?: string;
  documentationUri?: string;
  tosUri?: string;
  policyUri?: string;
  /** Where agents request authorization proactively, rather than by challenge. */
  authorizationEndpoint?: string;
  /**
   * Scope values mapped to Markdown shown at consent.
   *
   * A resource token MUST only request scopes declared here, so that
   * every party can present what is being asked for.
   */
  scopeDescriptions?: Record<string, string>;
  /** Signature validity window in seconds for `created`. Default 60. */
  signatureWindow?: number;
  /** Components agents MUST cover beyond the four AAuth mandates. */
  additionalSignatureComponents?: readonly string[];
  /** Where authorized parties revoke auth tokens for this resource. */
  revocationEndpoint?: string;
  /** Algorithms this resource's verifier accepts — exactly the set, neither subset nor superset. */
  acceptSignatureAlgs?: readonly string[];
};

/**
 * Build the `/.well-known/aauth-resource.json` document.
 *
 * Members are omitted rather than emitted as `null` when unset: a
 * recipient distinguishes absent from present, and `null` is neither.
 */
export function resourceMetadata(options: ResourceMetadataOptions): Record<string, unknown> {
  if (!isServerIdentifier(options.issuer)) {
    throw new AAuthTokenError(
      "invalid-claim",
      `Resource metadata issuer "${options.issuer}" is not a valid server identifier — ` +
        `it must be a bare https origin with no port, path, or trailing slash`,
    );
  }
  if (options.jwksUri !== undefined && !options.jwksUri.startsWith("https://")) {
    throw new AAuthTokenError("invalid-claim", "jwks_uri must use https");
  }

  const document: Record<string, unknown> = { issuer: options.issuer };

  const optional: Array<[string, unknown]> = [
    ["jwks_uri", options.jwksUri],
    ["access_mode", options.accessMode],
    ["name", options.name],
    ["description", options.description],
    ["logo_uri", options.logoUri],
    ["logo_dark_uri", options.logoDarkUri],
    ["documentation_uri", options.documentationUri],
    ["tos_uri", options.tosUri],
    ["policy_uri", options.policyUri],
    ["authorization_endpoint", options.authorizationEndpoint],
    ["scope_descriptions", options.scopeDescriptions],
    ["signature_window", options.signatureWindow],
    ["additional_signature_components", options.additionalSignatureComponents],
    ["revocation_endpoint", options.revocationEndpoint],
    ["accept_signature_algs", options.acceptSignatureAlgs],
  ];
  for (const [key, value] of optional) {
    if (value !== undefined) document[key] = value;
  }
  return document;
}

/**
 * Build the JWKS document for a resource's signing keys.
 *
 * Pass every key a recipient might need to select by `kid`, including
 * the previous one during a rotation — a resource token already in
 * flight names the key that signed it, and dropping that key the
 * instant a new one appears invalidates tokens that have not yet
 * reached the person server.
 *
 * Only public halves are emitted. Private key material lives in
 * `ResourceSigner.privateKey` as a `CryptoKey`, which is not part of
 * the published JWK and cannot leak through this path.
 */
export function publishJwks(signers: readonly ResourceSigner[]): { keys: PublicJwk[] } {
  return {
    keys: signers.map((signer) => ({ ...signer.publicJwk, kid: signer.kid })),
  };
}
