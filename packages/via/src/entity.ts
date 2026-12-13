/**
 * The transport-agnostic vocabulary every `via` scheme produces:
 * {@link Entity} (WHO is authenticated) and {@link AuthContext} (what
 * the authentication carries), plus the shared constructors that keep
 * entity construction identical across schemes.
 *
 * Scheme modules (`./bearer.ts`, `./aauth.ts`) map their verified
 * credentials onto these shapes; nothing here knows which wire
 * protocol produced a value.
 */

/**
 * The type of authenticated principal.
 *
 * - `'user'` — a human identity acting through a client (typical
 *   OAuth authorization-code / OIDC login flow, or an AAuth person or
 *   auth token, both of which name a person).
 * - `'agent'` — any party acting on its own behalf: a service or
 *   application presenting OAuth client-credentials (RFC 9068 §2.1
 *   identifies this case by `sub === client_id` on the access token),
 *   or an autonomous agent established by an AAuth agent token.
 *
 * One non-human kind, not two: which protocol authenticated the actor
 * is not a property of the actor — the same agent is the same entity
 * whether it presented an OAuth client-credentials token or an AAuth
 * agent token. The credential's provenance lives on the identifier
 * (`iss_sub` vs `aauth` format); what carries no
 * authorization is the *token*, which is `context.scope`'s job to
 * say. The type answers what kind of thing this is; role — the
 * subject, or the client it acts through — is encoded by position on
 * {@link AuthContext}, never by the type.
 */
/**
 * A public JSON Web Key (RFC 7517), structurally identical to
 * `@keycardai/auth-signature`'s type of the same name — declared
 * locally so the entity model depends on nothing: the private-material
 * members of RFC 7518 are excluded by type, and the index signature is
 * left open so unrecognised parameters reach the caller.
 */
export interface PublicJsonWebKey {
  /** Key type — "OKP" for Ed25519 keys, "EC" for hardware-flavored ES256. */
  kty: string;
  d?: never;
  k?: never;
  p?: never;
  q?: never;
  dp?: never;
  dq?: never;
  qi?: never;
  [parameter: string]: unknown;
}

export type EntityType = "user" | "agent";

/**
 * A Subject Identifier (RFC 9493) — a structured, format-tagged
 * identifier for an {@link Entity}.
 *
 * - `iss_sub` (RFC 9493 §3.2.3) identifies a subject within an
 *   issuer's namespace. The pair is the identifier: the same `sub`
 *   from a different `iss` is a different subject.
 * - `aauth` identifies an agent by its AAuth agent identifier
 *   (`aauth:local@domain`), which is globally unique on its own —
 *   the domain names the vouching provider. The member is `uri`,
 *   matching RFC 9493's `account` format (§3.2.1), since an agent
 *   identifier is a URI. Not yet in the IANA Security Event Subject
 *   Identifier Formats registry; registration is AAuth's problem,
 *   not this package's.
 */
export type SubjectIdentifier =
  | { format: "iss_sub"; iss: string; sub: string }
  | { format: "aauth"; uri: string };

/**
 * The authenticated principal — who this request is for.
 *
 * `id` is opaque and unqualified: the subject identifier as its
 * issuer minted it, unique within that issuer's namespace and no
 * further. The namespace is {@link AuthContext.issuer} for most
 * tokens; `identifiers` carries it exactly — including the one case
 * where they differ, a four-party AAuth auth token, whose person
 * belongs to the `ps` claim's namespace rather than the vouching
 * access server's. Anything keying records across issuers should key
 * on an identifier, not on `id` alone.
 *
 * Anything scheme-specific beyond identity (email, service metadata,
 * granted roles) belongs on {@link AuthContext}'s normalized fields,
 * or stays with the scheme that knows it.
 */
export type Entity = {
  readonly type: EntityType;
  readonly id: string;
  readonly identifiers: readonly SubjectIdentifier[];
};

/**
 * How the credential was presented and proven — the authentication
 * mechanism, named by wire registry rather than by via's own
 * vocabulary so the values stay meaningful outside this package.
 *
 * `protocol` names the carrying protocol, and is what scopes
 * `scheme`: scheme names are only unique within their protocol's
 * registry, which is why this is a discriminated union rather than
 * two independent strings — narrowing on `protocol` narrows the legal
 * `scheme` values, and an impossible pair (`http` + `jwt`) is
 * unrepresentable.
 *
 * - `'http'` — the HTTP authentication framework (RFC 9110 §11):
 *   `Authorization` carries the credential, `WWW-Authenticate`
 *   challenges. `scheme` is the IANA HTTP authentication scheme,
 *   lowercased (scheme names are case-insensitive on the wire).
 * - `'signature'` — HTTP Message Signatures (RFC 9421): the request
 *   itself is signed, and the credential arrives in `Signature-Key`.
 *   `scheme` is the `Signature-Key` scheme that conveyed the key.
 *
 * The pair names the *mechanism*, not the trust profile: AAuth
 * reports `('signature', 'jwt')`, because `jwt` is the
 * `Signature-Key` scheme the request actually used — AAuth is a
 * profile on top of it, deliberately a scheme in neither registry,
 * and which AAuth token was presented remains readable from the
 * verified `token`'s `typ`.
 *
 * Possession semantics ride on `proof`, not on `protocol`: a
 * mechanism that proves possession of a key carries a
 * {@link PossessionProof} — required, because the mechanism cannot
 * verify without one — and a mechanism that does not (`bearer`:
 * whoever holds the token wields it) cannot carry one. The
 * distinction cuts across protocols — a future DPoP arm would be
 * `'http'`-carried yet proven (RFC 9449) — which is why each arm
 * declares it rather than `protocol` implying it.
 */
export type AuthMechanism =
  | { protocol: "http"; scheme: "bearer"; proof?: never }
  | { protocol: "signature"; scheme: "jwt"; proof: PossessionProof };

/**
 * Proof of possession: the key the caller demonstrated control of
 * while presenting the credential, normalized across mechanisms. An
 * AAuth request proves possession by signing the request itself (RFC
 * 9421) with the key its token names in `cnf` (RFC 7800); a future
 * DPoP scheme would prove it by signing a proof JWT (RFC 9449).
 * Either way, downstream code gets the same three facts.
 */
export type PossessionProof = {
  /** The public key possession was proven of (RFC 7517). */
  publicKey: PublicJsonWebKey;
  /**
   * RFC 7638 JWK Thumbprint of {@link PossessionProof.publicKey} —
   * the stable identifier for the key, and the value a `cnf` claim's
   * `jkt` member binds to (RFC 9449 §6.1).
   */
  jwkThumbprint: string;
  /**
   * When the proof was created: the message signature's `created`
   * parameter (RFC 9421 §2.3), or a DPoP proof's `iat`.
   */
  createdAt: Date;
};

/**
 * The authentication artifact — the "what does this authentication
 * carry" companion to {@link Entity}. Field names and types are
 * transport-agnostic so that non-JWT via implementations can populate
 * the same shape.
 *
 * @property protocol - The carrying protocol the credential arrived
 *   over. See {@link AuthMechanism}.
 * @property scheme - The scheme within that protocol's registry,
 *   lowercased. See {@link AuthMechanism}.
 * @property proof - Proof of possession, present exactly when the
 *   mechanism proves it. See {@link PossessionProof}.
 * @property issuer - The identity provider that vouches for this
 *   authentication.
 * @property client - The client the subject acts through: the OAuth
 *   client for bearer (always present — RFC 9068 §2.2 makes
 *   `client_id` mandatory), the calling agent for an AAuth agent
 *   token. Equals the subject when the client acts on its own behalf
 *   (client-credentials, agent identity access). Absent for AAuth
 *   person and auth tokens by design: AAuth keeps the agent
 *   identifier out of them — it is the same at every resource and
 *   would correlate the person across all of them.
 * @property scope - Granted scope tokens. Empty array if none. Named
 *   after the OAuth 2.0 `scope` parameter (RFC 6749 §3.3) but
 *   normalized to a native array of individual tokens. Always empty
 *   for an AAuth agent or person token: neither carries authorization.
 * @property capabilities - Capabilities the calling agent declared
 *   (`AAuth-Capabilities`). A declaration, not a grant: what the agent
 *   says it can do, vouched for by nobody — never an input to an
 *   authorization decision, unlike `scope`. Empty when the agent
 *   declared none, or when the scheme has no capability vocabulary at
 *   all (bearer).
 * @property expiresAt - When this authentication expires. Absent for
 *   non-expiring authentications.
 * @property token - The presented credential's compact serialization,
 *   verbatim: the Bearer access token, or the AAuth token (agent,
 *   person, or auth). Populated by every token-based scheme; a future
 *   non-token via implementation (session-cookie, SAML) would leave it
 *   absent. Carrying the verified token forward is what lets a
 *   resource act as a client in turn — delegation chains, token
 *   exchange (RFC 8693), audit trails. It is also the escape hatch:
 *   the token is already verified, so a caller needing a
 *   scheme-specific claim decodes it. There is deliberately no `raw`
 *   field — an `unknown`-typed blob is an API that cannot be taken
 *   back, and a deployment needing a scheme's verification artifacts
 *   wires that scheme directly instead of going through via.
 */
export type AuthContext = AuthMechanism & {
  issuer: string;
  client?: Entity;
  scope: readonly string[];
  capabilities: ReadonlySet<string>;
  expiresAt?: Date;
  token?: string;
};

/**
 * The single {@link Entity} construction rule, shared by every scheme
 * mapping so the subject shape cannot drift between schemes: the id
 * is the subject identifier as the issuer minted it, and the
 * issuer-qualified form rides along on `identifiers`.
 *
 * The id is deliberately not issuer-qualified — no synthetic
 * composite. The namespace is already on the context (`issuer`) and
 * on the identifier (`iss`); a consumer that needs a cross-issuer
 * key builds it from the `iss_sub` pair, which RFC 9493 §3.2.3
 * defines as jointly identifying the subject.
 */
export function issSubEntity(type: EntityType, iss: string, sub: string): Entity {
  return {
    type,
    id: sub,
    identifiers: [{ format: "iss_sub", iss, sub }],
  };
}

/** A human subject, identified within an issuer's namespace. */
export function userEntity(iss: string, sub: string): Entity {
  return issSubEntity("user", iss, sub);
}

/**
 * An OAuth client, as an agent — a non-human actor named by its
 * `client_id` within the issuer's namespace. `iss_sub` is used one
 * step off-label — RFC 9493 defines it over the `iss`/`sub` *claims*,
 * and this is the issuer's `client_id` namespace — but a client id is
 * only meaningful within its issuer, and in the client-credentials
 * case `sub === client_id` makes the reading literal (RFC 9068 §2.1).
 */
export function clientEntity(iss: string, clientId: string): Entity {
  return issSubEntity("agent", iss, clientId);
}

/**
 * An autonomous agent. The AAuth agent identifier
 * (`aauth:local@domain`) is globally unique on its own — the domain
 * names the vouching provider — and stable across the agent's key
 * rotations, so it is the id verbatim. Never decomposed: §Agent
 * Identifiers forbids parsing `local` for protocol decisions, and
 * the local part alone collides across providers.
 */
export function agentEntity(agentId: string): Entity {
  return {
    type: "agent",
    id: agentId,
    identifiers: [{ format: "aauth", uri: agentId }],
  };
}
