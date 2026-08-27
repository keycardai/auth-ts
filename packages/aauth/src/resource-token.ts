/**
 * Resource token issuance (§Resource Token).
 *
 * A resource token is the resource's statement of what access an agent
 * needs. It is not a credential the agent can use — the agent cannot
 * redeem it anywhere, and holding one grants nothing. It is a signed
 * request the agent carries to its person server, which reads it,
 * obtains consent, and hands back an auth token.
 *
 * The token binds four things together cryptographically: the resource
 * that wants the access (`iss`), the person the access is for (`ps` +
 * `sub`), the agent's key (`agent_jkt`), and the scope requested
 * (`scope`). A recipient that verifies it knows all four came from the
 * same resource at the same moment.
 *
 * ## Two rules that shape this API
 *
 * **A resource MUST have verified a person token before issuing one**
 * (§Resource Access and Resource Tokens). Only a person server can act
 * on a resource token, so one issued to an agent that cannot name a
 * person is one nobody can redeem. That is why {@link issueResourceToken}
 * takes person claims rather than optional fields: there is no way to
 * call it without having established who the person is.
 *
 * **`mission_s256` MUST be copied when the person token carried one.**
 * Omitting it is *mission stripping* — presenting an authorization
 * request as unscoped when the agent is in fact operating under a
 * mission the person approved for something narrower. Taking the whole
 * claims object rather than individual fields means it cannot be
 * dropped by forgetting to pass it along, and `presented_jti` lets the
 * PS detect it if it is: the PS resolves that `jti` against its own
 * record and rejects any mismatch in `ps`, `sub`, `mission_s256`, or
 * `tenant`.
 *
 * ## Publishing
 *
 * A resource token is verified by discovering
 * `{iss}/.well-known/aauth-resource.json` and following its `jwks_uri`.
 * A resource that issues these MUST therefore publish both — see
 * `metadata.ts`. Without that, every token this module mints is
 * unverifiable and the PS will reject it.
 */

import { determineAlgorithm } from "@hellocoop/httpsig";
import { AAuthTokenError } from "./errors.js";
import type { MissionReference } from "./mission.js";
import { isServerIdentifier } from "./identifiers.js";
import type { AuthTokenClaims, PersonTokenClaims } from "./tokens.js";

/** A public JWK as published: the DOM type, plus the `kid` it omits. */
export type PublicJwk = JsonWebKey & { kid?: string };

/**
 * The resource's own signing key, and the `kid` under which its public
 * half is published in the resource's JWKS.
 *
 * `publicJwk` is held alongside the private key because the same key
 * has to be published for anyone to verify what it signs — keeping
 * them together makes it hard to publish one and sign with another.
 * Build one with {@link createResourceSigner}.
 */
export type ResourceSigner = {
  /** Key identifier. Must match the `kid` published in the resource's JWKS. */
  kid: string;
  /** The private key. Non-extractable is fine and recommended. */
  privateKey: CryptoKey;
  /**
   * The public half, as published. Carries a fully-specified `alg`,
   * which is also the algorithm tokens are signed under — a JWKS is
   * the only channel conveying a discovered key's algorithm, so a
   * published key without one cannot be used.
   *
   * `kid` is intersected in because the DOM `JsonWebKey` omits it,
   * while a published key needs one for a verifier to select by.
   */
  publicJwk: PublicJwk;
};

/**
 * The person a resource token is issued for.
 *
 * Satisfied directly by a verified {@link PersonTokenClaims}, which is
 * the first-challenge case. On a step-up or per-call challenge the
 * request carries an auth token rather than a person token, and the
 * resource supplies these values from its own record of the person
 * token it verified earlier — §Resource Token Structure is explicit
 * that `presented_jti` names that earlier token.
 *
 * Retaining such a record is the resource's side of the bargain: the
 * PS retains issued person tokens so it can resolve `presented_jti`,
 * and a resource that wants to issue step-up challenges has to
 * remember which person token it acted on.
 */
export type PersonReference = {
  /** The person server — the `iss` of the person token that was verified. */
  iss: string;
  /** The directed user identifier from that token. */
  sub: string;
  /** That token's `jti`. Becomes `presented_jti`. */
  jti: string;
  /** The mission, when the person token carried one. MUST NOT be dropped. */
  mission_s256?: string;
  /** The organization, when the person token carried one. */
  tenant?: string;
};

/**
 * What a `-10` resource token says about who is asking.
 *
 * `-10` names the agent directly and says nothing about the person: the
 * recipient PS already knows which person the agent belongs to, because
 * the agent authenticated to it. That is the coupling the editor's
 * draft removed (differences 5, 6).
 */
export type AgentReference = {
  /** The agent identifier, `aauth:local@domain` — becomes the `agent` claim. */
  agent: string;
  /**
   * The mission the agent declared via `AAuth-Mission`, if any.
   *
   * Copied verbatim into the token as a `{ approver, s256 }` object.
   * Note this is the agent's own assertion — see `mission.ts` for why
   * that differs materially from the editor's PS-asserted mission.
   */
  mission?: MissionReference;
};

type CommonIssueOptions = {
  signer: ResourceSigner;
  /**
   * This resource's identifier — becomes `iss`. A bare https origin
   * per §Server Identifiers, and the base of the well-known URL a
   * recipient uses to find the verifying key.
   */
  issuer: string;
  /**
   * The access server's URL, when the resource has one (four-party).
   *
   * Omit for three-party, where the audience is the agent's person
   * server and is taken from `person.iss` — the PS a resource acts on
   * is the issuer of the person token it verified, never the `ps`
   * claim the agent asserted in its agent token.
   */
  audience?: string;
  /**
   * RFC 7638 thumbprint of the agent's signing key — becomes
   * `agent_jkt`.
   *
   * A resource token carries no agent identifier. This is what binds
   * it to one agent, and the recipient learns the agent's identity
   * from the agent token that signs the request presenting it.
   */
  agentJkt: string;
  /** The scope being requested, space-separated or as tokens. */
  scope: string | readonly string[];
  /** The account this authorization is for (§Account Binding). */
  account?: string;
  /**
   * A user-facing flow the resource must run before the PS can issue
   * an auth token — obtaining OAuth authorization from a third-party
   * service, for example.
   */
  interaction?: { url: string; code: string };
  /**
   * Token lifetime in seconds. Default 300; §Resource Token says
   * resource tokens SHOULD NOT exceed 5 minutes. Values above that are
   * rejected rather than silently clamped, since a resource asking for
   * a longer-lived token has made a decision worth surfacing.
   */
  lifetimeSeconds?: number;
};

/**
 * Options for issuing a resource token, discriminated by draft.
 *
 * The two drafts need genuinely different inputs, so this is a union
 * rather than a bag of optional fields: under the editor's draft you
 * cannot issue without a verified person, and under `-10` there is no
 * person to name. Making that a type error rather than a runtime one
 * means a call site cannot silently omit what its draft requires.
 */
export type IssueResourceTokenOptions =
  | (CommonIssueOptions & {
      draft?: "editor";
      /** The person this authorization is for. */
      person: PersonReference;
    })
  | (CommonIssueOptions & {
      draft: "10";
      /** The agent asking. `-10` names the agent, not the person. */
      agent: AgentReference;
      /**
       * The audience. REQUIRED under `-10`: with no person token to
       * take an issuer from, it comes from the agent token's `ps` claim
       * (three-party) or the resource's own access server
       * (four-party) — and only the caller knows which (difference 4).
       */
      audience: string;
    });

/** §Resource Token: "SHOULD NOT have a lifetime exceeding 5 minutes." */
const MAX_LIFETIME_SECONDS = 300;
const DEFAULT_LIFETIME_SECONDS = 300;

/**
 * Mint and sign a resource token (`typ: aa-resource+jwt`).
 *
 * @example
 * ```ts
 * const resourceToken = await issueResourceToken({
 *   signer,
 *   issuer: 'https://api.example',
 *   person: personClaims,   // the person token this resource verified
 *   agentJkt: credential.jkt,
 *   scope: ['data.read', 'data.write'],
 * })
 * ```
 */
export async function issueResourceToken(options: IssueResourceTokenOptions): Promise<string> {
  const { signer, issuer, agentJkt } = options;
  // Branching reads `options.draft` directly rather than through a
  // local: TypeScript narrows the discriminated union on the property
  // access, not on a copy of it.

  if (!isServerIdentifier(issuer)) {
    throw new AAuthTokenError(
      "invalid-claim",
      `Resource token issuer "${issuer}" is not a valid server identifier`,
    );
  }

  // Where the audience comes from is difference 4. Under the editor's
  // draft it defaults to the issuer of the person token this resource
  // verified — PS-asserted. Under `-10` there is no person token, so
  // the caller supplies it from the agent token's `ps` claim or its own
  // access server.
  const audience =
    options.draft === "10" ? options.audience : (options.audience ?? options.person.iss);
  if (!isServerIdentifier(audience)) {
    throw new AAuthTokenError(
      "invalid-claim",
      `Resource token audience "${audience}" is not a valid server identifier`,
    );
  }
  if (options.draft === "10") {
    if (!options.agent.agent) {
      throw new AAuthTokenError(
        "missing-claim",
        "A draft-10 resource token requires the agent identifier",
      );
    }
  } else if (!options.person.sub || !options.person.jti) {
    throw new AAuthTokenError(
      "missing-claim",
      "Issuing a resource token requires the sub and jti of a verified person token",
    );
  }
  if (!agentJkt) {
    throw new AAuthTokenError(
      "missing-claim",
      "Resource token requires the agent's key thumbprint",
    );
  }

  const lifetime = options.lifetimeSeconds ?? DEFAULT_LIFETIME_SECONDS;
  if (lifetime <= 0 || lifetime > MAX_LIFETIME_SECONDS) {
    throw new AAuthTokenError(
      "invalid-claim",
      `Resource token lifetime ${lifetime}s is outside 1..${MAX_LIFETIME_SECONDS}s`,
    );
  }

  const scope = Array.isArray(options.scope) ? options.scope.join(" ") : (options.scope as string);
  if (!scope) {
    throw new AAuthTokenError("missing-claim", "Resource token requires a scope");
  }

  const now = Math.floor(Date.now() / 1000);
  const header = {
    alg: signer.publicJwk.alg,
    typ: "aa-resource+jwt",
    kid: signer.kid,
  };
  const payload: Record<string, unknown> = {
    iss: issuer,
    dwk: "aauth-resource.json",
    aud: audience,
    jti: crypto.randomUUID(),
    agent_jkt: agentJkt,
    iat: now,
    exp: now + lifetime,
    scope,
  };

  if (options.draft === "10") {
    // Difference 5: `-10` names the agent and says nothing about the
    // person. Difference 11: the mission is an object, and an
    // agent-asserted one — see mission.ts.
    payload["agent"] = options.agent.agent;
    if (options.agent.mission !== undefined) {
      payload["mission"] = {
        approver: options.agent.mission.approver,
        s256: options.agent.mission.s256,
      };
    }
  } else {
    const { person } = options;
    // Difference 6: the editor's draft names the person and no agent.
    // `ps` is the issuer of the person token the resource verified —
    // the namespace `sub` belongs to — not the `ps` claim from the
    // agent token, which is the agent's own unverified assertion.
    payload["ps"] = person.iss;
    payload["sub"] = person.sub;
    payload["presented_jti"] = person.jti;
    // Copied, never re-derived. A mission the person approved must
    // travel with the request it scopes, and dropping it is exactly the
    // tampering `presented_jti` exists to make detectable.
    if (person.mission_s256 !== undefined) payload["mission_s256"] = person.mission_s256;
    // Difference 12: `-10` resource tokens carry no tenant.
    if (person.tenant !== undefined) payload["tenant"] = person.tenant;
  }

  if (options.account !== undefined) payload["account"] = options.account;
  if (options.interaction !== undefined) payload["interaction"] = options.interaction;

  const signingInput = `${base64url(JSON.stringify(header))}.${base64url(JSON.stringify(payload))}`;
  const algorithm = determineAlgorithm(signer.publicJwk);
  const signature = new Uint8Array(
    await crypto.subtle.sign(algorithm, signer.privateKey, new TextEncoder().encode(signingInput)),
  );
  return `${signingInput}.${base64urlBytes(signature)}`;
}

/**
 * Narrow a verified person token, or a verified auth token, to the
 * {@link PersonReference} a resource token needs.
 *
 * The auth-token overload is the step-up case: the request presented an
 * auth token, the endpoint wants more, and the resource needs to name
 * the person again. An auth token carries `ps`, `sub`, `mission_s256`,
 * and `tenant`, but **not** the `jti` of the person token that
 * originally established them — so `presented_jti` has to come from the
 * resource's own record, which is why `jti` is a separate argument
 * rather than read off the claims.
 */
export function personReference(claims: PersonTokenClaims): PersonReference;
export function personReference(claims: AuthTokenClaims, presentedJti: string): PersonReference;
export function personReference(
  claims: PersonTokenClaims | AuthTokenClaims,
  presentedJti?: string,
): PersonReference {
  // Editor's draft only. `-10` resource tokens name the agent rather
  // than the person, so nothing there calls this — and a `-10` auth
  // token may legitimately carry neither `ps` nor `sub`, which is why
  // both are checked rather than assumed.
  const asAuth = claims as AuthTokenClaims;
  const iss = asAuth.ps ?? claims.iss;
  const sub = claims.sub;
  if (sub === undefined) {
    throw new AAuthTokenError(
      "missing-claim",
      "Cannot build a person reference from a token that carries no sub",
      { issuer: claims.iss },
    );
  }
  // A person token's own `jti` is the one that was presented; an auth
  // token's is its own and says nothing about the earlier person token.
  const jti = presentedJti ?? claims.jti;
  const reference: PersonReference = { iss, sub, jti };
  if (claims.mission_s256 !== undefined) reference.mission_s256 = claims.mission_s256;
  if (claims.tenant !== undefined) reference.tenant = claims.tenant;
  return reference;
}

/**
 * Build a {@link ResourceSigner} from a generated key pair.
 *
 * The public JWK must carry a fully-specified `alg`; WebCrypto's export
 * does not set one, so pass a JWK that has it — `generateKeyPair` from
 * `@hellocoop/httpsig` produces exactly that.
 */
export function createResourceSigner(options: {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey;
}): ResourceSigner {
  if (!options.publicJwk.alg) {
    throw new AAuthTokenError(
      "invalid-claim",
      "A resource signing key must publish a fully-specified alg",
    );
  }
  // Validate up front rather than at first signature: a misconfigured
  // key should fail at startup, not on the first agent that needs a
  // resource token.
  determineAlgorithm(options.publicJwk);
  return {
    kid: options.kid,
    privateKey: options.privateKey,
    publicJwk: { ...options.publicJwk, kid: options.kid },
  };
}

function base64url(text: string): string {
  return base64urlBytes(new TextEncoder().encode(text));
}

function base64urlBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
