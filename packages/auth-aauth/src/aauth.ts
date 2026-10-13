/**
 * The AAuth authentication scheme (draft-hardt-oauth-aauth-protocol).
 *
 * AAuth gives every agent its own cryptographic identity — an
 * `aauth:local@domain` identifier bound to a signing key, published by
 * an agent provider and verifiable by anyone, with no pre-registration
 * and no shared secret. Every request carries an HTTP Message
 * Signature (RFC 9421) over a key the presented token names in `cnf`,
 * so a stolen token is worthless without the private key.
 *
 * This scheme is the resource-side profile of
 * `@keycardai/auth-signature`'s `signature` scheme: the signature
 * layer proves the sender holds the key the presented token names, and
 * everything AAuth adds — trusting the token against its issuer's
 * published keys, the access-mode ladder, resource-token issuance —
 * happens in the `jwt` key scheme's callback, on top of that proof.
 * Two profile choices shape the mount:
 *
 * **The credential is not in `Authorization`.** It arrives in
 * `Signature-Key`, as a JWT whose `cnf.jwk` is the key that signed the
 * request. `Authorization: AAuth <token68>` shows up only in
 * resource-managed mode, carrying an opaque *session* token that is
 * itself bound to the signature.
 *
 * **The challenge is not `WWW-Authenticate`.** §Requirement Responses:
 * *"AAuth never conveys its own requirements via `WWW-Authenticate`."*
 * Failures produce `AAuth-Requirement` and `Signature-Error`, which
 * coexist happily with another scheme's `WWW-Authenticate` on the same
 * response — so this scheme owns its challenge outright rather than
 * delegating to the signature layer's.
 *
 * Which of the three token types a request may present is the
 * resource's choice, and it is what selects the access mode:
 *
 * | `accept` | Mode | The resource learns |
 * |---|---|---|
 * | `agent-token` | Agent identity | which agent — the drop-in for an API key |
 * | `person-token` | Person identity | which person, as asserted by their person server |
 * | `auth-token` | PS or federated authorization | person plus consented scope |
 *
 * @example
 * ```ts
 * import { createAuth } from '@keycardai/auth-core'
 * import { aauth } from '@keycardai/auth-aauth'
 *
 * const auth = createAuth<Agent>()
 *
 * const scheme = aauth({
 *   resource: 'https://api.example',
 *   accept: ['agent-token'],
 *   verify: async (credential) => {
 *     if (credential.type !== 'agent') return null
 *     return db.agentByIdentifier(credential.claims.sub)
 *   },
 * })
 *
 * export default auth.authenticate([scheme], async () =>
 *   Response.json(auth.subject()),
 * )
 * ```
 */

import {
  generateAcceptSignatureAlgHeader,
  generateAcceptSignatureSchemeHeader,
  generateSignatureErrorHeader,
} from "@hellocoop/httpsig";
import type { SignatureAlgorithm, SignatureErrorCode } from "@hellocoop/httpsig";
import {
  AAuthTokenError,
  agentTokenRequired,
  issueResourceToken,
  personReference,
  authTokenRequired,
  formatRequirement,
  JwksKeyResolver,
  parseCapabilities,
  parseSessionToken,
  personTokenRequired,
  verifyAgentToken,
  verifyAuthToken,
  verifyPersonToken,
} from "@keycardai/aauth";
import type {
  AAuthRequirement,
  AgentTokenClaims,
  AuthTokenClaims,
  KeyResolver,
  PersonReference,
  PersonTokenClaims,
  ResourceSigner,
} from "@keycardai/aauth";
import { UnauthorizedError } from "@keycardai/auth-core";
import type { Scheme, Verified, VerifyContext } from "@keycardai/auth-core";
import {
  ACCEPTED_SIGNATURE_ALGORITHMS,
  REQUIRED_COMPONENTS_BODYLESS,
  SignatureError,
  jwt,
  signature,
} from "@keycardai/auth-signature";
import type { JwtProof, SignatureVerifyContext } from "@keycardai/auth-signature";

/**
 * The token types a resource may accept, named as the corresponding
 * `AAuth-Requirement` values so that configuration and challenge speak
 * the same vocabulary.
 */
export type AAuthTokenKind = "agent-token" | "person-token" | "auth-token";

/**
 * A verified AAuth credential, discriminated by which token the agent
 * presented.
 *
 * Discriminated rather than flattened because the three types answer
 * genuinely different questions, and collapsing them would invite
 * treating identity as authorization. An agent token says which agent;
 * a person token says which person, and carries no authorization at
 * all; only an auth token says what is permitted.
 */
export type AAuthCredential =
  | {
      type: "agent";
      claims: AgentTokenClaims;
      /**
       * The presented token's compact serialization, verbatim. This is
       * the token the `claims` were verified from — useful when the
       * credential travels onward (delegation, token exchange, audit).
       * Distinct from `session`, which is a separate resource-managed
       * credential.
       */
      token: string;
      /** Session token from `Authorization: AAuth`, when one was presented and signed over. */
      session?: string;
      /** Capabilities the agent declared via `AAuth-Capabilities`. Empty when it declared none. */
      capabilities: ReadonlySet<string>;
    }
  | {
      type: "person";
      claims: PersonTokenClaims;
      token: string;
      session?: string;
      capabilities: ReadonlySet<string>;
    }
  | {
      type: "auth";
      claims: AuthTokenClaims;
      token: string;
      session?: string;
      capabilities: ReadonlySet<string>;
    };

/**
 * Resolves a verified AAuth credential to a subject.
 *
 * Return the subject, or `{ subject, context }` to surface additional
 * payload (granted scope, mission, tenant) for `auth.context()`.
 * Return `null` or `undefined` to deny: the credential authenticated —
 * the caller proved possession and the token is genuine — so the
 * refusal is a 403 with no challenge, per §Verification: there is no
 * credential the agent could fetch that would change the answer. A
 * resource that wants a *different kind* of credential configures
 * `accept` and `require` instead, which is what drives the 401 ladder.
 *
 * Throw `UnauthorizedError` to reject with an explanation, or
 * `ForbiddenError` when the agent is authenticated but not permitted.
 * Any other throw is treated as unexpected and reaches the core
 * middleware's fail-forward path.
 *
 * @param credential What the presented token asserted, verified.
 * @param proof What the HTTP signature established: possession of the
 *   key the token names (RFC 7800 `cnf`), kept apart from `credential`
 *   because the two answer different questions — the token says who the
 *   issuer vouched for, the proof says who is on the wire right now.
 * @param ctx The core verify context carrying the request.
 */
export type AAuthVerify<TSubject, TContext = void> = (
  credential: AAuthCredential,
  proof: JwtProof,
  ctx: VerifyContext,
) => Promise<Verified<TSubject, TContext>>;

/**
 * How this resource mints the resource tokens it encloses in an
 * `auth-token` challenge.
 */
export type ResourceTokenOptions = {
  /**
   * The resource's signing key. Its public half MUST be published in
   * the resource's JWKS, linked from
   * `{resource}/.well-known/aauth-resource.json` — a person server
   * verifies a resource token by discovering exactly that. Build the
   * documents with `resourceMetadata()` and `publishJwks()`.
   */
  signer: ResourceSigner;

  /**
   * The scope to request, per request.
   *
   * REQUIRED on a resource token: it is what the person is asked to
   * consent to, and what the auth token is bounded by. A function
   * receives the request so an endpoint can ask for what that
   * operation actually needs rather than a blanket grant — the person
   * server presents this to the user, so over-asking is visible to
   * them.
   */
  scope:
    | string
    | readonly string[]
    | ((req: Request) => string | readonly string[] | Promise<string | readonly string[]>);

  /**
   * The access server's URL, for four-party deployments.
   *
   * May be omitted for three-party: the audience is then the person
   * server that issued the person token this resource verified.
   */
  audience?: string;

  /** The account the authorization is for (§Account Binding). */
  account?: (req: Request) => string | undefined | Promise<string | undefined>;

  /** Token lifetime in seconds. Default and maximum 300. */
  lifetimeSeconds?: number;
};

export type AAuthOptions<TSubject, TContext = void> = {
  /**
   * This resource's own identifier, as a bare https origin
   * (§Server Identifiers) — no port, path, or trailing slash.
   *
   * Every person and auth token must name it in `aud`. Getting it
   * wrong is the most likely cause of a resource rejecting otherwise
   * valid tokens, so it is required rather than inferred from the
   * request: inferring it from the `Host` header would let a caller
   * behind a permissive proxy choose which audience we accept.
   */
  resource: string;

  /**
   * The authority the request signature must cover, resolved per
   * request. Defaults to the request URL's host — RFC 9421's
   * `@authority` is the host the agent dialed, and a resource is
   * reached however it was dialed; the signature covers whatever is
   * chosen, so a caller cannot substitute one after signing. A
   * deployment that knows its canonical host states it here and
   * ignores the argument, which also refuses signatures made for any
   * other name this server answers to.
   */
  authority?: (request: Request) => string;

  /**
   * Token types this resource honors. Order is not significant — the
   * presented token's `typ` selects the verifier.
   *
   * Defaults to `['agent-token']`, the identity-only mode that needs
   * no person server and no access server.
   */
  accept?: readonly AAuthTokenKind[];

  /**
   * What to challenge for when no acceptable credential was presented.
   *
   * Defaults to the first entry in `accept`. Set it explicitly when
   * they should differ — a resource accepting agent tokens for most
   * endpoints but requiring an auth token here would pass
   * `require: 'auth-token'`.
   */
  require?: AAuthTokenKind;

  /**
   * Resource token issuance, enabling a spec-complete
   * `requirement=auth-token` challenge.
   *
   * §Auth Token Required makes the `resource-token` parameter
   * mandatory on that challenge — it is the whole point of the
   * exchange, since it is what the agent carries to its person server
   * to obtain an auth token. Without this option the scheme can only
   * name the requirement, which tells an agent what kind of credential
   * is missing but gives it no way to go and get one.
   *
   * Configuring it also changes what happens when a person token
   * arrives at an endpoint that requires authorization. Without
   * issuance that is a flat rejection; with it, the person token is
   * verified and becomes the basis of the resource token — which is
   * the flow the specification describes, and the only order it
   * permits: a resource MUST have verified a person token or an auth
   * token before it issues a resource token. The step-up case — a
   * valid auth token that does not cover what this request needs — is
   * the deployment's call to make, with the same primitives:
   * `issueResourceToken` with `personReference(claims, presentedJti)`,
   * wrapped in `authTokenRequired`.
   */
  resourceToken?: ResourceTokenOptions;

  /**
   * Component identifiers this resource requires the signature to
   * cover, beyond the four AAuth mandates.
   *
   * Mirrors `additional_signature_components` in resource metadata.
   * A resource that reads request bodies should require
   * `content-digest`; AAuth does not mandate it at resources the way
   * it does at person and access servers, because resources serve
   * arbitrary APIs where digesting a large or streamed payload is a
   * real cost.
   */
  additionalComponents?: readonly string[];

  /**
   * How far the signature's `created` timestamp may be from our clock,
   * in seconds. Default 60, the specification's default; mirrors
   * `signature_window` in resource metadata. Also bounds how far ahead
   * of our clock a presented token's `iat` may be, the bound
   * §Common JWT Verification itself suggests.
   */
  signatureWindow?: number;

  /**
   * Signature algorithms this resource accepts, as fully-specified
   * JOSE identifiers.
   *
   * Defaults to `['Ed25519', 'ES256']` — the two AAuth requires and
   * recommends. This is narrower than what the signature layer can
   * verify, which is deliberate: accepting an algorithm the protocol
   * does not expect widens the attack surface for nothing. The
   * accepted set is advertised in `Accept-Signature-Alg` when a caller
   * presents something outside it, so recovery costs one round trip.
   */
  algorithms?: readonly SignatureAlgorithm[];

  /**
   * Resolver for issuer signing keys. Defaults to a fresh
   * {@link JwksKeyResolver}.
   *
   * Pass a shared instance when several schemes coexist, so they share
   * one JWKS cache — and pass one built with a policy-enforcing `fetch`
   * if your deployment restricts outbound requests, which §JWKS
   * Discovery and Caching requires of any verifier fetching issuer
   * metadata.
   */
  resolver?: KeyResolver;

  /** Resolves a verified credential to a subject. See {@link AAuthVerify}. */
  verify: AAuthVerify<TSubject, TContext>;
};

const DEFAULT_ALGORITHMS: readonly SignatureAlgorithm[] = ACCEPTED_SIGNATURE_ALGORITHMS;
const DEFAULT_SIGNATURE_WINDOW = 60;

/**
 * A 401 whose challenge is already decided.
 *
 * `challenge(err)` receives only the error — never the request, and
 * never the verified credential. That is fine for a static challenge,
 * but a `requirement=auth-token` carries a resource token that can only
 * be built from a *verified person token*, which exists solely inside
 * `authenticate()`. So the requirement is computed there, where the
 * claims are in hand, and travels on the error.
 *
 * Minting during `authenticate()` also means the signature is only
 * produced for a request that actually earned one, rather than
 * speculatively on every 401.
 */
class AAuthChallengeError extends UnauthorizedError {
  readonly requirement: AAuthRequirement;

  constructor(requirement: AAuthRequirement, message: string, options?: { cause?: unknown }) {
    super(message, { code: "aauth-challenge", ...options });
    this.name = "AAuthChallengeError";
    this.requirement = requirement;
  }
}

/**
 * What every failure on the signature channel carries, whichever layer
 * threw it: the signature layer's `SignatureError`, or an
 * `AAuthTokenError` from token verification — §Verification pins both
 * to 401 with `Signature-Error`. Matched structurally by the
 * `urn:ietf:params:sig-error` namespace rather than by class, so the
 * two packages need not share one.
 */
type SignatureChannelError = Error & {
  code: SignatureErrorCode;
  status: number;
  requiredInput?: readonly string[];
};

function onSignatureChannel(err: unknown): err is SignatureChannelError {
  return (
    err instanceof Error &&
    (err as { namespace?: unknown }).namespace === "urn:ietf:params:sig-error" &&
    typeof (err as { code?: unknown }).code === "string"
  );
}

/** Constructs an AAuth authentication scheme instance. */
export function aauth<TSubject, TContext = void>(
  options: AAuthOptions<TSubject, TContext>,
): Scheme<TSubject, TContext> {
  const accept = options.accept ?? (["agent-token"] as const);
  if (accept.length === 0) {
    throw new Error("aauth: `accept` must name at least one token type");
  }
  const requiredToken = options.require ?? accept[0]!;
  const algorithms = options.algorithms ?? DEFAULT_ALGORITHMS;
  const resolver = options.resolver ?? new JwksKeyResolver();
  const signatureWindow = options.signatureWindow ?? DEFAULT_SIGNATURE_WINDOW;
  const authority = options.authority ?? ((req: Request) => new URL(req.url).host);
  const issuance = options.resourceToken;

  if (issuance && !accept.includes("auth-token")) {
    // Issuing resource tokens only makes sense at a resource that will
    // then accept the auth tokens they lead to. Configuring one without
    // the other is a misconfiguration that would otherwise surface as
    // an agent looping: challenged for an auth token, then refused for
    // presenting one.
    throw new Error("aauth: `resourceToken` requires `accept` to include 'auth-token'");
  }

  /**
   * The signature layer, configured as AAuth's resource profile: the
   * four mandated components plus whatever this resource declares, no
   * content-digest mandate (§Covered Components exempts resources —
   * the digest a signer offers is still validated), 401 for every
   * signature failure, and only the `jwt` key distribution scheme —
   * §Keying Material requires it of agents, and the signature layer's
   * own `unsupported_scheme` refusal covers the rest.
   */
  const inner = signature<TSubject, TContext>({
    authority,
    schemes: { jwt: jwt({ verify: trust }) },
    requiredComponents: [...REQUIRED_COMPONENTS_BODYLESS, ...(options.additionalComponents ?? [])],
    requireContentDigest: false,
    algorithms,
    maxClockSkew: signatureWindow,
    status: 401,
  });

  /**
   * The `jwt` key scheme's callback: the signature verified against
   * the presented token's `cnf.jwk`, which proves possession of the
   * key — but proves nothing about the token itself. Everything that
   * makes it trustworthy happens here.
   */
  async function trust(
    token: string,
    proof: JwtProof,
    ctx: SignatureVerifyContext,
  ): Promise<Verified<TSubject, TContext>> {
    const credential = await trustToken(token, {
      accept,
      resource: options.resource,
      resolver,
      clockSkewSec: signatureWindow,
      ...(issuance && {
        issueChallenge: (person: PersonReference) =>
          buildAuthTokenChallenge(ctx.request, person, proof.jwkThumbprint),
      }),
    });

    const session = parseSessionToken(ctx.request.headers, ctx.coveredComponents);
    if (session.present && "rejected" in session) {
      throw new SignatureError(
        session.rejected === "unsigned"
          ? "Authorization: AAuth was presented but the signature does not cover it"
          : `Authorization: AAuth credential is ${session.rejected}`,
        { code: "invalid_request", status: 401 },
      );
    }

    return await options.verify(
      {
        ...credential,
        token,
        capabilities: parseCapabilities(ctx.request.headers.get("aauth-capabilities")),
        ...(session.present && "token" in session && { session: session.token }),
      } as AAuthCredential,
      proof,
      { req: ctx.request },
    );
  }

  return {
    authenticate: (req) => inner.authenticate(req),

    async challenge(err) {
      const status = err?.status ?? 401;

      // §Verification: a 403 denies access after the signature
      // verified — authentication succeeded, authorization did not —
      // and MUST NOT carry Signature-Error, Accept-Signature-Scheme,
      // or Accept-Signature-Alg. It also carries no requirement: there
      // is no credential the agent could fetch that would change the
      // answer.
      if (status === 403) {
        return new Response(null, { status: 403 });
      }
      if (status !== 401) {
        return undefined;
      }

      const headers = new Headers();

      if (onSignatureChannel(err)) {
        headers.set(
          "signature-error",
          generateSignatureErrorHeader({
            error: err.code,
            ...(err.requiredInput && { required_input: [...err.requiredInput] }),
          }),
        );
        // The error names what went wrong; these name what would
        // succeed, so a caller recovers in one round trip instead of
        // by trial. Emitted per code rather than on every challenge —
        // §Error Responses ties each Accept-Signature-* to the failure
        // it answers.
        if (err.code === "unsupported_scheme") {
          headers.set("accept-signature-scheme", generateAcceptSignatureSchemeHeader(["jwt"]));
        }
        if (err.code === "unsupported_algorithm") {
          headers.set("accept-signature-alg", generateAcceptSignatureAlgHeader([...algorithms]));
        }
      }

      // A requirement decided during authenticate() wins: it is the
      // only one that can carry a resource token, since that needs the
      // verified person claims this method never sees.
      const requirement = err instanceof AAuthChallengeError ? err.requirement : buildRequirement();
      headers.set("aauth-requirement", formatRequirement(requirement));
      return new Response(null, { status: 401, headers });
    },
  };

  /**
   * Mint a resource token for a verified person and wrap it in the
   * `auth-token` challenge the agent needs.
   */
  async function buildAuthTokenChallenge(
    req: Request,
    person: PersonReference,
    agentJkt: string,
  ): Promise<Error> {
    const issue = issuance!;
    const scope = typeof issue.scope === "function" ? await issue.scope(req) : issue.scope;
    const account = await issue.account?.(req);

    const resourceToken = await issueResourceToken({
      signer: issue.signer,
      issuer: options.resource,
      person,
      agentJkt,
      scope,
      ...(issue.audience !== undefined && { audience: issue.audience }),
      ...(account !== undefined && { account }),
      ...(issue.lifetimeSeconds !== undefined && { lifetimeSeconds: issue.lifetimeSeconds }),
    });

    return new AAuthChallengeError(
      authTokenRequired(resourceToken),
      "An auth token is required; obtain one from your person server using the enclosed resource token",
    );
  }

  /**
   * Build the `AAuth-Requirement` for a request that produced no
   * challenge of its own — no credentials, or a credential that failed
   * before any person was established.
   *
   * The `auth-token` case is the interesting one. A resource token can
   * only be issued for a person this resource has verified, so when
   * none has been, there is nothing to enclose and
   * §Resource Access is explicit about the answer: challenge with
   * `person-token`. Emitting a bare `auth-token` instead would violate
   * §Auth Token Required, which makes the `resource-token` parameter
   * mandatory, and would strand the agent — it would be told to fetch
   * an auth token with no way to ask for one.
   *
   * Without issuance configured there is no resource token at any
   * point, so the bare requirement is all this scheme can offer. It at
   * least names what is missing.
   */
  function buildRequirement(): AAuthRequirement {
    switch (requiredToken) {
      case "person-token":
        return personTokenRequired();
      case "auth-token":
        if (!issuance) return authTokenRequired(undefined);
        return personTokenRequired();
      default:
        return agentTokenRequired();
    }
  }
}

/**
 * Verify the presented token against the types this resource accepts.
 *
 * The token's own `typ` selects the verifier rather than the resource
 * trying each in turn, so an `aa-person+jwt` at a resource requiring
 * an auth token is refused by `verifyAuthToken` for the reason that
 * actually applies (§Person Token Is Not Authorization) instead of
 * being quietly accepted by the person-token path.
 */
async function trustToken(
  raw: string,
  options: {
    accept: readonly AAuthTokenKind[];
    resource: string;
    resolver: KeyResolver;
    clockSkewSec: number;
    /**
     * Builds the `auth-token` challenge for a verified person token.
     * Absent when the resource has no signing key, in which case no
     * resource token can be offered.
     */
    issueChallenge?: (person: PersonReference) => Promise<Error>;
  },
): Promise<Omit<AAuthCredential, "capabilities" | "session" | "token">> {
  const { accept, resource, resolver, clockSkewSec, issueChallenge } = options;
  const typ = peekTyp(raw);

  const verifyOptions = { resource, resolver, clockSkewSec };

  if (typ === "aa-agent+jwt" && accept.includes("agent-token")) {
    return { type: "agent", claims: await verifyAgentToken(raw, verifyOptions) };
  }
  if (typ === "aa-person+jwt" && accept.includes("person-token")) {
    return { type: "person", claims: await verifyPersonToken(raw, verifyOptions) };
  }
  if (typ === "aa-auth+jwt" && accept.includes("auth-token")) {
    return { type: "auth", claims: await verifyAuthToken(raw, verifyOptions) };
  }

  // A person token at an endpoint that requires authorization. This is
  // the moment the protocol is built around, not an error: the person
  // token establishes *who*, and the resource answers with a resource
  // token saying *what it needs* for them. §Resource Access permits no
  // other order — a resource MUST have verified a person token or an
  // auth token before it issues one.
  //
  // Verified as a person token, deliberately. Routing it through the
  // auth-token verifier would reject it as a substitution attempt,
  // which is the right answer when the agent is trying to pass identity
  // off as authorization, and the wrong one here: the agent is not
  // claiming to be authorized, it is asking to become so. The
  // signature layer has already matched the token's `cnf.jwk` to the
  // signing key, so `agentJkt` — the thumbprint of that key — is the
  // one the resource token binds.
  if (typ === "aa-person+jwt" && accept.includes("auth-token")) {
    if (issueChallenge) {
      const claims = await verifyPersonToken(raw, verifyOptions);
      throw await issueChallenge(personReference(claims));
    }
    // No issuance configured, so there is no resource token to offer.
    // Fall through to the substitution check, which is what this is in
    // the absence of anything the agent could do about it.
    await verifyAuthToken(raw, verifyOptions);
  }

  throw new AAuthTokenError(
    "unexpected-type",
    `This resource does not accept a token of type "${String(typ)}" here`,
  );
}

/**
 * Read `typ` from a JWT header without verifying anything.
 *
 * Safe only because the value is used to *dispatch* to a verifier that
 * re-checks `typ` against what it expects. Nothing is trusted on the
 * strength of this read.
 */
function peekTyp(raw: string): string | undefined {
  const [header] = raw.split(".");
  if (!header) return undefined;
  try {
    const base64 = header.replace(/-/g, "+").replace(/_/g, "/");
    const decoded: unknown = JSON.parse(
      atob(base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), "=")),
    );
    const typ = (decoded as { typ?: unknown } | null)?.typ;
    return typeof typ === "string" ? typ : undefined;
  } catch {
    return undefined;
  }
}
