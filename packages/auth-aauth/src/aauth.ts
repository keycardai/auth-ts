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
 * It differs from every other scheme in this framework in two ways
 * that shape the whole implementation:
 *
 * **The credential is not in `Authorization`.** It arrives in
 * `Signature-Key`, as a JWT whose `cnf.jwk` is the key that signed the
 * request. `Authorization: AAuth <token68>` shows up only in
 * resource-managed mode, carrying an opaque *session* token that is
 * itself bound to the signature. So there is no header to pattern-match
 * the way Bearer does — the fast path keys off the signature headers.
 *
 * **The challenge is not `WWW-Authenticate`.** §Requirement Responses:
 * *"AAuth never conveys its own requirements via `WWW-Authenticate`."*
 * Failures produce `AAuth-Requirement` and `Signature-Error`, which
 * coexist happily with another scheme's `WWW-Authenticate` on the same
 * response.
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
 *   Response.json(auth.getSubject()),
 * )
 * ```
 */

import {
  calculateThumbprint,
  generateAcceptSignatureAlgHeader,
  generateAcceptSignatureSchemeHeader,
  generateSignatureErrorHeader,
  SignatureVerificationError,
  verify as verifySignature,
} from "@hellocoop/httpsig";
import type { SignatureAlgorithm, SignatureErrorCode } from "@hellocoop/httpsig";
import {
  AAuthTokenError,
  agentTokenRequired,
  DEFAULT_DRAFT,
  issueResourceToken,
  parseMission,
  personReference,
  authTokenRequired,
  formatRequirement,
  isAAuthTokenError,
  JwksKeyResolver,
  parseCapabilities,
  parseSessionToken,
  personTokenRequired,
  verifyAgentToken,
  verifyAuthToken,
  verifyPersonToken,
} from "@keycardai/aauth";
import type {
  AAuthDraft,
  AAuthRequirement,
  AgentTokenClaims,
  AuthTokenClaims,
  KeyResolver,
  PersonReference,
  PersonTokenClaims,
  ResourceSigner,
} from "@keycardai/aauth";
import { UnauthorizedError } from "@keycardai/auth-core";
import type { Scheme, SchemeResult, Verified, VerifyContext } from "@keycardai/auth-core";
import { adaptRequest, coveredComponents, hasSignatureHeaders } from "./request.js";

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
      /**
       * Which draft this credential was verified under.
       *
       * Present on every credential because the two drafts disagree
       * about what a token may omit — most sharply, a `-10` auth token
       * can carry a `scope` and no `sub`, naming nobody. Branching on
       * this is more honest than inferring the draft from which claims
       * happen to be present.
       */
      draft: AAuthDraft;
      type: "agent";
      claims: AgentTokenClaims;
      /** RFC 7638 thumbprint of the key that signed this request. */
      jkt: string;
      /** Session token from `Authorization: AAuth`, when one was presented and signed over. */
      session?: string;
      /** Capabilities the agent declared via `AAuth-Capabilities`. Empty when it declared none. */
      capabilities: ReadonlySet<string>;
    }
  | {
      draft: AAuthDraft;
      type: "person";
      claims: PersonTokenClaims;
      jkt: string;
      session?: string;
      capabilities: ReadonlySet<string>;
    }
  | {
      draft: AAuthDraft;
      type: "auth";
      claims: AuthTokenClaims;
      jkt: string;
      session?: string;
      capabilities: ReadonlySet<string>;
    };

/**
 * Resolves a verified AAuth credential to a subject.
 *
 * Return the subject, or `{ subject, context }` to surface additional
 * payload (granted scope, mission, tenant) for `auth.getContext()`.
 * Return `null` or `undefined` to reject — the scheme emits the
 * configured requirement challenge.
 *
 * Throw `UnauthorizedError` to reject with an explanation, or
 * `ForbiddenError` when the agent is authenticated but not permitted.
 * Any other throw is treated as unexpected and reaches the core
 * middleware's fail-forward path.
 */
export type AAuthVerify<TSubject, TContext = void> = (
  credential: AAuthCredential,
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
   * Under the editor's draft this may be omitted for three-party: the
   * audience is then the person server that issued the person token
   * this resource verified.
   *
   * Under `draft: '10'` there is no person token to take an issuer
   * from, so an explicit audience is REQUIRED — either the access
   * server, or the person server named by the agent token's `ps` claim
   * (difference 4). `audienceFor` covers the latter, since that value
   * is only known per request.
   */
  audience?: string;

  /**
   * Per-request audience, for `draft: '10'` three-party.
   *
   * `-10` derives the person server from the calling agent's own `ps`
   * claim, so it varies by caller and cannot be configured statically.
   * Return `undefined` to fall back to `audience`.
   */
  audienceFor?: (agent: AgentTokenClaims) => string | undefined;

  /** The account the authorization is for (§Account Binding). */
  account?: (req: Request) => string | undefined | Promise<string | undefined>;

  /** Token lifetime in seconds. Default and maximum 300. */
  lifetimeSeconds?: number;
};

export type AAuthOptions<TSubject, TContext = void> = {
  /**
   * Which AAuth draft this resource speaks. Defaults to
   * {@link DEFAULT_DRAFT} (`'editor'`).
   *
   * Not a leniency setting — it changes the shape of the exchange. The
   * clearest symptom of getting it wrong is the challenge ladder:
   *
   * ```
   * '10'      agent token  → 401 auth-token + resource-token
   * 'editor'  agent token  → 401 person-token
   *           person token → 401 auth-token + resource-token
   * ```
   *
   * A `-10` agent answered with `requirement=person-token` has no way
   * to satisfy it: person tokens do not exist in that draft. See
   * `draft.ts` in `@keycardai/aauth` for the full set of differences.
   */
  draft?: AAuthDraft;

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
   * permits: a resource MUST have verified a person token before it
   * issues a resource token, because only a person server can redeem
   * one.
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
   * `signature_window` in resource metadata.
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
   * if your deployment restricts outbound requests.
   */
  resolver?: KeyResolver;

  /** Resolves a verified credential to a subject. See {@link AAuthVerify}. */
  verify: AAuthVerify<TSubject, TContext>;
};

/** The four components every AAuth signature must cover (§Covered Components). */
const MANDATED_COMPONENTS = ["@method", "@authority", "@path", "signature-key"] as const;

const DEFAULT_ALGORITHMS: readonly SignatureAlgorithm[] = ["Ed25519", "ES256"];
const DEFAULT_SIGNATURE_WINDOW = 60;

/**
 * Carries the `Signature-Error` code and companion headers from where
 * a failure is detected to `challenge()`, which builds the response.
 *
 * Subclasses `UnauthorizedError` so the core middleware treats it as
 * an ordinary authentication failure. §Verification pins *every*
 * signature failure to 401 — even the ones the HTTP Signature Keys
 * draft would make 400 — because an AAuth request is authenticated by
 * its signature, so a signature that does not verify is an
 * authentication failure and one status keeps agent retry logic
 * uniform.
 */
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

class AAuthSignatureError extends UnauthorizedError {
  readonly signatureError: SignatureErrorCode;
  readonly requiredInput?: readonly string[];
  readonly acceptAlgorithms?: readonly string[];
  readonly acceptSchemes?: readonly string[];

  constructor(
    signatureError: SignatureErrorCode,
    message: string,
    extra: {
      requiredInput?: readonly string[];
      acceptAlgorithms?: readonly string[];
      acceptSchemes?: readonly string[];
      cause?: unknown;
    } = {},
  ) {
    super(message, {
      code: signatureError,
      ...(extra.cause !== undefined && { cause: extra.cause }),
    });
    this.name = "AAuthSignatureError";
    this.signatureError = signatureError;
    if (extra.requiredInput) this.requiredInput = extra.requiredInput;
    if (extra.acceptAlgorithms) this.acceptAlgorithms = extra.acceptAlgorithms;
    if (extra.acceptSchemes) this.acceptSchemes = extra.acceptSchemes;
  }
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
  const algorithms = [...(options.algorithms ?? DEFAULT_ALGORITHMS)];
  const resolver = options.resolver ?? new JwksKeyResolver();
  const signatureWindow = options.signatureWindow ?? DEFAULT_SIGNATURE_WINDOW;
  const required = [...MANDATED_COMPONENTS, ...(options.additionalComponents ?? [])];
  const issuance = options.resourceToken;
  const draft = options.draft ?? DEFAULT_DRAFT;

  if (issuance && !accept.includes("auth-token")) {
    // Issuing resource tokens only makes sense at a resource that will
    // then accept the auth tokens they lead to. Configuring one without
    // the other is a misconfiguration that would otherwise surface as
    // an agent looping: challenged for an auth token, then refused for
    // presenting one.
    throw new Error("aauth: `resourceToken` requires `accept` to include 'auth-token'");
  }

  return {
    async authenticate(req) {
      // Fast path. No signature headers at all means the caller is not
      // speaking AAuth — an ordinary unauthenticated client, or one
      // using another scheme. Return undefined rather than throwing,
      // as the core middleware's no-credentials contract expects.
      if (!hasSignatureHeaders(req)) {
        return undefined;
      }

      const signatureInput = req.headers.get("signature-input");
      if (!signatureInput || !req.headers.has("signature") || !req.headers.has("signature-key")) {
        // Some signature headers but not all three (§Verification,
        // step 1). AAuth was attempted and is incomplete, which is a
        // failure rather than an abstention.
        throw new AAuthSignatureError("invalid_request", "Incomplete HTTP message signature");
      }

      // Check covered components before verifying. §Verification puts
      // this at step 2, ahead of key resolution, so a signature that
      // omits a mandated component is rejected without any outbound
      // fetch on our part.
      const covered = coveredComponents(signatureInput);
      const missing = required.filter(
        (component) => !covered.some((c) => c.toLowerCase() === component.toLowerCase()),
      );
      if (missing.length > 0) {
        throw new AAuthSignatureError(
          "invalid_input",
          `Signature does not cover ${missing.join(", ")}`,
          { requiredInput: required },
        );
      }

      const verifyRequest = await adaptRequest(req, covered);

      let result;
      try {
        result = await verifySignature(verifyRequest, {
          maxClockSkew: signatureWindow,
          supportedAlgorithms: algorithms,
        });
      } catch (cause) {
        // `verify()` reports failures on the result rather than by
        // throwing, so this is the belt-and-braces path for a genuine
        // surprise — a bug, or a future version that starts throwing.
        throw toSignatureError(cause, algorithms);
      }

      if (!result.verified) {
        // The failed result carries the Signature-Error code the
        // server should report, and the accepted algorithm list when
        // the cause was an unacceptable one. Both must be read off the
        // result: collapsing every failure to `invalid_signature`
        // would tell an agent that presented a well-formed request
        // under an algorithm we decline that its signature was bad,
        // which is both wrong and unrecoverable.
        throw new AAuthSignatureError(
          result.signatureError?.error ?? "invalid_signature",
          result.error ?? "HTTP message signature did not verify",
          {
            ...(result.signatureError?.required_input && {
              requiredInput: result.signatureError.required_input,
            }),
            ...(result.acceptSignatureAlg && { acceptAlgorithms: result.acceptSignatureAlg }),
            ...(result.signatureError?.error === "unsupported_scheme" && {
              acceptSchemes: ["jwt"],
            }),
          },
        );
      }

      // §Keying Material: agents MUST use `scheme=jwt`. The other
      // schemes the Signature-Key draft defines convey a bare key or a
      // hardware-key delegation, neither of which carries the AAuth
      // token this resource needs in order to know anything about who
      // is calling.
      if (result.keyType !== "jwt" || !result.jwt) {
        throw new AAuthSignatureError(
          "unsupported_scheme",
          `AAuth requires Signature-Key scheme=jwt, got "${result.keyType}"`,
          { acceptSchemes: ["jwt"] },
        );
      }

      // The signature verified against this token's `cnf.jwk`, which
      // proves possession of the key — but proves nothing about the
      // token itself. Everything that makes it trustworthy happens
      // here.
      let credential;
      try {
        credential = await trustToken(result.jwt.raw, {
          accept,
          resource: options.resource,
          resolver,
          clockSkewSec: signatureWindow,
          draft,
          ...(issuance &&
            draft === "editor" && {
              issueChallenge: (person, agentJkt) => buildAuthTokenChallenge(req, person, agentJkt),
            }),
          ...(issuance &&
            draft === "10" && {
              issueForAgent: (agent, agentJkt) => buildDraft10Challenge(req, agent, agentJkt),
            }),
        });
      } catch (cause) {
        // `AAuthTokenError` carries no HTTP status, and the core
        // middleware classifies by `status`: without one it reads as
        // an unexpected error, takes the fail-forward path, and emits
        // a bare 401 with no challenge at all. Restating it as a 401
        // is what lets the agent learn what to present instead.
        if (isAAuthTokenError(cause)) {
          throw new UnauthorizedError(cause.message, { code: cause.code, cause });
        }
        throw cause;
      }

      const session = parseSessionToken(req.headers, covered);
      if (session.present && "rejected" in session) {
        throw new AAuthSignatureError(
          "invalid_request",
          session.rejected === "unsigned"
            ? "Authorization: AAuth was presented but the signature does not cover it"
            : `Authorization: AAuth credential is ${session.rejected}`,
        );
      }

      const verified = await options.verify(
        {
          ...credential,
          capabilities: parseCapabilities(req.headers.get("aauth-capabilities")),
          ...(session.present && "token" in session && { session: session.token }),
        } as AAuthCredential,
        { req },
      );
      if (verified == null) {
        throw new UnauthorizedError("AAuth credential was not accepted");
      }

      return toSuccess<TSubject, TContext>(verified);
    },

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

      if (err instanceof AAuthSignatureError) {
        headers.set(
          "signature-error",
          generateSignatureErrorHeader({
            error: err.signatureError,
            ...(err.requiredInput && { required_input: [...err.requiredInput] }),
          }),
        );
        // The error names what went wrong; these name what would
        // succeed, so a caller recovers in one round trip instead of
        // by trial.
        if (err.acceptSchemes) {
          headers.set(
            "accept-signature-scheme",
            generateAcceptSignatureSchemeHeader([...err.acceptSchemes]),
          );
        }
        if (err.acceptAlgorithms) {
          headers.set(
            "accept-signature-alg",
            generateAcceptSignatureAlgHeader([...err.acceptAlgorithms]),
          );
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
   * Mint a `-10` resource token from a verified agent token.
   *
   * The audience is the one input `-10` cannot derive locally: with no
   * person token to read an issuer from, it is either the resource's
   * own access server or the person server the *agent* named in its
   * `ps` claim (difference 4). That second case is per-caller, hence
   * `audienceFor`.
   */
  async function buildDraft10Challenge(
    req: Request,
    agent: AgentTokenClaims,
    agentJkt: string,
  ): Promise<Error> {
    const issue = issuance!;
    const audience = issue.audienceFor?.(agent) ?? issue.audience ?? agent.ps;
    if (audience === undefined) {
      // Nothing to address the token to. The agent declared no person
      // server and this resource has no access server, which under
      // `-10` means resource-managed authorization is the only path
      // left — not something a resource token can express.
      throw new AAuthTokenError(
        "missing-claim",
        "Cannot issue a draft-10 resource token: no access server configured and the agent token declares no ps",
      );
    }

    const scope = typeof issue.scope === "function" ? await issue.scope(req) : issue.scope;
    const account = await issue.account?.(req);
    // Difference 10: `-10` takes the mission from a request header the
    // agent controls, rather than from a verified person token.
    const mission = parseMission(req.headers.get("aauth-mission"));

    const resourceToken = await issueResourceToken({
      draft: "10",
      signer: issue.signer,
      issuer: options.resource,
      audience,
      agent: { agent: agent.sub, ...(mission !== undefined && { mission }) },
      agentJkt,
      scope,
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
   * §Resource Access and Resource Tokens is explicit about the answer:
   * challenge with `person-token`. Emitting a bare `auth-token`
   * instead would violate §Auth Token Required, which makes the
   * `resource-token` parameter mandatory, and would strand the agent —
   * it would be told to fetch an auth token with no way to ask for one.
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
        // Difference 3. Under the editor's draft a resource token needs
        // a verified person, so with nothing to issue against the
        // answer is `person-token`. Under `-10` there is no such step:
        // an agent token would have produced a resource token above, so
        // reaching here means no credential was presented at all, and
        // the honest answer names the agent token we need first.
        if (!issuance) return authTokenRequired(undefined);
        return draft === "10" ? agentTokenRequired() : personTokenRequired();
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
    draft: AAuthDraft;
    /**
     * Builds the `auth-token` challenge for a verified person token
     * (editor's draft). Absent when the resource has no signing key,
     * in which case no resource token can be offered.
     */
    issueChallenge?: (person: PersonReference, agentJkt: string) => Promise<Error>;
    /**
     * Builds the `auth-token` challenge for a verified agent token
     * (`-10`). Absent for the same reason, and under the editor's
     * draft always absent — issuing off an agent token is precisely
     * what that draft forbids.
     */
    issueForAgent?: (agent: AgentTokenClaims, agentJkt: string) => Promise<Error>;
  },
): Promise<Omit<AAuthCredential, "capabilities" | "session">> {
  const { accept, resource, resolver, clockSkewSec, draft, issueChallenge, issueForAgent } =
    options;
  const typ = peekTyp(raw);

  const verifyOptions = { resource, resolver, clockSkewSec, draft };

  if (typ === "aa-agent+jwt" && accept.includes("agent-token")) {
    const claims = await verifyAgentToken(raw, verifyOptions);
    return { draft, type: "agent", claims, jkt: await calculateThumbprint(claims.cnf.jwk) };
  }

  // Difference 3, the `-10` branch. An agent token is sufficient input
  // to issue a resource token there: no person token exists, and the
  // audience comes from the agent's own `ps` claim. Under the editor's
  // draft this same request falls through to a `person-token`
  // challenge, because a resource MUST verify one first.
  if (typ === "aa-agent+jwt" && draft === "10" && accept.includes("auth-token") && issueForAgent) {
    const claims = await verifyAgentToken(raw, verifyOptions);
    throw await issueForAgent(claims, await calculateThumbprint(claims.cnf.jwk));
  }
  if (typ === "aa-person+jwt" && accept.includes("person-token")) {
    const claims = await verifyPersonToken(raw, verifyOptions);
    return { draft, type: "person", claims, jkt: await calculateThumbprint(claims.cnf.jwk) };
  }
  if (typ === "aa-auth+jwt" && accept.includes("auth-token")) {
    const claims = await verifyAuthToken(raw, verifyOptions);
    return { draft, type: "auth", claims, jkt: await calculateThumbprint(claims.cnf.jwk) };
  }

  // A person token at an endpoint that requires authorization. This is
  // the moment the protocol is built around, not an error: the person
  // token establishes *who*, and the resource answers with a resource
  // token saying *what it needs* for them. §Resource Access and
  // Resource Tokens permits no other order — a resource MUST have
  // verified a person token before it issues one.
  //
  // Verified as a person token, deliberately. Routing it through the
  // auth-token verifier would reject it as a substitution attempt,
  // which is the right answer when the agent is trying to pass identity
  // off as authorization, and the wrong one here: the agent is not
  // claiming to be authorized, it is asking to become so.
  // Editor's draft only — `-10` never sees a person token at all.
  if (typ === "aa-person+jwt" && accept.includes("auth-token")) {
    if (issueChallenge) {
      const claims = await verifyPersonToken(raw, verifyOptions);
      throw await issueChallenge(
        personReference(claims),
        await calculateThumbprint(claims.cnf.jwk),
      );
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

/**
 * Map a failure from the signature layer onto our error type.
 *
 * `SignatureVerificationError` already carries the `Signature-Error`
 * code the server should report, so there is nothing to infer from
 * message text. Anything else is a genuine surprise and is reported as
 * `invalid_signature` rather than being allowed to escape as a 5xx —
 * a malformed request must not read as a server fault.
 */
function toSignatureError(cause: unknown, algorithms: readonly SignatureAlgorithm[]): Error {
  if (cause instanceof SignatureVerificationError) {
    return new AAuthSignatureError(cause.code, cause.message, {
      cause,
      ...(cause.requiredInput && { requiredInput: cause.requiredInput }),
      ...(cause.code === "unsupported_algorithm" && { acceptAlgorithms: algorithms }),
      ...(cause.code === "unsupported_scheme" && { acceptSchemes: ["jwt"] }),
    });
  }
  if (isAAuthTokenError(cause)) return cause;
  return new AAuthSignatureError(
    "invalid_signature",
    cause instanceof Error ? cause.message : String(cause),
    { cause },
  );
}

/**
 * Normalize the `Verified` union a verify callback may return into the
 * `{ subject, context? }` the core middleware expects. Mirrors the
 * helper of the same name in the Bearer scheme.
 */
function toSuccess<TSubject, TContext>(
  verified: TSubject | { subject: TSubject; context?: TContext },
): SchemeResult<TSubject, TContext> {
  if (isRichVerified<TSubject, TContext>(verified)) {
    return verified.context === undefined
      ? { subject: verified.subject }
      : { subject: verified.subject, context: verified.context };
  }
  return { subject: verified };
}

function isRichVerified<TSubject, TContext>(
  v: TSubject | { subject: TSubject; context?: TContext },
): v is { subject: TSubject; context?: TContext } {
  return typeof v === "object" && v !== null && "subject" in v;
}
