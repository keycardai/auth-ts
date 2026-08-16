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
  AAuthRequirement,
  AgentTokenClaims,
  AuthTokenClaims,
  KeyResolver,
  PersonTokenClaims,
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
      type: "person";
      claims: PersonTokenClaims;
      jkt: string;
      session?: string;
      capabilities: ReadonlySet<string>;
    }
  | {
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

      headers.set("aauth-requirement", formatRequirement(buildRequirement()));
      return new Response(null, { status: 401, headers });
    },
  };

  /**
   * Build the `AAuth-Requirement` for a failed request.
   *
   * `auth-token` is emitted without its `resource-token` parameter,
   * which the specification requires that challenge to carry. Minting
   * resource tokens is out of scope for this package — it needs a
   * resource signing key — and the core `Scheme` interface hands
   * `challenge()` only the error, never the request, so there is
   * nowhere to scope a token to the operation being attempted even if
   * we could sign one. Naming the requirement without the token still
   * tells the agent what kind of credential is missing, which beats a
   * bare 401; a resource running three- or four-party mode should add
   * the parameter once issuance exists.
   */
  function buildRequirement(): AAuthRequirement {
    switch (requiredToken) {
      case "person-token":
        return personTokenRequired();
      case "auth-token":
        return authTokenRequired(undefined);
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
  },
): Promise<Omit<AAuthCredential, "capabilities" | "session">> {
  const { accept, resource, resolver, clockSkewSec } = options;
  const typ = peekTyp(raw);

  const verifyOptions = { resource, resolver, clockSkewSec };

  if (typ === "aa-agent+jwt" && accept.includes("agent-token")) {
    const claims = await verifyAgentToken(raw, verifyOptions);
    return { type: "agent", claims, jkt: await calculateThumbprint(claims.cnf.jwk) };
  }
  if (typ === "aa-person+jwt" && accept.includes("person-token")) {
    const claims = await verifyPersonToken(raw, verifyOptions);
    return { type: "person", claims, jkt: await calculateThumbprint(claims.cnf.jwk) };
  }
  if (typ === "aa-auth+jwt" && accept.includes("auth-token")) {
    const claims = await verifyAuthToken(raw, verifyOptions);
    return { type: "auth", claims, jkt: await calculateThumbprint(claims.cnf.jwk) };
  }

  // A person token where only auth tokens are accepted is the
  // substitution §Person Token Is Not Authorization exists to stop.
  // Route it through the auth-token verifier so it fails with that
  // specific code, which an operator should be able to see in logs.
  if (typ === "aa-person+jwt" && accept.includes("auth-token")) {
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
