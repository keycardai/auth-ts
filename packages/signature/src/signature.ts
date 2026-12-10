import type { SignatureAlgorithm, VerificationResult } from "@hellocoop/httpsig";
import {
  DEFAULT_COMPONENTS_GET,
  generateAcceptSignatureAlgHeader,
  generateAcceptSignatureHeader,
  generateAcceptSignatureSchemeHeader,
  generateSignatureErrorHeader,
  isInnerList,
  parseDictionary,
  verify,
} from "@hellocoop/httpsig";
import type { Scheme, Verified } from "@keycardai/auth-core";
import { ForbiddenError } from "@keycardai/auth-core";
import { SignatureError, isSignatureError } from "./errors.js";
import type { SignatureErrorShape } from "./errors.js";

/**
 * Signature-Key proof of possession as an `@keycardai/auth-core` scheme:
 * HTTP Message Signatures (RFC 9421) with the key conveyed in the
 * `Signature-Key` header (draft-hardt-httpbis-signature-key).
 *
 * The sender signs the request with the private half of a key pair and
 * conveys the public half in `Signature-Key`. Verifying the signature proves
 * the sender holds that key, which is the only thing that makes it worth
 * binding a credential to — a key merely asserted in a request body proves
 * nothing, since anyone can copy one out of a captured request and claim it.
 *
 * The subject this scheme authenticates is the proven key itself, in the
 * registered key distribution scheme's own proof shape. That is deliberately
 * not a "who" — on a bootstrap endpoint there is no identity yet; proving
 * the key is the whole act of authentication, and what the key *means* is
 * the deployment's `verify` callback's business. AAuth profiles this
 * mechanism (its HTTPSig presentation profile is where the component
 * requirements come from), and a companion proof mechanism (DPoP, say)
 * composes alongside as a second scheme — auth-core aggregates their
 * challenges, carrying `Signature-Error` and the `Accept-Signature-*`
 * fields across the merge like any other challenge header.
 *
 * This package's second scheme, when it arrives, is the `HTTPSig`
 * authorization scheme of draft-richer-oauth-signature: an access token in
 * `Authorization: HTTPSig`, the signing key discovered from the token's
 * `cnf` rather than from `Signature-Key`. Key-first and token-first halves
 * of the same RFC 9421 machinery; the export names say which one you are
 * mounting.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9421 HTTP Message Signatures
 */

/**
 * A public JSON Web Key (RFC 7517).
 *
 * The index signature is left open so unrecognised parameters reach the
 * caller instead of being dropped here. The private-material members of
 * RFC 7518 are excluded by type — constructing one with a `d` is a compile
 * error, making the name's claim structural rather than aspirational.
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

/**
 * What the signature layer established about the request, alongside the
 * library's own result — handed to a {@link VerifiedKeyScheme} so a
 * profile built on this scheme can enforce rules the mechanism itself
 * has no opinion on.
 *
 * `coveredComponents` is the canonical example: a session credential in
 * `Authorization` is only trustworthy if the signature covers
 * `authorization`, and only the signature layer knows what was covered.
 * `request` is here for per-request decisions a profile makes after
 * possession is proven — reading its own headers, minting a challenge
 * from its body — without re-deriving what was already parsed.
 */
export interface SignatureVerifyContext {
  /** The request whose signature verified. Its body is unconsumed. */
  request: Request;
  /** The components the verified signature covers, as signed. */
  coveredComponents: readonly string[];
}

/**
 * How a `Signature-Key` scheme interprets a verified signature — the value a
 * key-scheme factory (`hwk`, `jwt`) returns, registered in
 * {@link SignatureSchemeOptions.schemes} under the scheme's own name.
 *
 * The split mirrors what the schemes mean: the shared machinery proves the
 * sender holds the key; *how the key arrived* — inline, or named by an
 * assertion that still needs validating — is each scheme's own story, told to
 * its own `verify` callback in its own proof shape.
 */
export interface VerifiedKeyScheme<TSubject, TContext = unknown> {
  /**
   * Interpret a verified signature. The first argument is the library's
   * own {@link VerificationResult} — everything verification
   * established, including the per-scheme extras (`jwt` for an
   * assertion-conveyed key, say) — a deliberate coupling to
   * `@hellocoop/httpsig`, accepted for now: the alternative is
   * re-describing the library's answer in a shape of our own, one field
   * at a time, for no consumer but this dispatch. The second is this
   * module's {@link SignatureVerifyContext}. A scheme factory narrows
   * both to its own proof shape before its deployment `verify` callback
   * sees them.
   */
  verified(
    result: VerificationResult,
    ctx: SignatureVerifyContext,
  ): Verified<TSubject, TContext> | Promise<Verified<TSubject, TContext>>;
}

/**
 * Every `Signature-Key` scheme this module can verify — what bounds a
 * {@link SignatureSchemeOptions.schemes} registration, checked at
 * construction rather than encoded in the map's key type: the bound is
 * `@hellocoop/httpsig`'s internals, not the protocol's, and a type would
 * enforce the library's present limits on every future caller.
 *
 * `hwk` carries the key inline, which is what a sender with no credentials
 * yet has to use. `jwt` carries it inside an assertion — for AAuth, the
 * agent's own agent token — and the two mean entirely different things about
 * the sender, which is why an endpoint names the ones it will take rather
 * than inheriting a global list. `jkt_jwt` and `jwks_uri` remain
 * unimplemented; `jwks_uri` in particular makes the verifier fetch a key
 * from a URL the request chose, a request-forgery surface needing its own
 * egress policy.
 */
const SUPPORTED_SIGNATURE_SCHEMES: readonly string[] = ["hwk", "jwt"];

/**
 * Signature algorithms accepted by default, as fully-specified JOSE
 * identifiers — what {@link SignatureSchemeOptions.algorithms} narrows.
 *
 * Ed25519 because AAuth recommends it; ES256 because that is what
 * hardware-backed keys (TPMs, secure enclaves, cloud KMS) generally
 * produce, and hardware-rooted keys are where this is headed. Both are
 * fully-specified, as the draft requires: a polymorphic identifier leaves the
 * algorithm to be inferred from the key, and a symmetric one would mean the
 * verifier holds the secret, which proves nothing about the sender.
 */
export const ACCEPTED_SIGNATURE_ALGORITHMS: readonly SignatureAlgorithm[] = ["Ed25519", "ES256"];

/**
 * Components every signature must cover, body or no body — the default
 * for {@link SignatureSchemeOptions.requiredComponents}.
 *
 * The four the AAuth HTTPSig profile mandates: `@method`, `@authority`,
 * `@path`, and `signature-key`. Each closes a request-substitution attack,
 * and all four are derivable by the sender at signing time on every
 * platform — omitting one would let a captured signature be replayed
 * against a different method, host, path, or key.
 */
export const REQUIRED_COMPONENTS_BODYLESS: readonly string[] = [...DEFAULT_COMPONENTS_GET];

/**
 * The components {@link SignatureSchemeOptions.requireContentDigest} adds
 * on a request carrying a body: without them the body is not
 * integrity-protected, and the body is typically what decides what is
 * authorized.
 */
const BODY_COMPONENTS: readonly string[] = ["content-type", "content-digest"];

/**
 * Components a signature over a request with a body must cover, under the
 * default profile.
 *
 * The four above plus `content-type` and `content-digest`, which a PS or
 * AS profile requires on a request carrying a body. Conditional on there
 * being a body, not on the method: a polled `GET` at a pending URL has
 * nothing to digest, and demanding a digest of it would make a polling
 * contract unimplementable.
 */
export const REQUIRED_COMPONENTS: readonly string[] = [
  ...DEFAULT_COMPONENTS_GET,
  ...BODY_COMPONENTS,
];

/**
 * The components a signature covers, read off `Signature-Input` before
 * anything is verified.
 *
 * The label comes from `Signature-Key`, which the draft requires to be a
 * Dictionary with exactly one member — the same way the library discovers it.
 * Returns `undefined` for anything unparseable: coverage cannot be judged,
 * and the library's own verification is left to name what is malformed with
 * a more precise error than a coverage check could.
 */
function coveredComponents(headers: Headers): string[] | undefined {
  const keyHeader = headers.get("signature-key");
  const inputHeader = headers.get("signature-input");
  if (!keyHeader || !inputHeader) return undefined;

  try {
    const [label] = [...parseDictionary(keyHeader).keys()];
    if (label === undefined) return undefined;

    const member = parseDictionary(inputHeader).get(label);
    if (!member || !isInnerList(member)) return undefined;

    const [items] = member;
    return items.map(([component]) => String(component));
  } catch {
    return undefined;
  }
}

/** What `signature()` resolves its options into, shared by its paths. */
type ResolvedProfile = {
  authority: (request: Request) => string;
  acceptedSchemes: readonly string[];
  algorithms: readonly SignatureAlgorithm[];
  requiredComponents: readonly string[];
  requireContentDigest: boolean;
  maxClockSkew: number | undefined;
  status: number | undefined;
};

/**
 * The components a request must cover under the profile: the configured
 * base, plus the body set when the profile demands a digest and the
 * request actually carries a body.
 */
function requiredFor(profile: ResolvedProfile, hasBody: boolean): readonly string[] {
  if (!profile.requireContentDigest || !hasBody) return profile.requiredComponents;
  const required = [...profile.requiredComponents];
  for (const component of BODY_COMPONENTS) {
    if (!required.includes(component)) required.push(component);
  }
  return required;
}

/**
 * The shared verification: the library's checks plus this profile's
 * (accepted schemes, required component coverage), returning the library's
 * own {@link VerificationResult} for a {@link VerifiedKeyScheme} to
 * interpret, and the covered components for its context.
 *
 * Coverage is checked before the signature where the headers parse —
 * the specification's own ordering, and it means a signature that omits
 * a mandated component is refused without any cryptography. When they
 * do not parse, coverage cannot be judged and verification is left to
 * name what is malformed with its more precise error.
 */
async function verifySignature(
  req: Request,
  profile: ResolvedProfile,
): Promise<{ result: VerificationResult; covered: readonly string[] }> {
  const url = new URL(req.url);

  // Copy the headers into this realm's Headers before handing them over.
  // The library branches on `headers instanceof Headers`, falling back to
  // Object.entries() for anything else. On a ponyfilled fetch
  // implementation's Headers that enumerates internal fields instead of
  // header names, so every header reads as absent and the first one
  // verify() looks for, Signature-Key, is reported missing. A same-realm
  // Headers is also what makes this independent of whichever fetch
  // implementation is in front of us.
  const headers = new Headers(req.headers);

  const covered = coveredComponents(headers);
  const required = requiredFor(profile, req.body !== null);
  if (covered !== undefined) {
    const missing = required.filter(
      (c) => !covered.some((x) => x.toLowerCase() === c.toLowerCase()),
    );
    if (missing.length > 0) {
      throw new SignatureError(`The signature does not cover ${missing.join(", ")}.`, {
        code: "invalid_input",
        requiredInput: [...required],
        ...(profile.status !== undefined ? { status: profile.status } : {}),
      });
    }
  }

  // `undefined` rather than an empty buffer for a request with no body —
  // a polled GET, say: it has nothing to digest, and a zero-byte body
  // would be held to the digest rule. Under a profile that does not
  // mandate the digest, the body is buffered only when the signature
  // covers it — integrity the signer offered is still checked, and a
  // request whose body goes unsigned is not paid for. The clone leaves
  // the request's own body unconsumed for the handler downstream.
  const digestCovered =
    profile.requireContentDigest ||
    (covered?.some((c) => c.toLowerCase() === "content-digest") ?? false);
  const body =
    req.body === null || !digestCovered
      ? undefined
      : new Uint8Array(await req.clone().arrayBuffer());

  const result = await verify(
    {
      method: req.method,
      authority: profile.authority(req),
      path: url.pathname,
      query: url.search.slice(1),
      headers,
      // Omitted rather than passed as undefined: the verifier decides
      // whether the digest rule applies by whether the member is there
      // at all.
      ...(body !== undefined && { body }),
    },
    {
      supportedAlgorithms: [...profile.algorithms],
      requireContentDigest: profile.requireContentDigest,
      ...(profile.maxClockSkew !== undefined && { maxClockSkew: profile.maxClockSkew }),
    },
  );

  if (!result.verified) {
    const requiredInput = result.signatureError?.required_input;
    throw new SignatureError(result.error ?? "The message signature did not verify.", {
      code: result.signatureError?.error ?? "invalid_signature",
      ...(requiredInput ? { requiredInput } : {}),
      ...(profile.status !== undefined ? { status: profile.status } : {}),
    });
  }

  // Which schemes are acceptable is the endpoint's decision, not a property
  // of signatures in general: a bootstrap endpoint takes an inline key
  // because the caller has no credential yet, while an endpoint that expects
  // an issued token must not.
  if (!profile.acceptedSchemes.includes(result.keyType)) {
    throw new SignatureError(
      `The "${result.keyType}" Signature-Key scheme is not accepted here. Accepted: ${profile.acceptedSchemes.join(", ")}.`,
      {
        code: "unsupported_scheme",
        ...(profile.status !== undefined ? { status: profile.status } : {}),
      },
    );
  }

  // A verified signature has parseable headers, so this re-parse cannot
  // miss: it only runs when the pre-verify parse abstained.
  return { result, covered: covered ?? coveredComponents(headers) ?? [] };
}

/**
 * Turn a rejected signature into a response that tells the caller how to
 * sign — the scheme's `challenge`, in its own function.
 *
 * The `Accept-Signature*` fields are what make a first, unsigned request a
 * usable discovery step rather than a dead end: they state the components to
 * cover, the schemes accepted, and the algorithms accepted, so a client can
 * correct itself without reading this source.
 *
 * Headers only — the machine-readable answer is theirs, and a body would
 * invite reading it for one. A deployment that wants a body mounts a
 * boundary that authors one; in throw mode these headers ride the thrown
 * error and the boundary owns the rest.
 *
 * @param error The rejection to report.
 * @param profile The mount's resolved profile — the same sets verification
 *   enforces, so the challenge cannot advertise what the endpoint would
 *   then refuse.
 * @param components The components this endpoint tells a caller to cover.
 */
function signatureChallenge(
  error: SignatureErrorShape,
  profile: ResolvedProfile,
  components: readonly string[],
): Response {
  const response = new Response(null, { status: error.status });

  response.headers.set(
    "Signature-Error",
    generateSignatureErrorHeader(
      error.requiredInput
        ? { error: error.code, required_input: [...error.requiredInput] }
        : { error: error.code },
    ),
  );
  response.headers.set(
    "Accept-Signature",
    generateAcceptSignatureHeader({
      label: "sig",
      components: [...components],
    }),
  );
  response.headers.set(
    "Accept-Signature-Scheme",
    generateAcceptSignatureSchemeHeader([...profile.acceptedSchemes]),
  );
  response.headers.set(
    "Accept-Signature-Alg",
    generateAcceptSignatureAlgHeader([...profile.algorithms]),
  );

  return response;
}

export interface SignatureSchemeOptions<TSubject, TContext = unknown> {
  /**
   * The authority the signature must cover, resolved per request.
   *
   * A server that knows its own host states it and ignores the
   * argument — the strongest binding, since a signature made for one
   * host then verifies nowhere else. A profile whose servers are known
   * by many hosts (a resource reached as it was dialed) may derive it
   * from the request URL instead; the signature still covers whatever
   * is chosen, so a caller cannot substitute an authority after
   * signing.
   */
  authority(request: Request): string;
  /**
   * The `Signature-Key` schemes the endpoint accepts, each under its own
   * scheme name — the endpoint's policy, stated as configuration: the map's
   * keys are the accepted set (advertised in `Accept-Signature-Scheme`, in
   * insertion order of preference), and each value is that scheme's factory
   * output carrying its own `verify` callback ({@link VerifiedKeyScheme}). A
   * bootstrap endpoint registers the bare key (`hwk`); one expecting an
   * issued assertion registers `jwt`.
   *
   * A scheme's `verify` turns the proof into the deployment's subject — the
   * framework's own idiom (a Bearer scheme's `verify` turns a token into a
   * user). Return `{ subject, context? }`; return `null` or `undefined` for
   * a key that verified cryptographically but is not acceptable, which
   * refuses with a generic 401 — there is no signing advice that would help,
   * so the challenge abstains. A thrown `AuthError` passes through as this
   * scheme's refusal.
   */
  schemes: Readonly<Record<string, VerifiedKeyScheme<TSubject, TContext>>>;
  /**
   * The components every signature must cover, whatever the request's
   * shape. Defaults to {@link REQUIRED_COMPONENTS_BODYLESS} — the four
   * the AAuth profile mandates. A profile that demands more (a resource
   * declaring `additional_signature_components`, say) appends to the
   * four rather than replacing them: each closes a replay avenue the
   * others do not.
   */
  requiredComponents?: readonly string[];
  /**
   * Whether a request carrying a body must cover `content-type` and
   * `content-digest`, and have the digest validate. Defaults to `true` —
   * the PS/AS profile, where the body carries the members that decide
   * what is authorized. A resource serving arbitrary APIs sets `false`,
   * which is the profile's own exemption: the digest is then validated
   * only when the signer chose to cover it, and the body is not
   * buffered otherwise.
   */
  requireContentDigest?: boolean;
  /**
   * Signature algorithms accepted, as fully-specified JOSE identifiers.
   * Defaults to {@link ACCEPTED_SIGNATURE_ALGORITHMS}. Narrowing is
   * policy, not capability: accepting an algorithm the protocol does not
   * expect widens the attack surface for nothing, and the accepted set
   * is advertised in `Accept-Signature-Alg` so recovery costs one round
   * trip.
   */
  algorithms?: readonly SignatureAlgorithm[];
  /**
   * How far the signature's `created` timestamp may be from this
   * server's clock, in seconds — the signature validity window.
   * Defaults to the library's own (60, the specification's default); a
   * server that advertises a different `signature_window` states it
   * here so the two cannot disagree.
   */
  maxClockSkew?: number;
  /**
   * The components this endpoint's challenges tell a caller to cover.
   * Defaults to what verification would require of a request with a body
   * under this profile; an endpoint that takes none passes
   * {@link REQUIRED_COMPONENTS_BODYLESS}, so it does not answer a
   * bodyless request by asking for a digest of nothing. Verification
   * itself chooses its required set by whether the request actually
   * carries a body.
   */
  components?: readonly string[];
  /**
   * The status this mount's profile answers signature failures with.
   * Defaults to the HTTP Signature Keys specification's own — "typically
   * 400 Bad Request" (§5) — which its §5 allows a server to vary; a profile
   * that does states it here once (AAuth answers 401 for every signature
   * failure). Applied to the errors this module constructs; a scheme
   * callback's own throws state their own.
   */
  status?: number;
}

/**
 * Build the scheme.
 *
 * `authenticate` verifies the signature over a clone's bytes, leaving the
 * request's own body unconsumed for the handler downstream — the signature's
 * `content-digest` covers the exact bytes sent, and a clone yields the same
 * ones. A request carrying nothing signature-shaped is the fast-path "no
 * credentials attempted": the scheme abstains, so that a companion
 * mechanism's refusal — not this one's — is what a caller who attempted the
 * other mechanism hears; `challenge(undefined)` still contributes the
 * discovery headers to the aggregate. A signature that is present but does
 * not verify is a refusal, thrown by verification itself as a
 * `SignatureError` — 401-shaped, so auth-core classifies it as an
 * authentication failure — and the challenge names what went wrong in
 * `Signature-Error`.
 */
export function signature<TSubject, TContext = unknown>(
  options: SignatureSchemeOptions<TSubject, TContext>,
): Scheme<TSubject, TContext> {
  const { schemes } = options;
  const profile: ResolvedProfile = {
    authority: options.authority,
    acceptedSchemes: Object.keys(schemes),
    algorithms: options.algorithms ?? ACCEPTED_SIGNATURE_ALGORITHMS,
    requiredComponents: options.requiredComponents ?? REQUIRED_COMPONENTS_BODYLESS,
    requireContentDigest: options.requireContentDigest ?? true,
    maxClockSkew: options.maxClockSkew,
    status: options.status,
  };
  // What a challenge advertises: the mount's word first, else what
  // verification would require of a request with a body under this
  // profile.
  const advertised = options.components ?? requiredFor(profile, true);

  // A configuration error, not a request outcome: registering a scheme this
  // module cannot verify would advertise what every request under it then
  // fails, so it fails here, once, where the endpoint is built.
  for (const scheme of profile.acceptedSchemes) {
    if (!SUPPORTED_SIGNATURE_SCHEMES.includes(scheme)) {
      throw new Error(
        `The "${scheme}" Signature-Key scheme is not supported. Supported: ${SUPPORTED_SIGNATURE_SCHEMES.join(", ")}.`,
      );
    }
  }

  return {
    async authenticate(req) {
      // Nothing signature-shaped at all: abstain rather than refuse, so a
      // caller who attempted a different mechanism gets that mechanism's
      // answer. Any of the signature headers means this mechanism was
      // attempted, and what follows is verification.
      if (
        !req.headers.has("signature") &&
        !req.headers.has("signature-input") &&
        !req.headers.has("signature-key")
      ) {
        return undefined;
      }

      const { result, covered } = await verifySignature(req, profile);

      // Membership was the verifier's check; the key distribution scheme
      // the result names is registered.
      const scheme = schemes[result.keyType];
      if (!scheme) {
        throw new Error(
          `No key distribution scheme registered for "${result.keyType}" after verification accepted it.`,
        );
      }

      const verified = await scheme.verified(result, {
        request: req,
        coveredComponents: covered,
      });
      if (verified == null) {
        // Cryptographically valid, not acceptable: the spec's Access
        // Denied case (§6.3) — a 403, and not a signature error, so no
        // SignatureError and none of the mechanism's headers. The
        // challenge abstains, there being no signing advice that would
        // help.
        throw new ForbiddenError("The proven key is forbidden.");
      }
      return verified;
    },

    challenge(err) {
      // Abstain from errors outside this mechanism's vocabulary — a
      // downstream domain error being rethrown, say. A challenge built
      // from one would tell the caller that signing differently might
      // help, which is false. The vocabulary is structural: any error
      // carrying the sig-error registry's namespace speaks it,
      // including a profile's own token refusals.
      if (err !== undefined && !isSignatureError(err)) return undefined;
      return signatureChallenge(
        err ??
          new SignatureError(
            "The request carries no valid HTTP message signature.",
            profile.status !== undefined ? { status: profile.status } : {},
          ),
        profile,
        advertised,
      );
    },
  };
}
