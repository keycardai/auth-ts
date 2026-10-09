import type { SignatureAlgorithm, VerificationResult } from "@hellocoop/httpsig";
import {
  DEFAULT_COMPONENTS_BODY,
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
import { SignatureError } from "./errors.js";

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
 * challenges, and its mergeable-header set already carries `Signature-Error`
 * and the `Accept-Signature-*` fields.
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
   * Interpret a verified signature. The argument is the library's own
   * {@link VerificationResult} — everything verification established,
   * including the per-scheme extras (`jwt` for an assertion-conveyed key,
   * say) — a deliberate coupling to `@hellocoop/httpsig`, accepted for now:
   * the alternative is re-describing the library's answer in a shape of our
   * own, one field at a time, for no consumer but this dispatch. A scheme
   * factory narrows the result to its own proof shape before its deployment
   * `verify` callback sees it.
   */
  verified(
    result: VerificationResult,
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
 * Signature algorithms accepted, as fully-specified JOSE identifiers.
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
 * Components every signature must cover, body or no body.
 *
 * The AAuth HTTPSig profile's four mandated components: `@method`,
 * `@authority`, `@path`, and `signature-key`. Each closes a
 * request-substitution attack, and all four are derivable by the sender at
 * signing time on every platform — omitting one would let a captured
 * signature be replayed against a different method, host, path, or key.
 */
export const REQUIRED_COMPONENTS_BODYLESS: readonly string[] = [...DEFAULT_COMPONENTS_GET];

/**
 * Components a signature over a request with a body must cover.
 *
 * The four above plus `content-type` and `content-digest`, which the profile
 * requires on a request carrying a body — without them the body is not
 * integrity-protected, and the body is typically what decides what is
 * authorized.
 *
 * Conditional on there being a body, not on the method: a polled `GET` at a
 * pending URL has nothing to digest, and demanding a digest of it would make
 * the profile's own polling contract unimplementable.
 */
export const REQUIRED_COMPONENTS: readonly string[] = [
  ...DEFAULT_COMPONENTS_BODY,
  "content-digest",
];

/**
 * The components a signature actually covers, read off `Signature-Input`.
 *
 * The label comes from `Signature-Key`, which the draft requires to be a
 * Dictionary with exactly one member — the same way the library discovers it.
 * Returns an empty list for anything unparseable, which fails the coverage
 * check below; this only ever runs on a signature that already verified, so
 * malformed headers have been rejected with a more precise error by then.
 */
function coveredComponents(headers: Headers): string[] {
  const keyHeader = headers.get("signature-key");
  const inputHeader = headers.get("signature-input");
  if (!keyHeader || !inputHeader) return [];

  try {
    const [label] = [...parseDictionary(keyHeader).keys()];
    if (label === undefined) return [];

    const member = parseDictionary(inputHeader).get(label);
    if (!member || !isInnerList(member)) return [];

    const [items] = member;
    return items.map(([component]) => String(component));
  } catch {
    return [];
  }
}

/**
 * The shared verification: the library's checks plus this module's profile
 * (accepted schemes, required component coverage), returning the library's
 * own {@link VerificationResult} for a {@link VerifiedKeyScheme} to
 * interpret.
 */
async function verifySignature(
  req: Request,
  body: Uint8Array | undefined,
  authority: string,
  schemes: readonly string[],
  status?: number,
): Promise<VerificationResult> {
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

  const result = await verify(
    {
      method: req.method,
      authority,
      path: url.pathname,
      query: url.search.slice(1),
      headers,
      // Omitted rather than passed as undefined: the verifier decides
      // whether the profile's content-digest rule applies by whether the
      // member is there at all.
      ...(body !== undefined && { body }),
    },
    {
      supportedAlgorithms: [...ACCEPTED_SIGNATURE_ALGORITHMS],
      requireContentDigest: true,
    },
  );

  if (!result.verified) {
    const requiredInput = result.signatureError?.required_input;
    throw new SignatureError(result.error ?? "The message signature did not verify.", {
      code: result.signatureError?.error ?? "invalid_signature",
      ...(requiredInput ? { requiredInput } : {}),
      ...(status !== undefined ? { status } : {}),
    });
  }

  // Which schemes are acceptable is the endpoint's decision, not a property
  // of signatures in general: a bootstrap endpoint takes an inline key
  // because the caller has no credential yet, while an endpoint that expects
  // an issued token must not.
  if (!schemes.includes(result.keyType)) {
    throw new SignatureError(
      `The "${result.keyType}" Signature-Key scheme is not accepted here. Accepted: ${schemes.join(", ")}.`,
      {
        code: "unsupported_scheme",
        ...(status !== undefined ? { status } : {}),
      },
    );
  }

  // The library requires `signature-key` coverage on its own — without it the
  // scheme or the key could be swapped without breaking the signature — but
  // it leaves the rest of the profile to the caller. Left unchecked, a
  // signature covering neither @authority nor @path replays against any host
  // and any endpoint the server exposes.
  const required = body === undefined ? REQUIRED_COMPONENTS_BODYLESS : REQUIRED_COMPONENTS;
  const covered = coveredComponents(headers);
  const missing = required.filter((c) => !covered.includes(c));
  if (missing.length > 0) {
    throw new SignatureError(`The signature does not cover ${missing.join(", ")}.`, {
      code: "invalid_input",
      requiredInput: [...required],
      ...(status !== undefined ? { status } : {}),
    });
  }

  return result;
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
 * @param schemes The schemes this endpoint accepts — the same set passed to
 *   verification, so the challenge cannot advertise a scheme the endpoint
 *   would then refuse.
 * @param components The components this endpoint requires a signature to
 *   cover. Defaults to the set for a request with a body; an endpoint that
 *   takes none passes {@link REQUIRED_COMPONENTS_BODYLESS}, so it does not
 *   answer a bodyless request by asking for a digest of nothing.
 */
function signatureChallenge(
  error: SignatureError,
  schemes: readonly string[],
  components: readonly string[] = REQUIRED_COMPONENTS,
): Response {
  const response = new Response(null, { status: error.status });

  response.headers.set(
    "Signature-Error",
    generateSignatureErrorHeader(
      error.requiredInput
        ? { error: error.code, required_input: error.requiredInput }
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
    generateAcceptSignatureSchemeHeader([...schemes]),
  );
  response.headers.set(
    "Accept-Signature-Alg",
    generateAcceptSignatureAlgHeader([...ACCEPTED_SIGNATURE_ALGORITHMS]),
  );

  return response;
}

export interface SignatureSchemeOptions<TSubject, TContext = unknown> {
  /**
   * The authority the signature must cover, resolved per request — chosen by
   * the server (its own host), never taken from the request, or a signature
   * made for one host verifies against any other.
   */
  authority(): string;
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
   * The components this endpoint's challenges tell a caller to cover.
   * Defaults to the set for a request with a body; an endpoint that takes
   * none passes {@link REQUIRED_COMPONENTS_BODYLESS}, so it does not answer
   * a bodyless request by asking for a digest of nothing. Verification
   * itself chooses its required set by whether the request actually carries
   * a body.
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
  const { authority, schemes, components, status } = options;
  const acceptedSchemes = Object.keys(schemes);

  // A configuration error, not a request outcome: registering a scheme this
  // module cannot verify would advertise what every request under it then
  // fails, so it fails here, once, where the endpoint is built.
  for (const scheme of acceptedSchemes) {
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

      // `undefined` rather than an empty buffer for a request with no
      // body — a polled GET, say: it has nothing to digest, and a
      // zero-byte body would be held to the profile's content-digest
      // rule. The clone leaves the request's own body unconsumed for
      // the handler downstream.
      const body = req.body === null ? undefined : new Uint8Array(await req.clone().arrayBuffer());

      const result = await verifySignature(req, body, authority(), acceptedSchemes, status);

      // Membership was the verifier's check; the key distribution scheme
      // the result names is registered.
      const scheme = schemes[result.keyType];
      if (!scheme) {
        throw new Error(
          `No key distribution scheme registered for "${result.keyType}" after verification accepted it.`,
        );
      }

      const verified = await scheme.verified(result);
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
      // help, which is false.
      if (err !== undefined && !(err instanceof SignatureError)) return undefined;
      return signatureChallenge(
        err ??
          new SignatureError(
            "The request carries no valid HTTP message signature.",
            status !== undefined ? { status } : {},
          ),
        acceptedSchemes,
        components,
      );
    },
  };
}
