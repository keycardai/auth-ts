import { generateKeyPair, parseSignatureError, fetch as signedFetch } from "@hellocoop/httpsig";
import { beforeAll, describe, expect, it } from "vitest";
import type { HwkProof } from "../src/index.js";
import { hwk, signature } from "../src/index.js";

const ENDPOINT = "https://rs.example.test/verify";
const AUTHORITY = "rs.example.test";

type KeyPair = Awaited<ReturnType<typeof generateKeyPair>>;

let keyPair: KeyPair;

beforeAll(async () => {
  keyPair = await generateKeyPair({ algorithm: "Ed25519" });
});

const scheme = () =>
  // Identity verify: the mechanism's proof is the subject, so these tests
  // assert on what verification established.
  signature<HwkProof>({
    authority: () => AUTHORITY,
    schemes: { hwk: hwk({ verify: (proof) => ({ subject: proof }) }) },
  });

/** Build the request a sender would make: a signed POST carrying the body. */
async function signedRequest(body = '{"hello":"world"}'): Promise<Request> {
  const { headers } = await signedFetch(ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body,
    signingKey: keyPair.publicKey,
    signingCryptoKey: keyPair.privateKey,
    signatureKey: { type: "hwk" },
    dryRun: true,
  });

  return new Request(ENDPOINT, { method: "POST", headers, body });
}

/** Run an authentication expected to refuse, returning the thrown error. */
const refusal = (req: Request) =>
  scheme()
    .authenticate(req)
    .then(
      () => {
        throw new Error("expected authentication to refuse");
      },
      (err) => err,
    );

describe("the signature scheme", () => {
  it("should authenticate a signed request to its proven key", async () => {
    const result = await scheme().authenticate(await signedRequest());

    // The subject is the proof itself: on a bootstrap endpoint there is no
    // identity yet, and the proven key is the principal. No scheme
    // discriminant — the hwk factory strips it, hwk being statically known.
    expect(result?.subject).toMatchObject({
      publicKey: expect.objectContaining({ kty: "OKP" }),
      jwkThumbprint: expect.any(String),
      createdAt: expect.any(Date),
    });
  });

  it("should leave the request's own body readable for the handler", async () => {
    const req = await signedRequest('{"hello":"world"}');

    await scheme().authenticate(req);

    // The signature is verified over a clone's bytes; the handler
    // downstream parses the original.
    expect(await req.text()).toBe('{"hello":"world"}');
  });

  it("should abstain from a request with no signature headers", async () => {
    // The fast path: no credentials attempted. Abstaining (rather than
    // refusing) is what lets a companion mechanism's refusal speak when
    // the caller attempted that one instead.
    const result = await scheme().authenticate(
      new Request(ENDPOINT, { method: "POST", body: "{}" }),
    );

    expect(result).toBeUndefined();
  });

  it("should refuse a request that attempts a signature", async () => {
    const signed = await signedRequest('{"hello":"world"}');
    const tampered = new Request(ENDPOINT, {
      method: "POST",
      headers: signed.headers,
      body: '{"hello":"tampered"}',
    });

    const err = await refusal(tampered);

    // The library reports a digest mismatch as invalid_input, one of the
    // codes the HTTP Signature Keys spec calls recoverable and sanctions
    // 401 for (§5); malformed-or-invalid codes default to its typically-
    // 400, and a profile overrides either with the status option, tested
    // below.
    expect(err).toMatchObject({
      name: "SignatureError",
      code: "invalid_input",
      status: 401,
    });
  });

  it("should refuse a signature made for another authority", async () => {
    const other = signature<HwkProof>({
      authority: () => "other.example",
      schemes: { hwk: hwk({ verify: (proof) => ({ subject: proof }) }) },
    });

    await expect(other.authenticate(await signedRequest())).rejects.toThrow();
  });

  it("should refuse a request whose body was swapped after signing", async () => {
    const signed = await signedRequest('{"hello":"world"}');
    const swapped = new Request(ENDPOINT, {
      method: "POST",
      headers: signed.headers,
      body: '{"hello":"tampered"}',
    });

    await expect(scheme().authenticate(swapped)).rejects.toThrow();
  });

  it("should challenge with the failure and how to sign", async () => {
    const s = scheme();
    const signed = await signedRequest('{"hello":"world"}');
    const err = await refusal(
      new Request(ENDPOINT, {
        method: "POST",
        headers: signed.headers,
        body: '{"hello":"tampered"}',
      }),
    );

    const response = await s.challenge(err);
    if (!response) throw new Error("expected a challenge response");

    // invalid_input is spec-recoverable, so its default is 401.
    expect(response.status).toBe(401);
    // The failure itself, machine-readable.
    const signatureError = parseSignatureError(response.headers.get("Signature-Error"));
    expect(signatureError.error).toBe(err.code);
    // The discovery half: what a correct request would look like.
    expect(response.headers.get("Accept-Signature")).toContain("content-digest");
    expect(response.headers.get("Accept-Signature-Scheme")).toContain("hwk");
    expect(response.headers.get("Accept-Signature-Alg")).toContain("Ed25519");
    // Headers only: the machine-readable answer is theirs, and a body
    // would invite reading it for one. A deployment that wants a body
    // builds its own Response and takes the challenge's headers onto it.
    expect(response.body).toBeNull();
  });

  it("should refuse a key the deployment's verify does not accept", async () => {
    // Cryptographically valid, not acceptable: a generic 401, and no
    // signing advice — the challenge abstains for non-SignatureErrors.
    const rejecting = signature<HwkProof>({
      authority: () => AUTHORITY,
      schemes: { hwk: hwk({ verify: () => null }) },
    });

    // The spec's Access Denied case (§6.3): verified, then denied — a 403
    // that is not a signature error and carries no signing advice.
    await expect(rejecting.authenticate(await signedRequest())).rejects.toMatchObject({
      name: "ForbiddenError",
      status: 403,
      message: expect.stringMatching(/forbidden/),
    });
  });

  it("should refuse construction with a scheme it cannot verify", () => {
    // A configuration error fails where the endpoint is built, not on the
    // first request: the bound is @hellocoop/httpsig's internals, checked
    // at runtime rather than encoded in the map's key type.
    expect(() =>
      signature<HwkProof>({
        authority: () => AUTHORITY,
        schemes: { jwks_uri: hwk({ verify: (proof) => ({ subject: proof }) }) },
      }),
    ).toThrow(/jwks_uri.*not supported/);
  });

  it("should challenge sensibly even with no error to describe", async () => {
    const response = await scheme().challenge(undefined);
    if (!response) throw new Error("expected a challenge response");

    expect(response.status).toBe(400);
    expect(response.headers.get("Accept-Signature-Scheme")).toContain("hwk");
  });

  it("should answer with the profile's status when the mount states one", async () => {
    // The spec's §5 lets a server vary from its typically-400; AAuth
    // profiles every signature failure to 401, and the status option is
    // how a mount says so once — refusals and challenges alike.
    const profiled = signature<HwkProof>({
      authority: () => AUTHORITY,
      schemes: { hwk: hwk({ verify: (proof) => ({ subject: proof }) }) },
      status: 401,
    });

    const signed = await signedRequest('{"hello":"world"}');
    const tampered = new Request(ENDPOINT, {
      method: "POST",
      headers: signed.headers,
      body: '{"hello":"tampered"}',
    });
    await expect(profiled.authenticate(tampered)).rejects.toMatchObject({
      name: "SignatureError",
      status: 401,
    });

    const challenge = await profiled.challenge(undefined);
    expect(challenge?.status).toBe(401);
  });
});
