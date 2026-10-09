import { calculateThumbprint, generateKeyPair, fetch as signedFetch } from "@hellocoop/httpsig";
import { Request as PonyfillRequest } from "@whatwg-node/fetch";
import { beforeAll, describe, expect, it } from "vitest";
import type { HwkProof, JwtProof } from "../src/index.js";
import { hwk, jwt, REQUIRED_COMPONENTS, signature } from "../src/index.js";
import type { SignatureError } from "../src/index.js";

const URL_UNDER_TEST = "https://rs.example.test/verify";
const AUTHORITY = "rs.example.test";

type KeyPair = Awaited<ReturnType<typeof generateKeyPair>>;
type JwtSubject = { jwt: string; proof: JwtProof };

// Which schemes an endpoint takes is its own decision, so every scheme names
// them. A bootstrap endpoint accepts hwk; one expecting an issued assertion
// accepts jwt. Identity verify callbacks: the mechanism's proof is the
// subject, so these tests assert on what verification established.
const HWK = { hwk: hwk<HwkProof>({ verify: (proof) => ({ subject: proof }) }) };
const JWT = {
  jwt: jwt<JwtSubject>({ verify: (jwt, proof) => ({ subject: { jwt, proof } }) }),
};

/** Verify a request through the mounted scheme, returning the proof. */
const proofOf = <TSubject>(
  request: Request,
  schemes: Parameters<typeof signature<TSubject>>[0]["schemes"],
  authority = AUTHORITY,
): Promise<TSubject> =>
  signature<TSubject>({ authority: () => authority, schemes })
    .authenticate(request)
    .then((result) => {
      if (!result) throw new Error("expected the scheme to authenticate");
      return result.subject;
    });

/**
 * Build a signed request the way a sender would, using the same library's
 * signing side. `dryRun` produces the headers without sending anything.
 */
async function signRequest({
  keyPair,
  url = URL_UNDER_TEST,
  method = "POST",
  body = JSON.stringify({ hello: "world" }),
  components,
  sentBody,
  RequestImpl = Request,
}: {
  keyPair: KeyPair;
  url?: string;
  method?: string;
  body?: string;
  components?: string[];
  sentBody?: string;
  RequestImpl?: typeof Request;
}): Promise<Request> {
  const { headers } = await signedFetch(url, {
    method,
    headers: { "Content-Type": "application/json" },
    body,
    signingKey: keyPair.publicKey,
    signingCryptoKey: keyPair.privateKey,
    signatureKey: { type: "hwk" },
    dryRun: true,
    ...(components ? { components } : {}),
  });

  // `sentBody` lets a test send bytes other than the ones that were signed.
  const wireBody = sentBody ?? body;
  // A plain-object init, so each implementation builds its own Headers.
  // Handing a global Headers to the ponyfill makes it keep that instance,
  // which would defeat the point of constructing a PonyfillRequest.
  return new RequestImpl(URL_UNDER_TEST, {
    method,
    headers: Object.fromEntries(headers),
    body: wireBody,
  });
}

/** Run a verification expected to refuse, returning the thrown SignatureError. */
const refusal = (
  request: Request,
  schemes: Parameters<typeof signature>[0]["schemes"] = HWK,
  authority = AUTHORITY,
): Promise<SignatureError> =>
  proofOf(request, schemes, authority).then(
    () => {
      throw new Error("expected the proof to be refused");
    },
    (err) => err,
  );

describe("Signature-Key verification", () => {
  let ed25519: KeyPair;
  let es256: KeyPair;

  beforeAll(async () => {
    ed25519 = await generateKeyPair({ algorithm: "Ed25519" });
    es256 = await generateKeyPair({ algorithm: "ES256" });
  });

  describe("a correctly signed request", () => {
    it("should return the key the sender proved possession of", async () => {
      const proof = await proofOf<HwkProof>(await signRequest({ keyPair: ed25519 }), HWK);

      expect(proof.publicKey).toMatchObject({
        kty: "OKP",
        crv: "Ed25519",
        x: ed25519.publicKey.x,
      });
      expect(proof.createdAt).toBeInstanceOf(Date);
    });

    it("should return the RFC 7638 thumbprint of that key", async () => {
      const proof = await proofOf<HwkProof>(await signRequest({ keyPair: ed25519 }), HWK);

      expect(proof.jwkThumbprint).toBe(await calculateThumbprint(ed25519.publicKey));
    });

    it("should accept ES256, for hardware-backed keys", async () => {
      const proof = await proofOf<HwkProof>(await signRequest({ keyPair: es256 }), HWK);

      expect(proof.publicKey.kty).toBe("EC");
    });

    it("should distinguish two senders by thumbprint", async () => {
      const other = await generateKeyPair({ algorithm: "Ed25519" });

      const one = await proofOf<HwkProof>(await signRequest({ keyPair: ed25519 }), HWK);
      const two = await proofOf<HwkProof>(await signRequest({ keyPair: other }), HWK);

      expect(one.jwkThumbprint).not.toBe(two.jwkThumbprint);
    });
  });

  describe("a request that proves nothing", () => {
    it("should reject a signature-shaped request with no signature", async () => {
      // Signature-Key and Signature-Input without a Signature: attempted,
      // not just absent — absence is the abstain fast path, covered in
      // scheme.test.ts.
      const signed = await signRequest({ keyPair: ed25519 });
      const headers = new Headers(signed.headers);
      headers.delete("signature");
      const request = new Request(URL_UNDER_TEST, {
        method: "POST",
        headers,
        body: '{"hello":"world"}',
      });

      const result = await refusal(request);

      expect(result.name).toBe("SignatureError");
      // The spec's default; a profile mounts with `status` to vary it.
      expect(result.status).toBe(400);
      expect(result.code).toBe("invalid_signature");
    });

    it("should reject a body swapped after signing", async () => {
      const request = await signRequest({
        keyPair: ed25519,
        body: JSON.stringify({ evidence: "original" }),
        sentBody: JSON.stringify({ evidence: "swapped" }),
      });

      const result = await refusal(request);

      expect(result.name).toBe("SignatureError");
    });

    it("should reject a signature made for a different authority", async () => {
      // Signed for other.example.test, delivered to rs.example.test.
      const request = await signRequest({
        keyPair: ed25519,
        url: "https://other.example.test/verify",
      });

      const result = await refusal(request);

      expect(result.code).toBe("invalid_signature");
    });

    it("should reject a signature made for a different path", async () => {
      const request = await signRequest({
        keyPair: ed25519,
        url: "https://rs.example.test/something-else",
      });

      const result = await refusal(request);

      expect(result.code).toBe("invalid_signature");
    });
  });

  describe("requests from a foreign fetch implementation", () => {
    // A server built on a ponyfilled fetch hands the app a Request whose
    // headers fail `instanceof Headers`. Everything above builds requests
    // from the global classes, so none of it exercises that path — and the
    // library reads no headers at all from a foreign Headers, which
    // surfaces as "Missing Signature-Key header" against a request that
    // plainly has the header.
    it("should see the headers on a PonyfillRequest", async () => {
      const request = await signRequest({
        keyPair: ed25519,
        RequestImpl: PonyfillRequest as unknown as typeof Request,
      });

      // Guards the premise: if the ponyfill ever starts producing real
      // Headers, this test has stopped testing anything and should say so
      // rather than pass silently.
      expect(request.headers instanceof Headers).toBe(false);
      expect(request.headers.get("signature-key")).toBeTruthy();

      const proof = await proofOf<HwkProof>(request, HWK);

      expect(proof.jwkThumbprint).toBe(await calculateThumbprint(ed25519.publicKey));
    });

    it("should still reject a bad signature on a PonyfillRequest", async () => {
      // The normalization must not turn every request into a passing one.
      const request = await signRequest({
        keyPair: ed25519,
        body: JSON.stringify({ evidence: "original" }),
        sentBody: JSON.stringify({ evidence: "swapped" }),
        RequestImpl: PonyfillRequest as unknown as typeof Request,
      });

      const result = await refusal(request);

      expect(result.name).toBe("SignatureError");
    });
  });

  describe("Signature-Key schemes", () => {
    /**
     * A JWT with an unchecked signature, carrying a real key in `cnf`. The
     * library decodes it and verifies the HTTP signature against that key,
     * so the request verifies regardless of whether the assertion is
     * genuine — anyone can mint one of these.
     */
    function unvalidatedAgentToken(keyPair: KeyPair): string {
      const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
      const now = Math.floor(Date.now() / 1000);
      return [
        b64({ alg: "EdDSA", typ: "aa-agent+jwt" }),
        b64({
          iss: "https://forged.example",
          sub: "aauth:agent@forged.example",
          cnf: { jwk: keyPair.publicKey },
          iat: now,
          exp: now + 600,
        }),
        Buffer.from("not-a-real-signature").toString("base64url"),
      ].join(".");
    }

    async function signWithJwtScheme(keyPair: KeyPair, jwtAssertion: string): Promise<Request> {
      const { headers } = await signedFetch(URL_UNDER_TEST, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
        signingKey: keyPair.publicKey,
        signingCryptoKey: keyPair.privateKey,
        signatureKey: { type: "jwt", jwt: jwtAssertion },
        dryRun: true,
      });
      return new Request(URL_UNDER_TEST, {
        method: "POST",
        headers: Object.fromEntries(headers),
        body: "{}",
      });
    }

    it("should decline a scheme the endpoint does not accept", async () => {
      const request = await signWithJwtScheme(ed25519, unvalidatedAgentToken(ed25519));

      // An endpoint taking only inline keys must not accept an assertion.
      const result = await refusal(request);

      expect(result.code).toBe("unsupported_scheme");
      expect(result.message).toContain("hwk");
    });

    it("should decline an inline key where an assertion is required", async () => {
      const request = await signRequest({ keyPair: ed25519 });

      const result = await refusal(request, JWT);

      expect(result.code).toBe("unsupported_scheme");
    });

    it("should hand the jwt scheme the assertion, unvalidated", async () => {
      const assertion = unvalidatedAgentToken(ed25519);
      const request = await signWithJwtScheme(ed25519, assertion);

      const { jwt: presented, proof } = await proofOf<JwtSubject>(request, JWT);

      // The signature verified against the key the assertion names, which
      // is all this layer establishes. The assertion above is a forgery,
      // and validating it is the jwt scheme's verify callback's first job
      // — which is why it arrives as verify's own first argument, apart
      // from the proof of what the signature established.
      expect(presented).toBe(assertion);
      expect(proof).not.toHaveProperty("jwt");
      expect(proof.jwkThumbprint).toBe(await calculateThumbprint(ed25519.publicKey));
    });

    it("should not carry an assertion on an hwk proof", async () => {
      const proof = await proofOf<HwkProof>(await signRequest({ keyPair: ed25519 }), HWK);

      expect(proof).not.toHaveProperty("jwt");
    });

    it("should reject an assertion with no cnf key to bind the signature to", async () => {
      const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
      const now = Math.floor(Date.now() / 1000);
      // No cnf.jwk: there is nothing for the HTTP signature to have been
      // made with, so the assertion cannot establish possession of
      // anything however well-formed it otherwise looks.
      const noCnf = [
        b64({ alg: "EdDSA", typ: "aa-agent+jwt" }),
        b64({ iss: "https://forged.example", iat: now, exp: now + 600 }),
        Buffer.from("not-a-real-signature").toString("base64url"),
      ].join(".");

      const request = await signWithJwtScheme(ed25519, noCnf);

      const result = await refusal(request, JWT);

      expect(result.name).toBe("SignatureError");
    });
  });

  describe("the AAuth HTTPSig profile", () => {
    it("should require the signature to cover the authority", async () => {
      const request = await signRequest({
        keyPair: ed25519,
        components: ["@method", "@path", "content-type", "signature-key", "content-digest"],
      });

      const result = await refusal(request);

      expect(result.code).toBe("invalid_input");
      expect(result.message).toMatch(/@authority/);
      expect(result.requiredInput).toEqual([...REQUIRED_COMPONENTS]);
    });

    it("should require the signature to cover the path", async () => {
      const request = await signRequest({
        keyPair: ed25519,
        components: ["@method", "@authority", "content-type", "signature-key", "content-digest"],
      });

      const result = await refusal(request);

      expect(result.code).toBe("invalid_input");
      expect(result.message).toMatch(/@path/);
    });

    it("should require the signature to cover the body digest", async () => {
      const request = await signRequest({
        keyPair: ed25519,
        components: ["@method", "@authority", "@path", "signature-key"],
      });

      const result = await refusal(request);

      expect(result.code).toBe("invalid_input");
    });

    it("should decline an algorithm outside the accepted set", async () => {
      const es384 = await generateKeyPair({ algorithm: "ES384" });
      const request = await signRequest({ keyPair: es384 });

      const result = await refusal(request);

      expect(result.code).toBe("unsupported_algorithm");
    });
  });
});
