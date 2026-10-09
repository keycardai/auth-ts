import { generateKeyPair, fetch as signedFetch } from "@hellocoop/httpsig";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { HwkProof, SignatureVerifyContext } from "../src/index.js";
import { hwk, signature } from "../src/index.js";
import type { SignatureError } from "../src/index.js";

const URL_UNDER_TEST = "https://rs.example.test/verify";
const AUTHORITY = "rs.example.test";

type KeyPair = Awaited<ReturnType<typeof generateKeyPair>>;

let ed25519: KeyPair;
let es256: KeyPair;

beforeAll(async () => {
  ed25519 = await generateKeyPair({ algorithm: "Ed25519" });
  es256 = await generateKeyPair({ algorithm: "ES256" });
});

afterEach(() => {
  vi.useRealTimers();
});

const HWK = { hwk: hwk<HwkProof>({ verify: (proof) => ({ subject: proof }) }) };

async function signRequest({
  keyPair,
  method = "POST",
  body = '{"hello":"world"}',
  components,
  sentBody,
  digest = true,
}: {
  keyPair: KeyPair;
  method?: string;
  body?: string | null;
  components?: string[];
  sentBody?: string;
  /** false opts the signer out of covering content-digest. */
  digest?: boolean;
}): Promise<Request> {
  const { headers } = await signedFetch(URL_UNDER_TEST, {
    method,
    headers: { "Content-Type": "application/json" },
    ...(body !== null && { body }),
    signingKey: keyPair.publicKey,
    signingCryptoKey: keyPair.privateKey,
    signatureKey: { type: "hwk" },
    dryRun: true,
    ...(components ? { components } : {}),
    // The signing side force-covers content-digest for any digestible
    // body unless told otherwise; these tests need senders that do not.
    ...(digest ? {} : { contentDigest: "omit" as const }),
  });
  return new Request(URL_UNDER_TEST, {
    method,
    headers: Object.fromEntries(headers),
    ...(body !== null && { body: sentBody ?? body }),
  });
}

const refusal = (
  scheme: ReturnType<typeof signature<HwkProof>>,
  request: Request,
): Promise<SignatureError> =>
  scheme.authenticate(request).then(
    () => {
      throw new Error("expected the request to be refused");
    },
    (err) => err,
  );

describe("the algorithms option", () => {
  const ed25519Only = () =>
    signature<HwkProof>({ authority: () => AUTHORITY, schemes: HWK, algorithms: ["Ed25519"] });

  it("declines an algorithm outside the narrowed set", async () => {
    const result = await refusal(ed25519Only(), await signRequest({ keyPair: es256 }));

    expect(result.code).toBe("unsupported_algorithm");
  });

  it("still accepts the algorithms it names", async () => {
    await expect(
      ed25519Only().authenticate(await signRequest({ keyPair: ed25519 })),
    ).resolves.toBeDefined();
  });

  it("advertises exactly the narrowed set in the challenge", async () => {
    const response = await ed25519Only().challenge(undefined);

    expect(response?.headers.get("Accept-Signature-Alg")).toContain("Ed25519");
    expect(response?.headers.get("Accept-Signature-Alg")).not.toContain("ES256");
  });
});

describe("the requireContentDigest option", () => {
  // The resource profile: AAuth exempts resources from the digest
  // mandate, because they serve arbitrary APIs where digesting a large
  // or streamed payload is a real cost.
  const resource = () =>
    signature<HwkProof>({
      authority: () => AUTHORITY,
      schemes: HWK,
      requireContentDigest: false,
    });

  const UNDIGESTED = ["@method", "@authority", "@path", "content-type", "signature-key"];

  it("accepts a bodied request whose signature does not cover the digest", async () => {
    const request = await signRequest({ keyPair: ed25519, components: UNDIGESTED, digest: false });

    await expect(resource().authenticate(request)).resolves.toBeDefined();
  });

  it("is what the default profile refuses", async () => {
    const strict = signature<HwkProof>({ authority: () => AUTHORITY, schemes: HWK });
    const request = await signRequest({ keyPair: ed25519, components: UNDIGESTED, digest: false });

    const result = await refusal(strict, request);

    expect(result.code).toBe("invalid_input");
    expect(result.requiredInput).toContain("content-digest");
  });

  it("still validates a digest the signer chose to cover", async () => {
    // Integrity the signer offered is not waived by the profile.
    const request = await signRequest({
      keyPair: ed25519,
      body: '{"evidence":"original"}',
      sentBody: '{"evidence":"swapped"}',
    });

    await expect(resource().authenticate(request)).rejects.toMatchObject({
      name: "SignatureError",
    });
  });

  it("leaves an uncovered body unread", async () => {
    const request = await signRequest({ keyPair: ed25519, components: UNDIGESTED, digest: false });

    await resource().authenticate(request);

    // Not buffered for verification, and still readable downstream.
    expect(request.bodyUsed).toBe(false);
    expect(await request.text()).toBe('{"hello":"world"}');
  });
});

describe("the requiredComponents option", () => {
  it("demands the extra components a profile declares", async () => {
    const extra = signature<HwkProof>({
      authority: () => AUTHORITY,
      schemes: HWK,
      requiredComponents: ["@method", "@authority", "@path", "signature-key", "content-length"],
    });
    const request = await signRequest({ keyPair: ed25519 });

    const result = await refusal(extra, request);

    expect(result.code).toBe("invalid_input");
    expect(result.message).toContain("content-length");
    expect(result.requiredInput).toContain("content-length");
  });
});

describe("coverage ordering", () => {
  it("refuses missing coverage before verifying anything", async () => {
    // Both wrong: the body was swapped (an invalid signature) and the
    // signature omits @path (a coverage failure). The coverage answer
    // wins — the specification checks it before any cryptography, so a
    // signature that omits a mandated component costs no verification.
    const request = await signRequest({
      keyPair: ed25519,
      components: ["@method", "@authority", "content-type", "signature-key", "content-digest"],
      body: '{"evidence":"original"}',
      sentBody: '{"evidence":"swapped"}',
    });
    const scheme = signature<HwkProof>({ authority: () => AUTHORITY, schemes: HWK });

    const result = await refusal(scheme, request);

    expect(result.code).toBe("invalid_input");
    expect(result.message).toContain("@path");
  });
});

describe("the maxClockSkew option", () => {
  it("bounds how old a signature may be", async () => {
    const request = await signRequest({ keyPair: ed25519 });
    vi.useFakeTimers();
    vi.setSystemTime(Date.now() + 120_000);

    const strict = signature<HwkProof>({
      authority: () => AUTHORITY,
      schemes: HWK,
      maxClockSkew: 60,
    });
    const lenient = signature<HwkProof>({
      authority: () => AUTHORITY,
      schemes: HWK,
      maxClockSkew: 300,
    });

    await expect(strict.authenticate(request.clone())).rejects.toMatchObject({
      name: "SignatureError",
    });
    await expect(lenient.authenticate(request.clone())).resolves.toBeDefined();
  });
});

describe("the verify context", () => {
  it("hands the key scheme the request and the covered components", async () => {
    const seen: SignatureVerifyContext[] = [];
    const scheme = signature<HwkProof>({
      authority: () => AUTHORITY,
      schemes: {
        hwk: hwk({
          verify: (proof, ctx) => {
            seen.push(ctx);
            return { subject: proof };
          },
        }),
      },
    });
    const request = await signRequest({ keyPair: ed25519 });

    await scheme.authenticate(request);

    expect(seen).toHaveLength(1);
    expect(seen[0]!.request).toBe(request);
    const covered = seen[0]!.coveredComponents.map((c) => c.toLowerCase());
    expect(covered).toContain("signature-key");
    expect(covered).toContain("@authority");
    expect(covered).toContain("content-digest");
  });
});
