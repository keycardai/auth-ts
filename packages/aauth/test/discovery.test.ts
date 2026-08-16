import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { JwksKeyResolver } from "../src/discovery.js";
import { AAuthTokenError } from "../src/errors.js";
import type { Issuer } from "./harness.js";
import { createIssuer, DWK, installFetchStub } from "./harness.js";

let ap: Issuer;
let log: string[];
let restore: () => void;

beforeEach(async () => {
  ap = await createIssuer("https://ap.example", DWK.agent);
  log = [];
  restore = installFetchStub([ap], { log });
});

afterEach(() => restore());

const jwksFetches = () => log.filter((url) => url.endsWith("/jwks.json")).length;

describe("JwksKeyResolver — caching", () => {
  it("fetches metadata and JWKS once, then serves from cache", async () => {
    const resolver = new JwksKeyResolver();
    await resolver.key(ap.url, DWK.agent, ap.kid);
    await resolver.key(ap.url, DWK.agent, ap.kid);
    await resolver.key(ap.url, DWK.agent, ap.kid);
    expect(log).toEqual([`${ap.url}/.well-known/${DWK.agent}`, `${ap.url}/jwks.json`]);
  });

  it("collapses concurrent cold-start misses onto one fetch", async () => {
    const resolver = new JwksKeyResolver();
    await Promise.all(Array.from({ length: 8 }, () => resolver.key(ap.url, DWK.agent, ap.kid)));
    expect(jwksFetches()).toBe(1);
  });

  it("re-fetches after the cache lifetime elapses", async () => {
    const resolver = new JwksKeyResolver({ defaultCacheMs: 0 });
    await resolver.key(ap.url, DWK.agent, ap.kid);
    resolver.invalidate(ap.url, DWK.agent);
    await resolver.key(ap.url, DWK.agent, ap.kid);
    expect(jwksFetches()).toBe(2);
  });

  it("honours Cache-Control: max-age from the JWKS response", async () => {
    restore();
    log = [];
    restore = installFetchStub([ap], {
      log,
      overrides: {
        [`${ap.url}/jwks.json`]: () =>
          new Response(JSON.stringify({ keys: [ap.publicJwk] }), {
            status: 200,
            headers: { "cache-control": "max-age=0" },
          }),
      },
    });
    const resolver = new JwksKeyResolver({ minRefetchMs: 0 });
    await resolver.key(ap.url, DWK.agent, ap.kid);
    // A second key on the same (issuer, dwk) forces a cache read; with
    // max-age=0 the entry is already stale, so it re-fetches.
    await resolver.key(ap.url, DWK.agent, "other").catch(() => undefined);
    expect(jwksFetches()).toBeGreaterThan(1);
  });

  it("caps the cache lifetime regardless of a long max-age", async () => {
    restore();
    log = [];
    restore = installFetchStub([ap], {
      log,
      overrides: {
        [`${ap.url}/jwks.json`]: () =>
          new Response(JSON.stringify({ keys: [ap.publicJwk] }), {
            status: 200,
            headers: { "cache-control": "max-age=31536000" },
          }),
      },
    });
    // A removed key must stop being trusted within a bounded time even
    // when the issuer asks for a year of caching.
    const resolver = new JwksKeyResolver({ maxCacheMs: 0, minRefetchMs: 0 });
    await resolver.key(ap.url, DWK.agent, ap.kid);
    await resolver.key(ap.url, DWK.agent, ap.kid);
    expect(jwksFetches()).toBe(2);
  });
});

describe("JwksKeyResolver — key rotation", () => {
  it("refreshes once when asked for a kid it has not seen", async () => {
    const resolver = new JwksKeyResolver({ minRefetchMs: 0 });
    await resolver.key(ap.url, DWK.agent, ap.kid);
    log.length = 0;
    await expect(resolver.key(ap.url, DWK.agent, "rotated")).rejects.toBeInstanceOf(
      AAuthTokenError,
    );
    // Exactly one refresh: the unknown kid triggers a re-fetch, and
    // when the key is still absent the resolver gives up rather than
    // looping.
    expect(jwksFetches()).toBe(1);
  });

  // The floor is a MUST in the spec. Without it a caller could drive
  // unbounded outbound requests at an issuer by replaying tokens with
  // fabricated kid values.
  it("does not re-fetch for an unknown kid inside the once-per-minute floor", async () => {
    const resolver = new JwksKeyResolver({ minRefetchMs: 60_000 });
    await resolver.key(ap.url, DWK.agent, ap.kid);
    log.length = 0;
    for (let i = 0; i < 5; i++) {
      await resolver.key(ap.url, DWK.agent, `guess-${i}`).catch(() => undefined);
    }
    expect(jwksFetches()).toBe(0);
  });

  it("picks up a rotated key after invalidate", async () => {
    const resolver = new JwksKeyResolver();
    await resolver.key(ap.url, DWK.agent, ap.kid);

    const rotated = await createIssuer(ap.url, DWK.agent, { kid: "key-2" });
    restore();
    restore = installFetchStub([rotated], { log });

    resolver.invalidate(ap.url, DWK.agent);
    await expect(resolver.key(ap.url, DWK.agent, "key-2")).resolves.toBeDefined();
  });
});

describe("JwksKeyResolver — resilience", () => {
  it("serves the cached key set when a refresh fails", async () => {
    const resolver = new JwksKeyResolver({ defaultCacheMs: 0, minRefetchMs: 0 });
    await resolver.key(ap.url, DWK.agent, ap.kid);

    // An issuer's JWKS endpoint going down must not invalidate every
    // token it has already issued.
    restore();
    restore = installFetchStub([], {
      overrides: {
        [`${ap.url}/.well-known/${DWK.agent}`]: () => new Response(null, { status: 503 }),
      },
    });
    await expect(resolver.key(ap.url, DWK.agent, ap.kid)).resolves.toBeDefined();
  });

  it("rejects an issuer that is not a valid server identifier without fetching", async () => {
    const resolver = new JwksKeyResolver();
    await expect(resolver.key("http://ap.example", DWK.agent, "k")).rejects.toBeInstanceOf(
      AAuthTokenError,
    );
    expect(log).toHaveLength(0);
  });

  // `dwk` arrives from an unverified token and is interpolated into a
  // path, so it must not be able to escape /.well-known/.
  it.each(["../secrets", "a/b", ""])("rejects the dwk %o without fetching", async (dwk) => {
    const resolver = new JwksKeyResolver();
    await expect(resolver.key(ap.url, dwk, "k")).rejects.toBeInstanceOf(AAuthTokenError);
    expect(log).toHaveLength(0);
  });

  it("rejects a JWKS with no keys array", async () => {
    restore();
    restore = installFetchStub([ap], {
      overrides: {
        [`${ap.url}/jwks.json`]: () => new Response(JSON.stringify({}), { status: 200 }),
      },
    });
    const resolver = new JwksKeyResolver();
    await expect(resolver.key(ap.url, DWK.agent, ap.kid)).rejects.toBeInstanceOf(AAuthTokenError);
  });

  // An issuer must be able to add a key type a verifier does not
  // implement without breaking verifiers that only ever wanted the
  // classical one.
  it("selects by kid even when a sibling key is unusable", async () => {
    restore();
    restore = installFetchStub([ap], {
      overrides: {
        [`${ap.url}/jwks.json`]: () =>
          new Response(
            JSON.stringify({
              keys: [{ kid: "pq-1", kty: "AKP", alg: "ML-DSA-44", pub: "..." }, ap.publicJwk],
            }),
            { status: 200 },
          ),
      },
    });
    const resolver = new JwksKeyResolver();
    await expect(resolver.key(ap.url, DWK.agent, ap.kid)).resolves.toBeDefined();
  });

  it("rejects a published key with no alg", async () => {
    const { alg, ...withoutAlg } = ap.publicJwk as Record<string, unknown>;
    void alg;
    restore();
    restore = installFetchStub([ap], {
      overrides: {
        [`${ap.url}/jwks.json`]: () =>
          new Response(JSON.stringify({ keys: [withoutAlg] }), { status: 200 }),
      },
    });
    const resolver = new JwksKeyResolver();
    await expect(resolver.key(ap.url, DWK.agent, ap.kid)).rejects.toBeInstanceOf(AAuthTokenError);
  });
});
