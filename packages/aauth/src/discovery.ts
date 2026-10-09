/**
 * Issuer key discovery for AAuth tokens (§JWKS Discovery and Caching).
 *
 * Every AAuth token names its issuer in `iss` and the well-known
 * document that locates that issuer's keys in `dwk`. Resolving a
 * verification key is therefore a two-hop fetch — `{iss}/.well-known/{dwk}`
 * for the metadata, then its `jwks_uri` for the key set — with a
 * binding check in between.
 *
 * There is no configured issuer allowlist anywhere in this module, and
 * that is the point of AAuth: any agent provider or person server may
 * issue, and trust is established per-request from the discovery chain
 * rather than from prior registration. What makes that safe is the
 * `issuer` binding check in {@link fetchMetadata} — without it, an
 * attacker who can serve a document at any URL could point `jwks_uri`
 * at their own keys and mint tokens for an issuer they do not control.
 *
 * ## A note on egress
 *
 * The spec requires verifiers to apply egress admission before
 * fetching issuer metadata or a `jwks_uri`. This module deliberately
 * does not implement a URL allowlist or SSRF filter of its own: the
 * right control depends on the deployment, and a weak built-in one
 * invites misplaced confidence. Pass a `fetch` that enforces your
 * egress policy via {@link KeyResolverOptions.fetch} instead. The
 * scheme resolves `iss` only from a token whose `cnf.jwk` already
 * signed the request, and requires `iss` to be a bare https host, both
 * of which narrow the reachable surface — but neither is an egress
 * control.
 */

import { determineAlgorithm } from "@hellocoop/httpsig";
import { AAuthTokenError } from "./errors.js";
import { isServerIdentifier } from "./identifiers.js";

/** WebCrypto import/verify parameters, as `determineAlgorithm` returns them. */
type AlgorithmParams = ReturnType<typeof determineAlgorithm>;

/**
 * A resolved verification key: the imported WebCrypto key together
 * with the parameters to verify under.
 *
 * Both come from the JWK's `alg` member and never from `kty`/`crv`,
 * per §Signature Algorithms — those underdetermine the operation for
 * RSA (no curve, and both padding and hash left free) and for EC
 * (curve does not fix the hash).
 */
export type ResolvedKey = {
  key: CryptoKey;
  algorithm: AlgorithmParams;
};

/**
 * Resolves an issuer's signing keys.
 *
 * Abstracted as an interface so a deployment can substitute a resolver
 * backed by a shared cache, a pre-provisioned key set for a closed
 * federation, or a test double — without reimplementing token
 * verification.
 */
export interface KeyResolver {
  /**
   * Resolve the key `kid` published by `issuer` in its `dwk` metadata
   * document.
   *
   * Throws {@link AAuthTokenError} with `unknown-key` when the issuer
   * publishes no such key, and with `invalid-issuer` when the
   * discovery chain itself is unusable.
   */
  key(issuer: string, dwk: string, kid: string): Promise<ResolvedKey>;

  /**
   * Drop cached state for `(issuer, dwk)`, so the next
   * {@link KeyResolver.key} call re-fetches.
   *
   * Called on a signature that fails against a cached key — §JWKS
   * Discovery and Caching has the verifier refresh once and retry
   * before reporting failure, which covers an issuer that replaces key
   * material under an unchanged `kid`.
   */
  invalidate(issuer: string, dwk: string): void;
}

export type KeyResolverOptions = {
  /**
   * The `fetch` used for metadata and JWKS requests. Defaults to the
   * global. Supply one that enforces your egress policy, applies a
   * proxy, or serves fixtures in tests.
   */
  fetch?: typeof globalThis.fetch;
  /**
   * Cap on how long a JWKS is cached, in milliseconds, regardless of
   * what the response's cache headers say. Default 24 hours — the
   * spec's ceiling, which exists so a removed key stops being trusted
   * within a bounded time even if the issuer sent a long `max-age`.
   */
  maxCacheMs?: number;
  /**
   * Cache lifetime used when the JWKS response carries no usable
   * `Cache-Control: max-age` or `Expires`. Default 1 hour.
   */
  defaultCacheMs?: number;
  /**
   * Floor on the interval between fetches for one `(issuer, dwk)`, in
   * milliseconds. Default 60 seconds, which the spec states as a MUST:
   * without it, a stream of tokens bearing unknown `kid` values would
   * let a caller drive unbounded outbound requests at the issuer.
   */
  minRefetchMs?: number;
  /** Timeout for metadata and JWKS requests, in milliseconds. Default 10 seconds. */
  timeoutMs?: number;
};

const DEFAULT_MAX_CACHE_MS = 24 * 60 * 60 * 1000;
const DEFAULT_CACHE_MS = 60 * 60 * 1000;
const DEFAULT_MIN_REFETCH_MS = 60 * 1000;
const DEFAULT_TIMEOUT_MS = 10_000;

/** A JWKS as cached, alongside the freshness bookkeeping the spec requires. */
type CachedKeys = {
  /** `kid` → JWK, for the keys that carried a `kid`. */
  byKid: Map<string, JsonWebKey>;
  /**
   * Imported WebCrypto keys, memoized per `kid`.
   *
   * Deliberately held *inside* the cache entry rather than in a map of
   * its own. `importKey` is not free and is worth memoizing, but an
   * independent cache would outlive the JWKS it came from — and then a
   * key the issuer removed would keep verifying tokens indefinitely,
   * defeating both the 24-hour ceiling and {@link KeyResolver.invalidate}.
   * Sharing the entry's lifetime makes expiry and invalidation cover
   * the imported form automatically.
   */
  imported: Map<string, ResolvedKey>;
  /** When this entry stops being served without a re-fetch. */
  expiresAt: number;
  /** When it was fetched, for the once-per-minute floor. */
  fetchedAt: number;
};

/**
 * The default {@link KeyResolver}: a caching, request-deduplicating
 * resolver implementing §JWKS Discovery and Caching.
 *
 * One instance should be shared across a process. Each holds its own
 * cache, so constructing one per request would defeat the caching the
 * spec requires and turn every token verification into two outbound
 * fetches.
 */
export class JwksKeyResolver implements KeyResolver {
  readonly #fetch: typeof globalThis.fetch;
  readonly #maxCacheMs: number;
  readonly #defaultCacheMs: number;
  readonly #minRefetchMs: number;
  readonly #timeoutMs: number;

  readonly #cache = new Map<string, CachedKeys>();
  readonly #inflight = new Map<string, Promise<CachedKeys>>();

  constructor(options: KeyResolverOptions = {}) {
    // Bind the global explicitly: `fetch` detached from `globalThis`
    // throws "illegal invocation" on some runtimes.
    this.#fetch = options.fetch ?? ((...args) => globalThis.fetch(...args));
    this.#maxCacheMs = options.maxCacheMs ?? DEFAULT_MAX_CACHE_MS;
    this.#defaultCacheMs = options.defaultCacheMs ?? DEFAULT_CACHE_MS;
    this.#minRefetchMs = options.minRefetchMs ?? DEFAULT_MIN_REFETCH_MS;
    this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async key(issuer: string, dwk: string, kid: string): Promise<ResolvedKey> {
    const cacheKey = `${issuer} ${dwk}`;
    let keys = await this.#keys(issuer, dwk, cacheKey);

    // An unknown `kid` is the signal that the issuer rotated. Refresh
    // once and look again — but only if the once-per-minute floor
    // allows it, so an attacker replaying tokens with fabricated `kid`
    // values cannot use us to hammer the issuer.
    if (!keys.byKid.has(kid) && this.#mayRefetch(keys)) {
      this.#cache.delete(cacheKey);
      keys = await this.#keys(issuer, dwk, cacheKey);
    }

    const memoized = keys.imported.get(kid);
    if (memoized) return memoized;

    const jwk = keys.byKid.get(kid);
    if (!jwk) {
      throw new AAuthTokenError("unknown-key", `Issuer "${issuer}" publishes no key "${kid}"`, {
        issuer,
      });
    }

    const resolved = await importJwk(jwk, issuer);
    keys.imported.set(kid, resolved);
    return resolved;
  }

  invalidate(issuer: string, dwk: string): void {
    // Dropping the entry drops its memoized imported keys with it.
    this.#cache.delete(`${issuer} ${dwk}`);
  }

  /** Cached key set for `(issuer, dwk)`, fetching if absent or stale. */
  async #keys(issuer: string, dwk: string, cacheKey: string): Promise<CachedKeys> {
    const cached = this.#cache.get(cacheKey);
    if (cached && Date.now() < cached.expiresAt) return cached;

    // Collapse concurrent misses onto one fetch. Without this, a burst
    // of first requests after a cold start each fetch the same JWKS.
    const pending = this.#inflight.get(cacheKey);
    if (pending) return pending;

    const promise = this.#fetchKeys(issuer, dwk)
      .then((fresh) => {
        this.#cache.set(cacheKey, fresh);
        return fresh;
      })
      .catch((err: unknown) => {
        // Serve stale on a failed refresh. An issuer's JWKS endpoint
        // being briefly unreachable should not invalidate every token
        // it has already issued — the keys we hold were valid a moment
        // ago and the 24-hour ceiling still bounds how long we lean on
        // them.
        if (cached) return cached;
        throw err;
      })
      .finally(() => {
        this.#inflight.delete(cacheKey);
      });

    this.#inflight.set(cacheKey, promise);
    return promise;
  }

  /** Whether the once-per-minute floor permits re-fetching this entry. */
  #mayRefetch(keys: CachedKeys): boolean {
    return Date.now() - keys.fetchedAt >= this.#minRefetchMs;
  }

  async #fetchKeys(issuer: string, dwk: string): Promise<CachedKeys> {
    const metadata = await this.#fetchMetadata(issuer, dwk);
    const jwksUri = metadata.jwks_uri;
    if (typeof jwksUri !== "string" || !jwksUri.startsWith("https://")) {
      throw new AAuthTokenError(
        "invalid-issuer",
        `Metadata for "${issuer}" has no https jwks_uri`,
        { issuer },
      );
    }

    const response = await this.#get(jwksUri);
    if (!response.ok) {
      throw new AAuthTokenError(
        "invalid-issuer",
        `JWKS fetch for "${issuer}" failed with ${response.status}`,
        { issuer },
      );
    }
    const document: unknown = await response.json();
    const keys = (document as { keys?: unknown } | null)?.keys;
    if (!Array.isArray(keys)) {
      throw new AAuthTokenError("invalid-issuer", `JWKS for "${issuer}" has no keys array`, {
        issuer,
      });
    }

    // Index by `kid` without validating any key's contents. §JWKS
    // Discovery and Caching requires selecting by `kid` without any
    // other member of the document needing to be usable — otherwise an
    // issuer could not publish a post-quantum key alongside a
    // classical one without breaking every verifier that implements
    // only the classical one. Validation happens in `importJwk`, on
    // the single key actually selected.
    const byKid = new Map<string, JsonWebKey>();
    for (const entry of keys) {
      const kid = (entry as { kid?: unknown }).kid;
      if (typeof kid === "string" && !byKid.has(kid)) {
        byKid.set(kid, entry as JsonWebKey);
      }
    }

    const now = Date.now();
    return {
      byKid,
      imported: new Map(),
      fetchedAt: now,
      expiresAt: now + Math.min(this.#lifetime(response), this.#maxCacheMs),
    };
  }

  /**
   * Fetch and validate `{issuer}/.well-known/{dwk}`.
   *
   * The `issuer` binding check is the security-critical step. Per
   * §Metadata Documents the document MUST carry an `issuer` member and
   * it MUST equal the URL the document was retrieved from minus the
   * well-known suffix, compared by byte equality as presented. A
   * document with no `issuer` is rejected as `issuer_missing`, a
   * mismatched one as `issuer_mismatch`. This defeats host-poisoned
   * metadata: a document served at one domain claiming to be another's.
   */
  async #fetchMetadata(issuer: string, dwk: string): Promise<Record<string, unknown>> {
    // Guard before building the URL. `iss` arrives from an unverified
    // token, and a value with a path or userinfo would otherwise let
    // the caller steer where we fetch from.
    if (!isServerIdentifier(issuer)) {
      throw new AAuthTokenError("invalid-issuer", `"${issuer}" is not a valid server identifier`);
    }
    // `dwk` is likewise attacker-controlled, and is interpolated into a
    // path. Constrain it to a bare document name so it cannot traverse
    // out of `/.well-known/`.
    if (!DWK_PATTERN.test(dwk)) {
      throw new AAuthTokenError("invalid-issuer", `"${dwk}" is not a valid dwk document name`, {
        issuer,
      });
    }

    const url = `${issuer}/.well-known/${dwk}`;
    const response = await this.#get(url);
    if (!response.ok) {
      throw new AAuthTokenError(
        "invalid-issuer",
        `Metadata fetch for "${issuer}" failed with ${response.status}`,
        { issuer },
      );
    }
    const document = (await response.json()) as Record<string, unknown> | null;
    if (document === null || typeof document !== "object") {
      throw new AAuthTokenError("invalid-issuer", `Metadata for "${issuer}" is not an object`, {
        issuer,
      });
    }

    const declared = document["issuer"];
    if (declared === undefined) {
      throw new AAuthTokenError("issuer-missing", `Metadata at ${url} is missing issuer`, {
        issuer,
      });
    }
    if (declared !== issuer) {
      throw new AAuthTokenError(
        "issuer-mismatch",
        `Metadata at ${url} declares issuer "${String(declared)}"`,
        { issuer },
      );
    }
    return document;
  }

  /** Cache lifetime for a response, from `Cache-Control: max-age` then `Expires`. */
  #lifetime(response: Response): number {
    const cacheControl = response.headers.get("cache-control");
    if (cacheControl) {
      if (/(?:^|,)\s*no-store\b/i.test(cacheControl)) return 0;
      const maxAge = /(?:^|[,\s])max-age\s*=\s*(\d+)/i.exec(cacheControl);
      if (maxAge?.[1] !== undefined) return Number(maxAge[1]) * 1000;
    }
    const expires = response.headers.get("expires");
    if (expires) {
      const at = Date.parse(expires);
      if (!Number.isNaN(at)) return Math.max(0, at - Date.now());
    }
    return this.#defaultCacheMs;
  }

  async #get(url: string): Promise<Response> {
    return this.#fetch(url, {
      headers: { accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
  }
}

/**
 * A well-known document name: one path segment, no traversal. The
 * names AAuth registers are `aauth-agent.json`, `aauth-person.json`,
 * `aauth-access.json`, and `aauth-resource.json`; the pattern admits
 * that shape generally rather than hardcoding the four, so a
 * companion specification's document name still resolves.
 */
const DWK_PATTERN = /^[a-z0-9][a-z0-9._-]*$/i;

/**
 * Import a published JWK for verification, deriving the algorithm from
 * its `alg` member.
 *
 * §JWKS Discovery and Caching requires every key an AAuth server
 * publishes to carry a fully-specified `alg` — a JWKS is the only
 * channel through which a discovered key's algorithm is conveyed, so
 * one that omits it cannot be used even though RFC 7517 makes the
 * member optional. `determineAlgorithm` enforces that, along with the
 * rest of §Signature Algorithms: no `none`, no polymorphic `EdDSA`, no
 * symmetric algorithms, and `kty`/`crv` consistent with `alg`.
 */
async function importJwk(jwk: JsonWebKey, issuer: string): Promise<ResolvedKey> {
  let algorithm: AlgorithmParams;
  try {
    algorithm = determineAlgorithm(jwk);
  } catch (cause) {
    throw new AAuthTokenError(
      "unknown-key",
      `Key published by "${issuer}" has an unusable alg: ${describe(cause)}`,
      { issuer, cause },
    );
  }

  try {
    const key = await crypto.subtle.importKey("jwk", { ...jwk, ext: true }, algorithm, false, [
      "verify",
    ]);
    return { key, algorithm };
  } catch (cause) {
    throw new AAuthTokenError(
      "unknown-key",
      `Key published by "${issuer}" could not be imported: ${describe(cause)}`,
      { issuer, cause },
    );
  }
}

function describe(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
