/**
 * Adapting a WHATWG `Request` to the shape `@hellocoop/httpsig`
 * verifies.
 *
 * The httpsig package ships adapters for Express, Fastify, and Next.js;
 * this framework is Fetch-native, so the mapping lives here. It is
 * small but not mechanical — two details decide whether signatures
 * verify at all.
 *
 * **Authority.** RFC 9421's `@authority` is the request's target host
 * including a non-default port, and the agent computes it from the URL
 * it dialed. `URL.host` reproduces exactly that: host plus port, with
 * the port omitted when it is the scheme default. Using `Host` from
 * the headers instead would be wrong behind a proxy that rewrites it,
 * and `URL.hostname` would drop a port the agent signed over.
 *
 * **Body.** A `Request` body is a one-shot stream, and the core
 * middleware hands the *original* request to the downstream handler —
 * a scheme has no way to substitute a different one. So the body is
 * never read directly: when the signature covers `content-digest`, the
 * request is cloned and the clone is drained, which tees the stream
 * and leaves the original readable for the handler. And it is cloned
 * only then, because teeing buffers the whole body in memory, a cost
 * worth paying for integrity the signer asked for and not otherwise.
 */

import type { VerifyRequest } from "@hellocoop/httpsig";
import { parseDictionary } from "@hellocoop/httpsig/structured-fields";

/**
 * Convert a `Request` into a `VerifyRequest`, buffering the body only
 * when the signature covered `content-digest`.
 *
 * The argument request is left readable in every case, so the caller
 * passes it downstream unchanged.
 */
export async function adaptRequest(
  request: Request,
  coveredComponents: readonly string[],
): Promise<VerifyRequest> {
  const url = new URL(request.url);

  const verifyRequest: VerifyRequest = {
    method: request.method,
    authority: url.host,
    path: url.pathname,
    // `URL.search` keeps the leading `?`; RFC 9421's `@query` component
    // is the query without it.
    query: url.search.slice(1),
    headers: request.headers,
  };

  const digestCovered = coveredComponents.some(
    (component) => component.toLowerCase() === "content-digest",
  );
  if (!digestCovered || request.body === null) {
    return verifyRequest;
  }

  verifyRequest.body = new Uint8Array(await request.clone().arrayBuffer());
  return verifyRequest;
}

/**
 * Whether the request carries the three headers an AAuth-signed
 * request must have (§Verification, step 1).
 *
 * Used for the "no credentials attempted" fast path. All three absent
 * means the caller is not speaking AAuth at all — an ordinary
 * unauthenticated client, or one using a different scheme entirely —
 * and that is not an error worth allocating for. Any of them present
 * means AAuth was attempted, and a missing sibling becomes an
 * `invalid_request` failure rather than silence.
 */
export function hasSignatureHeaders(request: Request): boolean {
  return (
    request.headers.has("signature") ||
    request.headers.has("signature-input") ||
    request.headers.has("signature-key")
  );
}

/**
 * Read the covered component identifiers from a `Signature-Input`
 * header value.
 *
 * `verify()` does not report which components a signature covered, and
 * two rules depend on knowing: §Covered Components mandates four of
 * them, and §AAuth-Access requires `authorization` to be covered when
 * a session token is presented. So the header is parsed here, before
 * verification, to decide whether verifying is even worthwhile.
 *
 * Parsing is done with the structured-field implementation
 * `@hellocoop/httpsig` already carries — the same one that parses the
 * header during verification, so the two cannot disagree about what
 * the signer sent.
 *
 * Returns the components of the first signature in the dictionary.
 * AAuth requests carry exactly one signature; where several are
 * present, `verify()` also takes the first, so both look at the same
 * one.
 */
export function coveredComponents(header: string | null): string[] {
  if (!header) return [];

  let dictionary: ReturnType<typeof parseDictionary>;
  try {
    dictionary = parseDictionary(header);
  } catch {
    return [];
  }

  for (const [, member] of dictionary) {
    // A signature's member is an Inner List: `[Item[], Parameters]`.
    // Anything else is not a signature description.
    const [items] = member;
    if (!Array.isArray(items)) continue;
    const components: string[] = [];
    for (const item of items as Array<[unknown, unknown]>) {
      const [bare] = item;
      if (typeof bare === "string") components.push(bare);
    }
    return components;
  }

  return [];
}
