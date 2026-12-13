/**
 * `via` — a factory that instantiates authentication schemes wired
 * against an identity provider.
 *
 * The intended use is the "auth via <identity provider>" shape:
 *
 * ```ts
 * const auth = createAuth<Entity, AuthContext>()
 * export default auth.authenticate(
 *   via({
 *     issuer: 'https://accounts.google.com',
 *     resource: 'https://api.example',
 *     schemes: ['bearer'],
 *   }),
 *   async (req) => Response.json(auth.subject()),
 * )
 * ```
 *
 * The types this factory exposes — {@link Entity} and
 * {@link AuthContext}, defined in `./entity.ts` — are
 * transport-agnostic. `Entity` describes WHO is authenticated (a
 * user, or an agent acting on its own behalf — a service,
 * application, or autonomous agent); `AuthContext` describes what the
 * authentication itself carries (scope, issuer, expiration). Neither
 * type leaks which wire protocol produced it, and there is
 * deliberately no raw escape hatch: a caller needing a scheme-specific
 * claim decodes the already-verified `AuthContext.token`, and a
 * deployment needing a scheme's verification artifacts wires that
 * scheme directly instead of going through via.
 *
 * Two schemes ship today, one module each:
 *
 * - `bearer` (`./bearer.ts`) — RFC 9068 OAuth 2.0 access tokens
 *   verified with `@keycardai/oauth`'s JWKS-backed `JWTVerifier`
 *   (discovery + JWKS both cached in-process).
 * - `aauth` (`./aauth.ts`) — the AAuth protocol
 *   (`@keycardai/auth-aauth`): an HTTP-message-signed request
 *   presenting an agent, person, or auth token.
 *
 * They are deliberately composable. A resource that serves both
 * browser-delegated OAuth clients and AAuth agents mounts both, and
 * the core middleware tries each in declaration order, aggregating
 * every scheme's challenge into one `WWW-Authenticate` header on
 * failure.
 *
 * Future `via` implementations (session-backed, opaque token
 * introspection, SAML) would produce the same `Entity` /
 * `AuthContext` shapes with different underlying transports — a new
 * scheme is a new module beside the existing two, a name on
 * {@link ViaScheme}, and a case in the factory.
 */

import type { Scheme } from "@keycardai/auth-core";
import { buildBearer } from "./bearer.js";
import type { AuthContext, Entity } from "./entity.js";

/**
 * The set of schemes `via` knows how to instantiate.
 *
 * A redirect-based scheme for the OIDC authorization-code flow would
 * be a natural future addition (`'oidc'` or similar).
 */
export type ViaScheme = "bearer";

/**
 * The shared facts `via` resolves once and hands every scheme —
 * built-in or plugin: the resource identifier every credential must
 * name as its audience, and the OIDC issuer when one is configured.
 */
export type ViaShared = {
  resource: string;
  issuer?: string;
};

/**
 * An extension scheme for `via`, plugged in at runtime by passing the
 * object in `schemes` alongside the built-in names.
 *
 * The dependency points inward: `via` knows no extension — the same
 * stance that keeps core ignorant of schemes — and an extension knows
 * this contract, carries its own options in the closure that built it,
 * and receives the shared facts at construction. The entity
 * constructors (`userEntity`, `agentEntity`) are exported for
 * extensions to map their credentials onto via's {@link Entity} /
 * {@link AuthContext} pair. `name` participates in duplicate
 * detection alongside the built-in names; array order carries the
 * same preference and challenge-order semantics either way.
 */
export type ViaPlugin = {
  name: string;
  build(shared: ViaShared): Scheme<Entity, AuthContext>;
};

/**
 * Options for the `via` factory.
 *
 * Configuration that several schemes enforce — `issuer`, `resource` —
 * is stated once here, shared. A scheme that needs more than the
 * shared facts is a {@link ViaPlugin}, carrying its own options.
 *
 * @property issuer - The OIDC issuer URL. The factory resolves the
 *   JWKS endpoint via OIDC discovery
 *   (`${issuer}/.well-known/openid-configuration` → `jwks_uri`).
 *   Required when `bearer` is enabled; AAuth discovers issuer keys
 *   per token instead, so an AAuth-only `via` has no use for it.
 * @property resource - This resource's own identifier — the audience
 *   presented credentials must name. One fact, enforced by every
 *   scheme in its own vocabulary: bearer requires it of the token's
 *   `aud` (RFC 9068 §4), AAuth of a person or auth token's `aud` and
 *   as the basis of its challenges (§Server Identifiers: a bare https
 *   origin — no port, path, or trailing slash). Required, twice over:
 *   not inferred from the request, because `Host` behind a permissive
 *   proxy would let the caller choose which audience we accept; and
 *   not optional, because a resource that skips audience validation
 *   accepts every token its issuer ever minted, for anyone.
 * @property schemes - Which schemes to instantiate: built-in names,
 *   extension plugins, or a mix. Order matters twice: the core
 *   middleware tries schemes in order and the first to authenticate
 *   wins, and the aggregated `WWW-Authenticate` header lists each
 *   scheme's challenge in the same order, which is what a client
 *   reads to decide what to present next.
 */
export type ViaOptions = {
  issuer?: string;
  resource: string;
  schemes: readonly (ViaScheme | ViaPlugin)[];
};

/**
 * Instantiates a bundle of authentication schemes wired against a
 * single identity provider. Every returned scheme resolves
 * credentials to an {@link Entity} + {@link AuthContext} — the
 * transport-agnostic shape that lives on the ALS store.
 *
 * The return is a spread-ready `readonly Scheme[]`:
 *
 * ```ts
 * auth.authenticate(
 *   via({
 *     issuer: 'https://id.example',
 *     resource: 'https://api.example',
 *     schemes: ['bearer', 'aauth'],
 *   }),
 *   handler,
 * )
 * ```
 *
 * @throws Error when the configuration cannot produce a working
 *   scheme — an empty `schemes`, a scheme named twice, `bearer`
 *   without an `issuer`, or scheme options for a scheme that is not
 *   enabled. These are startup misconfigurations, so they fail at
 *   construction rather than on the first request.
 */
export function via(options: ViaOptions): readonly Scheme<Entity, AuthContext>[] {
  if (options.schemes.length === 0) {
    // An empty scheme list is not a permissive configuration — the
    // middleware would reject every request with a challenge naming
    // nothing, which no client can act on. Far more likely the caller
    // disabled everything by accident.
    throw new Error("@keycardai/auth-via: `schemes` enabled no schemes");
  }
  const names = options.schemes.map((entry) => (typeof entry === "string" ? entry : entry.name));
  if (new Set(names).size !== names.length) {
    // A duplicate — built-in or plugin, judged by name — would mount
    // the same scheme twice: tried twice per request, challenged twice
    // per refusal. Nobody means that.
    throw new Error("@keycardai/auth-via: `schemes` names a scheme twice");
  }

  const shared: ViaShared =
    options.issuer !== undefined
      ? { resource: options.resource, issuer: options.issuer }
      : { resource: options.resource };

  const schemes: Scheme<Entity, AuthContext>[] = [];

  for (const entry of options.schemes) {
    if (typeof entry !== "string") {
      schemes.push(entry.build(shared));
      continue;
    }
    switch (entry) {
      case "bearer": {
        if (options.issuer === undefined) {
          throw new Error("@keycardai/auth-via: the bearer scheme requires an `issuer`");
        }
        schemes.push(buildBearer({ issuer: options.issuer, audience: options.resource }));
        break;
      }
      default:
        entry satisfies never;
        throw new Error(`@keycardai/auth-via: unknown scheme '${String(entry)}'`);
    }
  }

  return schemes;
}
