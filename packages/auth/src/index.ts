/**
 * `@keycardai/auth` — the batteries-included entry point.
 *
 * Composes `@keycardai/auth-core`, `@keycardai/auth-http-bearer`,
 * `@keycardai/auth-aauth`, and `@keycardai/auth-via` into a single
 * factory: hand it an OIDC issuer, receive an `Auth` instance whose
 * `authenticate(handler)` is pre-wired with a JWKS-backed Bearer
 * scheme.
 *
 * `schemes` names which to enable, in challenge order. It defaults
 * to `['bearer']`, so the zero-config path is unchanged; a resource
 * that speaks only AAuth names `['aauth']` and needs no `issuer` at
 * all.
 *
 * If your setup needs anything beyond this (multiple issuers, custom
 * scheme implementations, Basic alongside Bearer, non-OIDC JWKS
 * URLs), drop down to `@keycardai/auth-core` + `@keycardai/auth-via`
 * and call `auth.authenticate(schemes, handler)` yourself.
 *
 * @example
 * ```ts
 * import { createAuth } from '@keycardai/auth'
 *
 * const auth = createAuth({
 *   issuer: 'https://accounts.google.com',
 *   resource: 'https://api.example',
 * })
 *
 * export default auth.authenticate(async (req) =>
 *   Response.json(auth.subject()),
 * )
 * ```
 *
 * @example Bearer for browser-delegated clients, AAuth for agents.
 * ```ts
 * const auth = createAuth({
 *   issuer: 'https://accounts.google.com',
 *   resource: 'https://api.example',
 *   schemes: ['bearer', 'aauth'],
 * })
 * ```
 */

import { createAuth as createCoreAuth, ForbiddenError } from "@keycardai/auth-core";
import type {
  AuthenticateOptions as CoreAuthenticateOptions,
  CreateAuthOptions as CoreCreateAuthOptions,
  Handler,
  Scheme,
} from "@keycardai/auth-core";
import { aauthVia } from "@keycardai/auth-aauth";
import type { ViaAAuthOptions } from "@keycardai/auth-aauth";
import { via } from "@keycardai/auth-via";
import type { AuthContext, Entity } from "@keycardai/auth-via";

// Errors and the structural type-guard travel with the bundle — these
// are the pieces users interact with in their route handlers. Anyone
// composing schemes or writing their own scheme should reach for
// `@keycardai/auth-core` directly instead.
export {
  AuthError,
  BadRequestError,
  ForbiddenError,
  UnauthorizedError,
  isAuthError,
} from "@keycardai/auth-core";
export type { AuthErrorInit } from "@keycardai/auth-core";
// `Entity` (subject) and `AuthContext` (authentication artifact)
// come from `@keycardai/auth-via` — via owns the identity-provider
// abstraction. Re-exported here so a typical bundle-only app has a
// single import surface.
export type { AuthContext, Entity, EntityType, SubjectIdentifier } from "@keycardai/auth-via";
export type { ViaAAuthOptions } from "@keycardai/auth-aauth";

/**
 * The schemes this bundle can enable, by name. The bundle depends on
 * the AAuth extension and translates 'aauth' to the `aauthVia` plugin
 * for `via`, which itself knows no AAuth — the bundle is the one
 * place the batteries are included.
 */
export type BundleScheme = "bearer" | "aauth";

/**
 * Options for the bundle's `createAuth`. Extends core's
 * `CreateAuthOptions` with the identity-provider configuration that
 * `via` needs to wire its schemes.
 *
 * @property issuer - OIDC issuer URL. JWKS is discovered via
 *   `${issuer}/.well-known/openid-configuration`. Defaults to the
 *   `KEYCARD_ISSUER` environment variable. Required whenever the
 *   Bearer scheme is enabled, which it is by default. Optional in
 *   the type rather than required because an AAuth-only bundle has
 *   no OIDC issuer to name; `via` throws at construction if Bearer
 *   is on without one.
 * @property resource - This resource's own identifier — the audience
 *   presented credentials must name. Defaults to the
 *   `KEYCARD_RESOURCE` environment variable; if neither is set,
 *   `createAuth` throws at construction. The value must still be
 *   stated somewhere rather than inferred — see `ViaOptions.resource`
 *   in `@keycardai/auth-via` for why.
 * @property schemes - Which schemes to enable, by name and in
 *   challenge order. Defaults to `['bearer']` — the historical
 *   behaviour.
 * @property aauth - AAuth-specific configuration, applied when
 *   `schemes` names `'aauth'`. See `ViaAAuthOptions` in
 *   `@keycardai/auth-aauth`. Providing it without enabling the scheme
 *   is a misconfiguration and throws.
 * @property throwOnFailure - Inherited from core: who authors failure
 *   responses, the middleware (`false`, default) or the deployment's
 *   error boundary (`true`).
 */
export type CreateAuthOptions = CoreCreateAuthOptions & {
  issuer?: string;
  resource?: string;
  schemes?: readonly BundleScheme[];
  aauth?: ViaAAuthOptions;
};

/**
 * Per-mount options for the bundle's `authenticate` — core's
 * {@link CoreAuthenticateOptions | AuthenticateOptions}, where
 * `scope` does double duty:
 *
 * - **Enforced** after a scheme succeeds, between the winning scheme
 *   and the handler — declarative sugar for calling
 *   `requireScope(scope)` first thing, with the same `ForbiddenError`
 *   and the same scheme-rendered challenge. Use `requireScope`
 *   instead when the requirement is data-dependent — computed from
 *   parameters the mount cannot know.
 * - **Advertised** on challenges, because core threads the options to
 *   every `challenge()` call: an unauthenticated request learns what
 *   to ask for — Bearer renders the `scope` auth-param per
 *   RFC 6750 §3 — rather than guessing.
 */
export type AuthenticateOptions = CoreAuthenticateOptions;

/**
 * The bundle's `Auth` shape. Same surface as core's `Auth`, but with
 * `authenticate` curried — the schemes are wired at construction
 * time so callers only supply the downstream handler.
 *
 * Both parameters default to via's abstractions, which is what
 * `createAuth` below always produces: `Entity` for WHO is
 * authenticated, `AuthContext` for what the authentication carries.
 * They stay parameters so adapters and hand-rolled `Auth` wrappers —
 * a core instance curried with schemes of their own — can carry
 * different shapes structurally.
 *
 * `context()` declares its type once here rather than taking a
 * per-call generic. The generic form let every call site assert a
 * different shape over the same store, which is an assertion nothing
 * checks; core dropped it for that reason and this follows. Reaching
 * past the normalized fields means decoding the already-verified
 * `AuthContext.token`, or wiring the scheme directly — there is
 * deliberately no raw escape hatch to cast through.
 */
export type Auth<TSubject = Entity, TContext = AuthContext> = {
  /**
   * This resource's own identifier — the `resource` the instance was
   * built with, verbatim, whether it arrived as an option or via the
   * `KEYCARD_RESOURCE` environment variable.
   *
   * A property rather than a method because it is construction-time
   * configuration, not request state: `subject()`, `context()` and
   * `scheme()` read the per-request store and throw outside an
   * authenticated handler, while this is always safe to read.
   *
   * Exposed because the identifier is not only an input to
   * verification. Anything that *advertises* it — RFC 9728 protected
   * resource metadata, the `resource_metadata` parameter on a
   * `WWW-Authenticate` challenge, an RFC 8707 `resource` indicator —
   * must name exactly what the schemes validate against, or a client
   * obtains a token for the identifier it was told and the gate
   * rejects it for not matching the one it enforces. Without this,
   * such a consumer has to be handed the resource a second time, or
   * re-derive it from the request — which is precisely what making
   * `resource` required was meant to stop.
   */
  readonly resource: string;
  /**
   * Wrap a handler with authentication, plus any per-mount
   * requirements from `options` — a `scope` the route statically
   * requires, enforced between the winning scheme and the handler.
   *
   * ```ts
   * app.use(auth.authenticate(handler, { scope: ['admin:write'] }))
   * ```
   */
  authenticate(handler: Handler, options?: AuthenticateOptions): Handler;
  subject(): TSubject;
  context(): TContext | undefined;
  scheme(): Scheme<TSubject, TContext>;
  /**
   * Assert that every scope token in `required` is present on the
   * current request's `AuthContext.scope`. Throws `ForbiddenError`
   * carrying the missing tokens as a scheme-neutral requirement
   * (`scope`); the winning scheme renders it in its own protocol's
   * vocabulary — Bearer as a 403 with `error="insufficient_scope"`
   * and `scope="<missing tokens>"` on `WWW-Authenticate` per
   * RFC 6750 §3.
   *
   * ```ts
   * app.on('POST', '/admin/users', async () => {
   *   auth.requireScope(['admin:write'])
   *   // ... proceed only if the granted scope covers admin:write
   * })
   * ```
   *
   * Deliberately not tied to `TContext`. Constraining the parameter
   * to something carrying `scope` would reject exactly the
   * hand-rolled contexts it exists for, so an instance typed with a
   * context that has no scope still declares this method and decides
   * for itself what it means — see the AAuth example, where only an
   * auth token carries scope and every requirement is otherwise
   * unmet.
   */
  requireScope(required: readonly string[]): void;
};

/**
 * Constructs an authentication instance pre-wired to an identity
 * provider. Under the hood this instantiates a core `Auth<Entity>`
 * and hands it the schemes `via` builds from `options.schemes`.
 *
 * `options` itself is optional: every field either has a default or
 * falls back to the environment (`KEYCARD_ISSUER`,
 * `KEYCARD_RESOURCE`), so a fully env-configured deployment calls
 * `createAuth()` bare.
 *
 * The resolved subject is always an `Entity` — via's normalized
 * "user or agent" identity. A caller needing scheme-specific data
 * decodes the already-verified `AuthContext.token`, or drops down to
 * the scheme package and wires its own `verify`.
 *
 * @throws Error on a configuration that cannot produce a working
 *   scheme — notably no `resource` (in options or `KEYCARD_RESOURCE`),
 *   `schemes` with everything disabled, or Bearer enabled without an
 *   `issuer`. Surfacing these at construction means a misconfigured
 *   deployment fails to start rather than failing every request.
 */
export function createAuth(options: CreateAuthOptions = {}): Auth<Entity, AuthContext> {
  // Read the environment through `globalThis` so runtimes without a
  // `process` global (browsers, some edge workers) fall through to
  // the configuration error below instead of a `ReferenceError`. An
  // empty string is treated as unset — `KEYCARD_RESOURCE=` in a unit
  // file or `.env` is a misconfiguration, not an identifier.
  const resource = options.resource ?? globalThis.process?.env?.KEYCARD_RESOURCE;
  if (resource === undefined || resource === "") {
    throw new Error(
      "resource is required: pass `resource` to createAuth or set the KEYCARD_RESOURCE environment variable",
    );
  }

  // Same environment fallback as `resource`, except `issuer` stays
  // optional after the environment is consulted — an AAuth-only
  // bundle has no OIDC issuer to name, and `via` still throws at
  // construction if Bearer is enabled without one. An empty
  // `KEYCARD_ISSUER` is likewise treated as unset.
  const envIssuer = globalThis.process?.env?.KEYCARD_ISSUER;
  const issuer = options.issuer ?? (envIssuer !== "" ? envIssuer : undefined);

  // exactOptionalPropertyTypes: only pass throwOnFailure if the caller
  // actually set one; passing `throwOnFailure: undefined` would fail
  // the type check against `CoreCreateAuthOptions`.
  const auth = createCoreAuth<Entity, AuthContext>(
    options.throwOnFailure !== undefined ? { throwOnFailure: options.throwOnFailure } : {},
  );

  // The dangling-config guard lives here now rather than in via —
  // with plugins carrying their own options, only a name-keyed surface
  // like this one can have an `aauth` key with nothing to apply it to.
  const names = options.schemes ?? ["bearer"];
  if (options.aauth !== undefined && !names.includes("aauth")) {
    throw new Error(
      "@keycardai/auth: `aauth` options were provided but `schemes` does not name 'aauth'",
    );
  }
  const schemes = via({
    ...(issuer !== undefined ? { issuer } : {}),
    resource,
    schemes: names.map((name) => (name === "aauth" ? aauthVia(options.aauth ?? {}) : name)),
  });

  return {
    resource,
    // Mount-level requirements run as the first act of the downstream
    // handler — inside the ALS scope core establishes, so each check
    // reads the same context its imperative twin would, and a
    // shortfall throws the same error for the winning scheme to
    // render. New `AuthenticateOptions` are enforced here.
    authenticate: (handler, options) =>
      auth.authenticate(
        schemes,
        (req) => {
          if (options?.scope !== undefined) {
            assertScope(auth.context(), options.scope);
          }
          return handler(req);
        },
        options,
      ),
    subject: () => auth.subject(),
    context: () => auth.context(),
    scheme: () => auth.scheme(),
    requireScope: (required) => {
      assertScope(auth.context(), required);
    },
  };
}

/**
 * Compare a set of required scope tokens against what the current
 * `AuthContext` carries. Throws `ForbiddenError` with the *missing*
 * tokens as a scheme-neutral requirement (`scope`) — stating the fact
 * and leaving the wire vocabulary to the winning scheme's challenge,
 * which is the only party that knows whether this request
 * authenticated over Bearer, AAuth, or something else.
 *
 * Missing context (no auth ran, or the winning scheme didn't populate
 * a context) is treated as "no scope granted" — every requirement is
 * reported missing.
 */
function assertScope(context: AuthContext | undefined, required: readonly string[]): void {
  const granted = new Set(context?.scope ?? []);
  const missing = required.filter((s) => !granted.has(s));
  if (missing.length === 0) return;
  throw new ForbiddenError(`insufficient scope: ${missing.join(" ")}`, {
    scope: missing,
  });
}
