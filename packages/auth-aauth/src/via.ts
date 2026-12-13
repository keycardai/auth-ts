/**
 * The AAuth extension for `@keycardai/auth-via`: the AAuth protocol —
 * an HTTP-message-signed request presenting an agent, person, or auth
 * token — mapped onto via's {@link Entity} / {@link AuthContext} pair
 * and plugged in at runtime as a {@link ViaPlugin}. The dependency
 * points inward — via knows no AAuth; this module knows via's
 * contract — so a deployment opts in by passing `aauthVia(...)` in
 * `schemes`, and one that doesn't carries none of this.
 */

import { personIdentity } from "@keycardai/aauth";
import { agentEntity, userEntity } from "@keycardai/auth-via";
import type { AuthContext, Entity, ViaPlugin } from "@keycardai/auth-via";
import type { JwtProof } from "@keycardai/auth-signature";
import { aauth } from "./aauth.js";
import type { AAuthCredential, AAuthOptions } from "./aauth.js";

/**
 * AAuth configuration: `AAuthOptions` from `@keycardai/auth-aauth`
 * minus the two fields `via` owns. `verify` is via's whole job —
 * resolving a credential to an {@link Entity} is what makes this a
 * `via` scheme rather than a hand-wired one — and `resource` is the
 * shared fact every scheme enforces, supplied by `ViaOptions.resource`.
 *
 * Derived rather than mirrored so the surfaces cannot drift: every
 * other `AAuthOptions` field — `accept`, `require`, `resourceToken`,
 * `authority`, and the rest — flows through with its documentation,
 * present and future. Every field is optional, and the defaults land
 * on identity-only agent access: the mode that replaces an API key
 * and needs neither a person server nor an access server.
 */
export type ViaAAuthOptions = Omit<AAuthOptions<Entity, AuthContext>, "resource" | "verify">;

/**
 * Constructs the AAuth via plugin, mapping verified credentials onto
 * via's `Entity` / `AuthContext` pair.
 *
 * Everything in `options` is forwarded verbatim; via supplies only
 * `resource` (the shared fact every scheme enforces) through the
 * plugin contract, and this module supplies `verify`. The scheme
 * itself decides whether a credential is trustworthy — signature,
 * issuer keys, audience, claim rules — so by the time that callback
 * runs the question is purely one of mapping.
 */
export function aauthVia(options: ViaAAuthOptions = {}): ViaPlugin {
  return {
    name: "aauth",
    build: ({ resource }) =>
      aauth<Entity, AuthContext>({
        ...options,
        resource,
        verify: async (credential, proof, capabilities, token) => {
          const subject = toAAuthEntity(credential);
          const context = toAAuthContext(credential, proof, capabilities, token);
          return { subject, context };
        },
      }),
  };
}

/**
 * Derive an {@link Entity} from a verified AAuth credential.
 *
 * An agent token names an agent. A person or auth token names a
 * person, whose identifier namespace is the *person server* — which
 * for a four-party auth token is the `ps` claim, not the token's
 * `iss` (the access server); `personIdentity` encodes that rule.
 */
function toAAuthEntity(credential: AAuthCredential): Entity {
  if (credential.type === "agent") {
    return agentEntity(credential.claims.sub);
  }
  const person = personIdentity(credential.claims);
  return userEntity(person.issuer, person.subject);
}

/**
 * Derive an {@link AuthContext} from a verified AAuth credential and
 * the presentation facts that arrived alongside it.
 *
 * Several mappings are worth stating outright:
 *
 * - `protocol`/`scheme` are `('signature', 'jwt')` — the mechanism
 *   the request actually used: an RFC 9421 message signature whose
 *   key arrived via the `jwt` `Signature-Key` scheme. Not `'aauth'`:
 *   AAuth is the trust profile on top of that mechanism, deliberately
 *   a scheme in neither registry, and which AAuth token was presented
 *   remains readable from the verified `token`'s `typ`.
 * - `proof` is the signature layer's `JwtProof`, verbatim — via's
 *   `PossessionProof` keeps the same structure deliberately, so the
 *   mapping is a passthrough rather than a second vocabulary.
 * - `issuer` is the token's `iss` — the party that vouches for this
 *   authentication, which is the agent provider, person server, or
 *   access server depending on the token type. For a four-party auth
 *   token that is the access server, while the *person's* namespace
 *   is `ps`; the latter is carried as the `iss` of the subject's
 *   `iss_sub` identifier, so both remain readable apart.
 * - `client` carries the calling agent for an agent token, which is
 *   the only token that names one: AAuth deliberately keeps the agent
 *   identifier out of person and auth tokens — it is the same at
 *   every resource and so would correlate the person across all of
 *   them — so the field is absent there rather than guessed at. For
 *   an agent token the client *is* the subject, the same equality
 *   bearer's client-credentials case has.
 *
 * `scope` is populated only from an auth token. Agent and person
 * tokens carry no authorization at all, and reporting anything but an
 * empty array for them would invite `requireScope` to pass on a
 * credential that grants nothing.
 *
 * `capabilities` passes through verbatim: a declaration the scheme
 * already parsed, carried for what it is — what the agent says it can
 * do, vouched for by nobody.
 *
 * The token's `aud` is deliberately not surfaced — the scheme already
 * enforced it against this resource's identifier, and an agent token
 * has none at all. The claims remain readable by decoding the
 * already-verified `context.token`; the one verification artifact
 * beyond them (`session`) is deliberately not exposed through via — a
 * deployment that needs it wires `@keycardai/auth-aauth` directly
 * with its own `verify`.
 */
function toAAuthContext(
  credential: AAuthCredential,
  proof: JwtProof,
  capabilities: ReadonlySet<string>,
  token: string,
): AuthContext {
  const claims = credential.claims;
  const scope =
    credential.type === "auth" && typeof claims.scope === "string"
      ? claims.scope.split(" ").filter(Boolean)
      : [];

  const context: AuthContext = {
    protocol: "signature",
    scheme: "jwt",
    proof,
    issuer: claims.iss,
    scope,
    capabilities,
    expiresAt: new Date(claims.exp * 1000),
    token,
  };

  if (credential.type === "agent") {
    context.client = agentEntity(credential.claims.sub);
  }

  return context;
}
