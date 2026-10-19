/**
 * An AAuth resource, in either of two access modes.
 *
 * **`ACCESS_MODE=agent-token`** (default) — agent identity access, the
 * drop-in replacement for an API key. The agent signs every request
 * with a key its agent provider vouched for; this server verifies the
 * signature, learns which agent is calling, and applies its own policy
 * to that identity. No person server, no authorization flow, and
 * nothing to leak: the agent's credential never leaves its process.
 *
 * **`ACCESS_MODE=auth-token`** — PS authorization access (three-party).
 * The resource wants a person, not just an agent, and it wants their
 * consent to a specific scope. The exchange runs:
 *
 *     agent token   → 401 requirement=person-token
 *     person token  → 401 requirement=auth-token; resource-token="..."
 *     auth token    → 200
 *
 * The middle step is the interesting one and the reason this file
 * carries a signing key. A resource token is the resource's signed
 * statement of what it needs — which person, which agent key, which
 * scope — that the agent carries to its person server in exchange for
 * an auth token. It is not a credential; the agent cannot redeem it
 * anywhere else, and holding one grants nothing.
 *
 * Run it, then drive it with an agent enrolled with the provider named
 * in `AP_ISSUER` — enrollment is the provider's affair, not this
 * server's:
 *
 *     npm start          # this server, on :3000 (override with PORT)
 *     curl -v localhost:3000/roll/20   # unsigned — 401 + AAuth-Requirement
 */

import { generateKeyPair } from "@hellocoop/httpsig";
import type { AAuthTokenKind } from "@keycardai/auth-aauth";
import {
  createResourceSigner,
  JwksKeyResolver,
  publishJwks,
  resourceMetadata,
} from "@keycardai/aauth";
import { createAuth, ForbiddenError } from "@keycardai/h3-auth";
import { H3, serve } from "h3";

/**
 * The agent provider this resource trusts.
 *
 * Discovery is a real network fetch: the resource resolves
 * `{AP_ISSUER}/.well-known/aauth-agent.json` over HTTPS and follows its
 * `jwks_uri`, so this has to be a host that actually answers. The
 * default is the reserved `ap.example`, which resolves nowhere; set
 * `AP_ISSUER` in `.env` or the environment. AAuth server identifiers
 * must be a bare https origin — no port, no path, no trailing slash —
 * so `http://localhost:3000` cannot be one.
 */
const AP_ISSUER = process.env["AP_ISSUER"] ?? "https://ap.example";

/**
 * This resource's own identifier.
 *
 * Every person and auth token must name it in `aud`, and — once the
 * resource issues resource tokens — a person server resolves
 * `{RESOURCE}/.well-known/aauth-resource.json` over HTTPS to find the
 * key that signed them. So under `ACCESS_MODE=auth-token` this must be
 * a host the PS can actually reach, not just a label. Under
 * `agent-token` it is inert — agent tokens carry no `aud` and the
 * resource signs nothing — which is why the unreachable default is
 * harmless there and fatal here.
 */
const RESOURCE = process.env["RESOURCE"] ?? "https://api.example";

/**
 * The agents this resource will serve, and what each may do.
 *
 * This is the whole point of agent-identity access: authorization is a
 * local policy decision keyed on a cryptographic identity, exactly
 * where an API key check used to sit — except there is no secret to
 * rotate, and the identity is per-agent-instance rather than
 * per-integration.
 */
// Keyed on the agent provider's domain, which is the `domain` half of
// every `aauth:local@domain` it issues. Following AP_ISSUER keeps the
// allowlist in step with whichever provider the example is pointed at;
// a hardcoded `@ap.example` would match nothing once that moves.
const AP_DOMAIN = new URL(AP_ISSUER).host;

const ALLOWED = new Map<string, { nonPlatonic: boolean }>([
  [`aauth:dice-roller@${AP_DOMAIN}`, { nonPlatonic: false }],
  [`aauth:dice-roller.admin@${AP_DOMAIN}`, { nonPlatonic: true }],
]);

// One resolver for the process. It caches issuer metadata and JWKS, so
// verifying a token is normally zero outbound requests after the first;
// constructing one per request would defeat that.
//
// No `fetch` override: discovery goes over the real network to
// `{iss}/.well-known/aauth-agent.json`. Supplying one remains the hook
// for enforcing an egress policy, which is worth doing in production —
// `iss` comes from an unverified token, so it steers where we connect.
const resolver = new JwksKeyResolver();

const ACCESS_MODE = (process.env["ACCESS_MODE"] ?? "agent-token") as AAuthTokenKind;

/**
 * Scopes this resource defines, and what they let an agent do.
 *
 * Published in `scope_descriptions` so the person server can show the
 * user what they are consenting to in the resource's own words. A
 * resource token MUST only request scopes declared here.
 */
const SCOPE_DESCRIPTIONS = {
  "dice.roll": "Roll ordinary dice on your behalf",
  "dice.roll.exotic": "Roll non-platonic dice — the weird ones",
};

/**
 * The resource's signing key, for the resource tokens it issues.
 *
 * Generated per process rather than committed. The JWKS is served from
 * this same process, so the two cannot disagree, and no private key
 * ends up in the repository. The cost is that a restart invalidates any
 * resource token still in flight — they live five minutes at most, and
 * the agent simply asks for a fresh one, so a demo can afford it. A
 * real deployment loads a persistent key and keeps the previous one
 * published across a rotation.
 *
 * The `kid` carries a random suffix so that it names this process's key
 * and not "the resource key" generically. A static `kid` over a
 * regenerated key is a lie a person server cannot detect: it fetches
 * our JWKS once, caches `resource-2`, and then keeps verifying against
 * the old public key after a restart — signature failures with nothing
 * to suggest a refetch. A fresh `kid` per process makes the change
 * visible; the unknown `kid` is the cache miss that sends it back to
 * `/.well-known/jwks.json` (RFC 7517 §4.5).
 */
const signer = createResourceSigner({
  kid: `resource-${crypto.randomUUID().slice(0, 8)}`,
  ...(await generateKeyPair({ algorithm: "Ed25519" }).then((kp) => ({
    privateKey: kp.privateKey,
    publicJwk: kp.publicKey,
  }))),
});

/**
 * The scope to request for a given call.
 *
 * Asking per operation rather than once for everything is the point:
 * the person server shows this to the user, so a blanket request is
 * visible to them as a blanket request. Rolling a d20 needs
 * `dice.roll`; rolling a d7 additionally needs `dice.roll.exotic`, and
 * the user sees exactly that difference at the consent screen.
 */
function scopeFor(req: Request): string[] {
  const sides = Number.parseInt(new URL(req.url).pathname.split("/").pop() ?? "", 10);
  return PLATONIC.includes(sides) ? ["dice.roll"] : ["dice.roll", "dice.roll.exotic"];
}

const app = new H3();

/**
 * The batteries-included bundle, AAuth-only — by way of
 * `@keycardai/h3-auth`, whose `createAuth` is the bundle's factory
 * returning an instance with H3 middleware attached. It instantiates
 * core, mounts via's AAuth scheme, and curries the result — the wiring
 * an earlier version of this example composed from
 * `@keycardai/auth-core` by hand. No `issuer` is needed: that is
 * Bearer configuration, and AAuth discovers each token issuer's keys
 * itself.
 *
 * There is no `verify` to write either — resolving a credential to a
 * subject is via's whole job. Every verified credential maps onto the
 * normalized `Entity`/`AuthContext` pair: an agent token's subject is
 * the `aauth:local@domain` identifier, verbatim; a person or auth
 * token's is the person as their person server named them. `scope` is
 * populated only from an auth token — the one AAuth token that carries
 * authorization — so `requireScope` is unmet by construction under
 * agent-identity access.
 *
 * What via deliberately does NOT decide is trust: it hands back every
 * agent whose provider's signature checks out, whoever that provider
 * is. The hand-written `verify` rejected issuers other than AP_ISSUER
 * right here; that is authorization policy, not credential mapping, so
 * it now lives in the route handler, next to the allowlist it guards.
 */
const auth = createAuth({
  resource: RESOURCE,
  schemes: ["aauth"],
  aauth: {
    accept: [ACCESS_MODE],
    resolver,
    // Only meaningful when auth tokens are accepted, and the scheme
    // refuses the combination otherwise — so it is attached only in
    // that mode rather than being quietly ignored in the other.
    ...(ACCESS_MODE === "auth-token" && {
      resourceToken: { signer, scope: scopeFor },
    }),
  },
});

// Discovery documents, served ahead of the auth middleware.
//
// These are registered with `app.use(path, ...)` rather than
// `app.get(path, ...)`, and that is load-bearing: h3 runs every
// middleware before any route, so a route registered above
// `app.use(auth.middleware())` still ends up behind it. Only another
// middleware, registered earlier and returning a value to short-circuit
// the chain, gets in front.
//
// They must get in front. A person server fetches them precisely
// because it holds no credential — it is working out whether the
// resource token an agent just handed it is genuine. Behind the
// challenge, the exchange deadlocks, and the symptom surfaces at the PS
// as an unverifiable resource token rather than anywhere near here.
app.use("/.well-known/aauth-resource.json", () =>
  resourceMetadata({
    issuer: RESOURCE,
    jwksUri: `${RESOURCE}/.well-known/jwks.json`,
    accessMode: ACCESS_MODE,
    name: "Dice Roller",
    description: "Rolls dice on an agent's behalf.",
    scopeDescriptions: SCOPE_DESCRIPTIONS,
  }),
);

// Only public halves are emitted; the private key stays a CryptoKey and
// has no path into this document.
app.use("/.well-known/jwks.json", () => publishJwks([signer]));

app.use(auth.middleware());

const PLATONIC = [4, 6, 8, 12, 20];

app.get("/roll/:sides", (event) => {
  const subject = auth.subject();

  // Trust is scoped to the provider as well as the agent. The agent
  // identifier's domain half names the vouching provider, and any
  // provider can mint any local part in its own namespace — so an
  // identity is only as meaningful as the provider behind it, and this
  // resource trusts exactly one. `context().issuer` is that provider's
  // identifier, the verified `iss` of the agent token. A 403, not a
  // challenge: the signature verified and the credential is genuine —
  // there is nothing the agent could go and fetch that would change
  // the answer.
  if (ACCESS_MODE === "agent-token" && auth.context()?.issuer !== AP_ISSUER) {
    throw new ForbiddenError("your agent provider is not trusted here");
  }

  const sides = Number.parseInt(event.context.params!["sides"]!, 10);

  if (!PLATONIC.includes(sides)) {
    // What guards the exotic dice differs by mode, and the difference
    // is the whole point of the ladder.
    //
    // Under agent identity there is no user and no consent, so the
    // resource decides by itself from a local allowlist — exactly where
    // an API key check used to sit.
    //
    // Under PS authorization the answer already arrived in the auth
    // token: the person was shown `dice.roll.exotic` at their person
    // server and agreed to it, or did not. `requireScope` throws a 403
    // carrying `insufficient_scope` and the missing scopes.
    if (ACCESS_MODE === "auth-token") {
      auth.requireScope(["dice.roll.exotic"]);
    } else if (!ALLOWED.get(subject.id)?.nonPlatonic) {
      // A 403 here means the signature verified and the caller is known
      // — authentication succeeded, authorization did not. AAuth is
      // explicit that such a response carries no Signature-Error and no
      // requirement: there is no credential the agent could go and
      // fetch that would change the answer.
      throw new ForbiddenError(`${sides}-sided dice are not for you`);
    }
  }

  const result = 1 + Math.floor(Math.random() * sides);
  return `Hello ${subject.id}, 🎲 you rolled a ${result}!`;
});

const PORT = Number(process.env["PORT"] ?? 3000);
serve(app, { port: PORT });

console.log(`AAuth resource listening on http://localhost:${PORT}`);
console.log(`  access mode:  ${ACCESS_MODE}`);
console.log(`  identifier:   ${RESOURCE}`);
if (ACCESS_MODE === "auth-token") {
  console.log(`  discovery:    ${RESOURCE}/.well-known/aauth-resource.json`);
  // Worth saying out loud, because the failure lands at the person
  // server rather than here: it resolves the identifier above to find
  // the key that signed our resource tokens, so if that host does not
  // reach this process, every token we issue is unverifiable.
  if (new URL(RESOURCE).host !== `localhost:${PORT}`) {
    console.log(
      `  note:         a person server must be able to fetch that URL to verify\n` +
        `                the resource tokens this server issues. Set RESOURCE to a\n` +
        `                hostname that reaches this process.`,
    );
  }
}
