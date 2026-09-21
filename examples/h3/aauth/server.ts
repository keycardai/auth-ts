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
 * Run it, then drive it with `agent.ts`:
 *
 *     npm start          # this server, on :3000 (override with PORT)
 *     npm run agent      # a signed request
 *     curl -v localhost:3000/roll/20   # unsigned — 401 + AAuth-Requirement
 */

import "./env.ts";
import { generateKeyPair } from "@hellocoop/httpsig";
import { aauth } from "@keycardai/auth-aauth";
import type { AAuthCredential, AAuthTokenKind } from "@keycardai/auth-aauth";
import type { AAuthDraft } from "@keycardai/aauth";
import {
  createResourceSigner,
  JwksKeyResolver,
  personIdentity,
  publishJwks,
  resourceMetadata,
} from "@keycardai/aauth";
import { createAuth } from "@keycardai/auth-core";
import { ForbiddenError } from "@keycardai/auth-core";
import { authenticate } from "@keycardai/h3-auth";
import { H3, serve } from "h3";
import { AP_ISSUER, RESOURCE } from "./demo-ap.ts";

/** What this resource knows about a caller: its AAuth agent identity. */
type Agent = {
  id: string;
  provider: string;
};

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
const DRAFT = (process.env["AAUTH_DRAFT"] ?? "editor") as AAuthDraft;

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

const scheme = aauth<Agent, AAuthCredential>({
  // Which revision this resource speaks. -10 issues a resource token
  // straight off an agent token; the editor's draft requires a person
  // token first. See DRAFT-COMPATIBILITY.md in @keycardai/aauth.
  draft: DRAFT,
  resource: RESOURCE,
  accept: [ACCESS_MODE],
  resolver,
  // Only meaningful when auth tokens are accepted, and the scheme
  // refuses the combination otherwise — so it is attached only in that
  // mode rather than being quietly ignored in the other.
  ...(ACCESS_MODE === "auth-token" && {
    resourceToken: { signer, scope: scopeFor },
  }),
  verify: async (credential) => {
    // The credential is a discriminated union, so narrowing is how you
    // get typed claims — and it keeps this callback honest if `accept`
    // widens later.
    if (credential.type === "agent") {
      // Trust is scoped to the provider as well as the agent. `sub` is
      // only meaningful relative to the agent provider that issued it,
      // and any provider can mint any `sub` in its own namespace.
      if (credential.claims.iss !== AP_ISSUER) return null;
      return {
        subject: { id: credential.claims.sub, provider: credential.claims.iss },
        context: credential,
      };
    }

    if (credential.type === "auth") {
      // Here the subject is a person, not an agent, and `(iss, sub)` is
      // the identifier — `sub` alone is unique only within the issuer,
      // so two person servers can hand out the same string for
      // different people. `personIdentity` returns that pair, or
      // `undefined` when the token names nobody.
      //
      // Nobody is a real possibility under draft-10, where an auth
      // token need only carry `sub` or `scope`: one bearing just a
      // scope authorizes an action without identifying who it is for.
      // The editor's draft makes `sub` REQUIRED and this branch
      // unreachable. What to do about it is a policy question — this
      // resource refuses, because every route below names the caller.
      const identity = personIdentity(credential.claims);
      if (!identity) return null;

      return {
        subject: { id: identity.subject, provider: identity.issuer },
        context: credential,
      };
    }

    return null;
  },
});

// `@keycardai/h3-auth` takes a curried `Auth`, which the batteries-
// included `@keycardai/auth` bundle produces for its own Bearer setup.
// Composing core with a scheme by hand means supplying that shape
// directly: bind the schemes, then forward the getters.
const core = createAuth<Agent>();
const auth = {
  authenticate: (handler: Parameters<typeof core.authenticate>[1]) =>
    core.authenticate([scheme], handler),
  getSubject: () => core.getSubject(),
  getScheme: () => core.getScheme(),
  getContext: <T,>() => core.getContext<T>(),
  // The adapter's `Auth` includes `requireScope`, so a hand-composed
  // one has to supply it too. Only an auth token carries `scope` — an
  // agent token conveys identity and nothing else — so under
  // agent-identity access every scope requirement is unmet, and saying
  // so beats silently passing.
  requireScope: (required: readonly string[]) => {
    const credential = core.getContext<AAuthCredential>();
    const granted =
      credential?.type === "auth" ? (credential.claims.scope?.split(" ") ?? []) : [];
    const missing = required.filter((s) => !granted.includes(s));
    if (missing.length > 0) {
      throw new ForbiddenError(`missing scope: ${missing.join(" ")}`, {
        code: "insufficient_scope",
        scope: missing,
      });
    }
  },
};

const app = new H3();

// Discovery documents, served ahead of the auth middleware.
//
// These are registered with `app.use(path, ...)` rather than
// `app.get(path, ...)`, and that is load-bearing: h3 runs every
// middleware before any route, so a route registered above
// `app.use(authenticate(auth))` still ends up behind it. Only another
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

app.use(authenticate(auth));

const PLATONIC = [4, 6, 8, 12, 20];

app.get("/roll/:sides", (event) => {
  const subject = auth.getSubject();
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
console.log(`  draft:        ${DRAFT}`);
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
