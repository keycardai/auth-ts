/**
 * An AAuth resource in agent-identity mode — the drop-in replacement
 * for an API key.
 *
 * The agent signs every request with a key its agent provider vouched
 * for. This server verifies the signature, learns which agent is
 * calling, and applies its own access control on that identity. No
 * person server, no access server, no authorization flow, and nothing
 * to leak: the agent's credential never leaves its process.
 *
 * Run it, then drive it with `agent.ts`:
 *
 *     npm start          # this server, on :3000 (override with PORT)
 *     npm run agent      # a signed request
 *     curl -v localhost:3000/roll/20   # unsigned — 401 + AAuth-Requirement
 */

import "./env.ts";
import { aauth } from "@keycardai/auth-aauth";
import type { AAuthCredential } from "@keycardai/auth-aauth";
import { JwksKeyResolver } from "@keycardai/aauth";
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

const scheme = aauth<Agent, AAuthCredential>({
  resource: RESOURCE,
  accept: ["agent-token"],
  resolver,
  verify: async (credential) => {
    console.log("verifying...");
    console.log(credential);

    // `accept` restricts this to agent tokens, but the credential is a
    // discriminated union — narrowing is how you get typed claims, and
    // it keeps the callback honest if `accept` widens later.
    if (credential.type !== "agent") return null;

    // Trust is scoped to the provider as well as the agent. `sub` is
    // only meaningful relative to the agent provider that issued it,
    // and any provider can mint any `sub` in its own namespace.
    if (credential.claims.iss !== AP_ISSUER) return null;
    //if (!ALLOWED.has(credential.claims.sub)) return null;

    return {
      subject: { id: credential.claims.sub, provider: credential.claims.iss },
      context: credential,
    };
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
app.use(authenticate(auth));

const PLATONIC = [4, 6, 8, 12, 20];

app.get("/roll/:sides", (event) => {
  const agent = auth.getSubject();
  const sides = Number.parseInt(event.context.params!["sides"]!, 10);

  if (!PLATONIC.includes(sides) && !ALLOWED.get(agent.id)?.nonPlatonic) {
    // A 403 here means the signature verified and the agent is known —
    // authentication succeeded, authorization did not. AAuth is
    // explicit that such a response carries no Signature-Error and no
    // requirement: there is no credential the agent could go and fetch
    // that would change the answer.
    throw new ForbiddenError(`${sides}-sided dice are not for you`);
  }

  const result = 1 + Math.floor(Math.random() * sides);
  return `Hello ${agent.id}, 🎲 you rolled a ${result}!`;
});

const PORT = Number(process.env["PORT"] ?? 3000);
serve(app, { port: PORT });
console.log(`AAuth resource listening on http://localhost:${PORT}`);
