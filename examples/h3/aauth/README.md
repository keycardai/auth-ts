# H3 + AAuth Example

An AAuth resource in either of two access modes, selected with `ACCESS_MODE`.

**`agent-token`** (default) — agent identity access, the drop-in replacement for an API key. The agent holds a signing key its agent provider vouched for and signs every request with it. The resource verifies the signature, learns which agent is calling, and applies its own policy to that identity. No shared secret, no pre-registration, no authorization flow.

**`auth-token`** — PS authorization access (three-party). The resource wants a person and their consent to a specific scope:

```
agent token   → 401  requirement=person-token
person token  → 401  requirement=auth-token; resource-token="eyJ..."
auth token    → 200
```

The middle step is why this mode needs a signing key. A **resource token** is the resource's signed statement of what it needs — which person, which agent key, which scope — that the agent carries to its person server in exchange for an auth token. It is not a credential: the agent cannot redeem it anywhere else, and holding one grants nothing.

## Run it

This example resolves the agent provider's keys over the real network,
so it needs an agent provider that actually answers. Configure one in
`.env`:

```sh
AP_ISSUER=https://ap.yourdomain
```

```sh
npm install
npm start        # resource on :3000
npm run agent    # a signed request
```

`.env` is loaded by [`env.ts`](./env.ts), which is imported from
`demo-ap.ts` rather than from `server.ts` — `AP_ISSUER` is read into a
top-level `const`, and a dependency evaluates before its importer's
body, so loading it from the entrypoint would be too late to matter. A
missing `.env` is fine; the process environment works just as well and
overrides the file.

| Variable | Default | Meaning |
|---|---|---|
| `AP_ISSUER` | `https://ap.example` | The agent provider. Discovery fetches `{AP_ISSUER}/.well-known/aauth-agent.json` over HTTPS. |
| `PORT` | `3000` | Port the resource listens on. |
| `RESOURCE_URL` | `http://localhost:3000` | Where `agent.ts` sends its requests. |
| `AGENT_ID` | `aauth:dice-roller@{AP_ISSUER host}` | The agent identifier. Its domain half must be the provider's domain, so it follows `AP_ISSUER`. |
| `ACCESS_MODE` | `agent-token` | `agent-token` or `auth-token`. See above. |
| `RESOURCE` | `https://api.example` | This resource's identifier. Inert under `agent-token`; under `auth-token` a person server must be able to fetch `{RESOURCE}/.well-known/aauth-resource.json`. |
| `AAUTH_DRAFT` | `editor` | `editor` or `10`. Which revision of the AAuth draft this resource speaks. |
| `PS_ISSUER` | *(unset)* | The agent's person server, placed in the agent token's `ps` claim. Required under `AAUTH_DRAFT=10`; see below. |

The default `AP_ISSUER` is the reserved `https://ap.example`, which
resolves nowhere — you will get `ENOTFOUND ap.example` in the server log
and a bare `401` on the wire. See [Pointing it at an agent
provider](#pointing-it-at-an-agent-provider) below.

With a reachable provider:

```
agent:  aauth:dice-roller@ap.example
key:    Ed25519 (private key never leaves this process)

GET /roll/20 → 200
  Hello aauth:dice-roller@ap.example, 🎲 you rolled a 3!

GET /roll/7 → 403

GET /roll/20 (unsigned) → 401
  AAuth-Requirement: requirement=agent-token
```

An unsigned request gets the challenge directly:

```sh
curl -i localhost:3000/roll/20
```

```
HTTP/1.1 401
aauth-requirement: requirement=agent-token
```

The `admin` agent is allowed non-platonic dice:

```sh
AGENT_ID="aauth:dice-roller.admin@ap.yourdomain" npm run agent
```

## What to notice

**The credential is not in `Authorization`.** It rides in `Signature-Key`, as a JWT whose `cnf.jwk` is the key that signed the request:

```http
GET /roll/20 HTTP/1.1
Signature-Input: sig=("@method" "@authority" "@path" "signature-key");created=1786911805
Signature: sig=:MEUCIQD...:
Signature-Key: sig=jwt;jwt="eyJhbGciOiJFZDI1NTE5Iiwi..."
```

Capturing that token buys an attacker nothing — without the private key they cannot produce a signature for any other request.

**The challenge is not `WWW-Authenticate`.** AAuth never conveys its own requirements there, so it can coexist with a resource's existing Bearer challenges. Failures carry `AAuth-Requirement`, plus `Signature-Error` when the signature itself was the problem.

**A 403 is deliberately bare.** When the signature verified and the agent simply isn't permitted, the response carries no `AAuth-Requirement` and no `Signature-Error` — there is no credential the agent could go and fetch that would change the answer. Compare the 401 above with the 403 from `/roll/7`.

**The four covered components are mandatory.** `@method`, `@authority`, `@path`, and `signature-key` must all be signed over. Each closes a substitution attack: replaying a captured signature with a different method, host, path, or key material all fail.

## Pointing it at an agent provider

The resource discovers the agent provider's keys over HTTPS at
`{iss}/.well-known/aauth-agent.json`, follows the document's `jwks_uri`,
and verifies the agent token's signature against the key matching its
`kid`. `JwksKeyResolver` is constructed with no `fetch` override, so
that is an ordinary network request.

There are two ways to give it something to talk to.

**Use your own agent provider.** Set `AP_ISSUER` and obtain an agent
token from it the way it wants you to — enrollment is platform-specific.
`mintAgentToken` in [`demo-ap.ts`](./demo-ap.ts) is *not* that path; it
signs with a key your provider almost certainly does not publish, and
verification will fail with `unknown-key`.

**Be your own agent provider.** An agent that signs its own agent tokens
is a legitimate AAuth shape (see the bootstrapping draft), and it is
what `mintAgentToken` does. Publish the demo public key at
`{AP_ISSUER}/.well-known/aauth-agent.json` → `jwks_uri`, under
`kid: demo-ap-1`, and the bundled agent script works unchanged.

Two constraints to know before trying to host that locally:

- **AAuth server identifiers must be a bare `https` origin** — no port,
  no path, no trailing slash, at least two labels. `http://localhost:3000`
  cannot be one. A local agent provider therefore needs real DNS and a
  certificate the resource trusts, not just a spare port.
- **The key pair in `demo-ap.ts` is a published throwaway**, committed so
  the server and agent agree without a key-exchange step. It is public in
  this repository. Never use it for anything.

### Why there is no in-process stub

An earlier version of this example shipped an `apFetch` that answered
discovery from memory, so it ran with no external dependencies. It was
removed. Any URL the stub did not recognize — a person token's
`aauth-person.json`, an auth token's `aauth-access.json`, a real
provider's `iss` — came back as a synthetic `404` that was
indistinguishable from a real one, while naming a URL that was perfectly
correct. Debugging that means suspecting the network, the URL builder,
and the spec long before suspecting the fixture.

A resource that genuinely needs to control discovery still can:
`JwksKeyResolver` takes a `fetch`, which is the right hook for enforcing
an egress policy. That matters in production, because `iss` arrives from
an unverified token and steers where the resource connects.

## Running in auth-token mode

```sh
ACCESS_MODE=auth-token
RESOURCE=https://api.yourdomain     # must be reachable by the person server
```

Two endpoints are served unauthenticated in this mode, and the person server needs both to verify anything this resource issues:

```
GET /.well-known/aauth-resource.json   → issuer, jwks_uri, access_mode, scope_descriptions
GET /.well-known/jwks.json             → the resource's public signing key
```

They are registered with `app.use(path, ...)` rather than `app.get(path, ...)`, which matters: h3 runs every middleware before any route, so a route registered above `app.use(authenticate(auth))` still lands behind it. Only an earlier middleware that returns a value gets in front. A person server fetches these precisely because it holds no credential, so putting them behind the challenge deadlocks the exchange — and the symptom shows up at the PS as an unverifiable resource token, nowhere near the resource.

The signing key is generated per process rather than committed. The JWKS is served from the same process so the two cannot disagree, and no private key lands in the repository. A restart invalidates resource tokens still in flight; they live five minutes at most and the agent just asks for another. A real deployment loads a persistent key and keeps the previous one published across a rotation.

### Scope is requested per operation

`scopeFor()` asks for `dice.roll` on a platonic die and `dice.roll dice.roll.exotic` otherwise, so the resource token names what that specific call needs. This is worth doing because the person server shows the request to the user: a blanket ask is visible to them as a blanket ask. In `auth-token` mode the exotic dice are then gated on the consented scope via `auth.requireScope(['dice.roll.exotic'])`, which returns a 403 carrying `insufficient_scope`, rather than on the local allowlist that `agent-token` mode uses.

### Speaking draft-10 instead

AAuth is unratified, and the published
[`draft-10`](https://datatracker.ietf.org/doc/html/draft-hardt-oauth-aauth-protocol-10)
differs from the editor's draft in ways that are not backward
compatible. Set `AAUTH_DRAFT=10` to speak it. The full list of
differences is in `DRAFT-COMPATIBILITY.md` in `@keycardai/aauth`; two of
them show up here.

**The ladder loses a step.** `-10` has no person token at all, so a
resource issues a resource token straight off an agent token:

```
AAUTH_DRAFT=10                     AAUTH_DRAFT=editor
agent token                        agent token
  → 401 auth-token                   → 401 person-token
    + resource-token                 person token
                                       → 401 auth-token + resource-token
```

and the token names the agent rather than the person:

```json
{ "iss": "https://api.example", "aud": "https://ps.example",
  "agent_jkt": "b8yhzFMz4U_...", "scope": "dice.roll",
  "agent": "aauth:dice-roller@ap.example" }
```

**The agent must declare a person server.** With no person token to read
an issuer from, the audience comes from the agent token's `ps` claim, so
`PS_ISSUER` has to be set. An agent that declares none, meeting a
resource with no access server, leaves nothing to address the token to —
the symptom is `requirement=agent-token` and no resource token, which
reads like a rejected credential rather than a missing claim.

Under the editor's draft neither applies: `PS_ISSUER` only tells the
resource that asking for a person token is worthwhile.

### What this example cannot do locally

It cannot complete the three-party flow on its own. There is no person server here, and standing one up locally runs into the same constraint as the agent provider: AAuth server identifiers must be a bare `https` origin, so both the PS and this resource need real DNS and certificates each trusts. Point `AP_ISSUER` and `RESOURCE` at reachable hosts and the exchange runs; the resource half — the challenges, the resource token, the discovery documents — is complete either way.

## Beyond agent identity

This example uses `accept: ['agent-token']`. The same scheme handles the other access modes by widening it:

| `accept` | Mode | The resource learns |
|---|---|---|
| `agent-token` | Agent identity | which agent |
| `person-token` | Person identity | which person, as asserted by their person server |
| `auth-token` | PS / federated authorization | person plus consented scope |

Person and auth tokens are audience-bound, so `resource` must be this resource's real identifier — with those modes a mismatched `aud` is rejected, which is the most common cause of otherwise-valid tokens failing.

Minting resource tokens and hosting an `authorization_endpoint` (needed to *drive* three- and four-party mode rather than only enforce it) are not yet implemented.
