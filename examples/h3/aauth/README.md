# H3 + AAuth Example

An AAuth resource in **agent-identity mode** — the drop-in replacement for an API key.

The agent holds a signing key its agent provider vouched for, and signs every request with it. The resource verifies the signature, learns which agent is calling, and applies its own access control on that identity. No shared secret, no pre-registration, no authorization flow.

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

## Beyond agent identity

This example uses `accept: ['agent-token']`. The same scheme handles the other access modes by widening it:

| `accept` | Mode | The resource learns |
|---|---|---|
| `agent-token` | Agent identity | which agent |
| `person-token` | Person identity | which person, as asserted by their person server |
| `auth-token` | PS / federated authorization | person plus consented scope |

Person and auth tokens are audience-bound, so `resource` must be this resource's real identifier — with those modes a mismatched `aud` is rejected, which is the most common cause of otherwise-valid tokens failing.

Minting resource tokens and hosting an `authorization_endpoint` (needed to *drive* three- and four-party mode rather than only enforce it) are not yet implemented.
