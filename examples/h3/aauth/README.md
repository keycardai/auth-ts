# H3 + AAuth Example

An AAuth resource in **agent-identity mode** — the drop-in replacement for an API key.

The agent holds a signing key its agent provider vouched for, and signs every request with it. The resource verifies the signature, learns which agent is calling, and applies its own access control on that identity. No shared secret, no pre-registration, no authorization flow.

## Run it

```sh
npm install
npm start        # resource on :3000 (override with PORT)
npm run agent    # a signed request
```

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
AGENT_ID="aauth:dice-roller.admin@ap.example" npm run agent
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

## About the demo agent provider

In a real deployment the agent provider is a separate service. The agent enrolls with it, and the resource discovers its keys over HTTPS at `{iss}/.well-known/aauth-agent.json`.

This example collapses that into [`demo-ap.ts`](./demo-ap.ts) so it runs with no external dependencies: the resource serves the AP's metadata from memory through a `fetch` passed to `JwksKeyResolver`, and the agent mints its own token with the AP's private key.

Two things about that shortcut are worth knowing:

- **The key pair in `demo-ap.ts` is a published throwaway.** It is committed so the two processes agree without a key-exchange step. Never use it for anything.
- **AAuth server identifiers must be a bare `https` origin** — no port, no path, no trailing slash. `http://localhost:3000` cannot be one, which is why the AP is `https://ap.example` and is served in-process rather than over the wire.

A production resource drops the `fetch` override entirely and lets the resolver make ordinary HTTPS requests. Supplying one remains the hook for enforcing an egress policy.

## Beyond agent identity

This example uses `accept: ['agent-token']`. The same scheme handles the other access modes by widening it:

| `accept` | Mode | The resource learns |
|---|---|---|
| `agent-token` | Agent identity | which agent |
| `person-token` | Person identity | which person, as asserted by their person server |
| `auth-token` | PS / federated authorization | person plus consented scope |

Person and auth tokens are audience-bound, so `resource` must be this resource's real identifier — with those modes a mismatched `aud` is rejected, which is the most common cause of otherwise-valid tokens failing.

Minting resource tokens and hosting an `authorization_endpoint` (needed to *drive* three- and four-party mode rather than only enforce it) are not yet implemented.
