# AAuth draft compatibility

What changed between `draft-hardt-oauth-aauth-protocol-10` (published 6 August 2026) and the editor's draft that followed, as encountered while implementing a resource that speaks both.

This is a record kept for two purposes: to keep the implementation's `draft` branches auditable as further revisions land, and to collect feedback for the specification author. Observations aimed at the latter are marked **Feedback**.

Sources: [`draft-10`](https://datatracker.ietf.org/doc/html/draft-hardt-oauth-aauth-protocol-10) · [editor's draft](https://github.com/dickhardt/AAuth/blob/main/draft-hardt-oauth-aauth-protocol.md)

## The pivot

One decision drives most of the divergence: **who asserts the person**.

In `-10` the resource learns the person's server from the `ps` claim in the _agent token_ — the agent's own assertion about its configuration — and names the _agent_ in the tokens it issues. In the editor's draft the resource learns it from the `iss` of a _person token_ it has verified, and names no agent anywhere.

The editor's draft states the motive plainly:

> Presenting an agent token discloses the agent provider's domain and an agent identifier that is the same at every resource the agent visits — and because each agent belongs to exactly one person, that identifier is a globally correlatable pseudonym for the person.

The reasoning holds. What it costs is a mandatory extra round trip on every first contact, and a new retention obligation on person servers, both of which are discussed below.

## Difference registry

| #   | Area                                      | `-10`                          | editor                                 |
| --- | ----------------------------------------- | ------------------------------ | -------------------------------------- |
| 1   | Person token (`aa-person+jwt`)            | does not exist                 | introduced                             |
| 2   | `requirement=person-token`                | does not exist                 | defined                                |
| 3   | Precondition for issuing a resource token | none                           | a person token MUST have been verified |
| 4   | Resource token audience derives from      | `ps` claim of the agent token  | `iss` of the verified person token     |
| 5   | Resource token identifies the caller by   | `agent` identifier             | `agent_jkt` only                       |
| 6   | Resource token names the person by        | nothing                        | `ps` + `sub` + `presented_jti`         |
| 7   | Auth token `ps`                           | absent                         | REQUIRED                               |
| 8   | Auth token `sub`                          | conditional — `sub` or `scope` | REQUIRED                               |
| 9   | Auth token `agent` / `act`                | present                        | removed from every token               |
| 10  | Mission conveyance                        | `AAuth-Mission` request header | `mission_s256` in the person token     |
| 11  | Mission shape in a resource token         | `{ approver, s256 }` object    | `mission_s256` string                  |
| 12  | Resource token `tenant`                   | absent                         | copied from the person token           |
| 13  | Access modes                              | four                           | five — person identity added           |

Agent tokens are **identical** across both drafts, so identity-based access needs no branching at all. That is worth noting: the incompatibility is entirely in the authorization path.

## Where the challenge ladder diverges

```
draft-10                          editor's draft
--------                          --------------
agent token                       agent token
  → 401 auth-token                  → 401 person-token
    + resource-token                person token
auth token                          → 401 auth-token + resource-token
  → 200                           auth token
                                    → 200
```

## Implementation notes

### Differences 7 and 8 fail silently

These are the ones that cost debugging time. An editor-draft verifier rejects _every_ `-10` auth token on claim shape alone, before any flow logic runs — `ps` is absent and `sub` may be. The rejection surfaces as "missing required claim", which reads as a malformed token rather than a version mismatch.

A deployment hitting this sees a plausible, wrong explanation first. There is no signal on the wire that says "different revision".

**Feedback.** Consider whether tokens should carry a version discriminator, or whether server metadata should advertise the revision(s) a party implements. `accept_signature_algs` already establishes the precedent that a server declares what it accepts before first contact; a `drafts_supported` or equivalent would let a client detect a mismatch in one round trip rather than by decoding a rejection. This matters more than usual for a protocol explicitly designed for incremental, uncoordinated adoption — the adoption story assumes parties at different _feature_ levels interoperate, but says nothing about parties at different _revision_ levels, which currently do not.

### Difference 8 leaks into application types

Making `sub` conditional means `AuthTokenClaims.sub` is `string | undefined` for any implementation supporting both. That propagates: `personIdentity()` returns `undefined` for a scope-only token, and every caller must decide what an authorization that names nobody means for its records.

That is arguably correct — `-10` genuinely permits authorizing an action without identifying a person — but it is a real ergonomic cost that the editor's draft removes by making `sub` unconditional.

**Feedback.** The editor's draft is better here and the change is worth keeping.

### Difference 3 adds a mandatory round trip

Under `-10` a first call to an unknown resource costs: request → `401 auth-token` → PS token endpoint → retry. Under the editor's draft: request → `401 person-token` → PS person token endpoint → retry → `401 auth-token` → PS token endpoint → retry.

Two extra network legs on every first contact with every resource, and the person token is cacheable only per `(resource, mission)` pair.

**Feedback.** Worth stating explicitly in the specification that this is the expected cost, and worth considering whether a resource's metadata could let an agent skip the speculative first call — `access_mode: 'auth-token'` already tells the agent an auth token is needed, but the agent still cannot know it needs a person token _first_ without either reading that mode or being challenged. Making the person-token step derivable from published metadata would recover one leg.

### Difference 10 changes the mission's trust basis, not just its spelling

This is under-discussed relative to its importance. Under `-10` the mission reference is **agent-asserted**: the agent sends `AAuth-Mission` and the resource copies it into the resource token. An agent can send any `{approver, s256}` it likes. Under the editor's draft it is **PS-asserted**, arriving in a verified person token, and `presented_jti` lets the person server detect a resource token whose mission does not match the person token it derived from.

So `-10` has no mechanism making mission forging or stripping detectable. The editor's draft does, and names it.

**Feedback.** If any part of the editor's draft is worth defending against revision, this is it — more so than the correlation argument, which is about privacy, whereas this is about integrity of the governance layer that missions exist to provide.

### `-10` §8.7: the `AAuth-Mission` examples contradict the registration

`AAuth-Mission` is registered as a Dictionary (§13.1), which makes the canonical form comma-separated:

```http
AAuth-Mission: approver="https://ps.example", s256="dBjftJeZ4CVP..."
```

Every example in the draft uses a semicolon:

```http
AAuth-Mission: approver="https://ps.example"; s256="dBjftJeZ4CVP..."
```

Under RFC 8941 a semicolon introduces a _parameter_, so the example parses as one member `approver` carrying a parameter named `s256` — a different structure, not a formatting variant. A strict Dictionary parser reading the example finds no `s256` member.

**Feedback.** Editorial defect. The examples and the registration cannot both be right, and implementations will copy the examples. This implementation accepts both forms and treats the parameter as a fallback.

### Difference 4 has no local default in `-10`

Under the editor's draft the resource token's audience defaults sensibly: the issuer of the person token just verified. Under `-10` it must come from the agent token's `ps` claim or the resource's own access server — and if the agent declares no `ps` and the resource has no AS, there is nothing to address the token to. `-10` does not say what a resource should do at that point; the flow simply has no continuation, and resource-managed authorization is the only remaining path.

**Feedback.** Worth an explicit statement of the fallback in whichever revision retains agent-asserted audiences.

## How this implementation handles it

`draft: '10' | 'editor'` on `VerifyTokenOptions`, `IssueResourceTokenOptions`, and the `aauth()` scheme. Default `'editor'`.

Strict per draft rather than permissive-union, deliberately. Accepting `ps`/`sub` when present and tolerating absence would remove a configuration knob, but it silently widens what is accepted under the editor's draft, and a missing `sub` would surface far from its cause.

Every verified credential carries `credential.draft`, so application code branches on the revision rather than inferring it from which claims happen to be present.

The registry above is mirrored in `src/draft.ts` and cross-referenced by number from the code implementing each branch. `test/draft-10.test.ts` pins each difference with the number it corresponds to.
