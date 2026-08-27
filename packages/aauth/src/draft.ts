/**
 * Which revision of the AAuth Internet-Draft a party speaks.
 *
 * AAuth is unratified and moving. Between the published
 * `draft-hardt-oauth-aauth-protocol-10` (6 August 2026) and the
 * editor's draft that followed, the protocol changed in ways that are
 * not backward compatible on the wire — not merely additive. A resource
 * built for one rejects tokens issued for the other, so the revision is
 * a runtime concern rather than a versioning footnote, and this package
 * treats it as one.
 *
 * Every verified credential carries the draft it was verified under, so
 * application code can branch on it rather than infer from claim
 * presence. Every divergence this package implements is enumerated
 * below and cross-referenced from the code that acts on it, so the set
 * stays auditable as further revisions land.
 *
 * ## The pivot
 *
 * One decision drives most of the difference: **who asserts the person**.
 *
 * In `-10`, the resource learns the person's server from the `ps` claim
 * in the *agent token* — the agent's own assertion about its
 * configuration — and names the *agent* in the tokens it issues. In the
 * editor's draft, the resource learns it from the `iss` of a *person
 * token* it has verified, and names no agent anywhere.
 *
 * The editor's draft states the motive: an agent identifier is the same
 * at every resource an agent visits, and since each agent belongs to
 * exactly one person, that identifier is a globally correlatable
 * pseudonym for the person. Replacing it with a per-resource directed
 * `sub` removes the correlation handle. The cost is a mandatory extra
 * round trip — the agent must fetch a person token before a resource
 * will issue it anything.
 *
 * ## Enumerated differences
 *
 * | # | Area | `-10` | editor |
 * |---|---|---|---|
 * | 1 | Person token (`aa-person+jwt`) | does not exist | introduced |
 * | 2 | `requirement=person-token` | does not exist | defined |
 * | 3 | Precondition for issuing a resource token | none | a person token MUST have been verified |
 * | 4 | Resource token audience derives from | `ps` claim of the agent token | `iss` of the verified person token |
 * | 5 | Resource token identifies the caller by | `agent` (agent identifier) | `agent_jkt` only |
 * | 6 | Resource token names the person by | nothing | `ps` + `sub` + `presented_jti` |
 * | 7 | Auth token `ps` | absent | REQUIRED |
 * | 8 | Auth token `sub` | conditional — `sub` or `scope`, at least one | REQUIRED |
 * | 9 | Auth token `agent` / `act` | present, `act` carries a delegation chain | removed from every token |
 * | 10 | Mission conveyance | `AAuth-Mission` request header | `mission_s256` claim in the person token |
 * | 11 | Mission shape in a resource token | `mission: { approver, s256 }` object | `mission_s256` string |
 * | 12 | Resource token `tenant` | not carried | copied from the person token |
 * | 13 | Access modes | four | five — person identity added |
 *
 * Differences 7 and 8 are the ones that bite silently: an editor-draft
 * verifier rejects every `-10` auth token on claim shape alone, before
 * any flow logic runs, and the failure looks like a malformed token
 * rather than a version mismatch.
 */

/**
 * A supported AAuth draft revision.
 *
 * - `'10'` — `draft-hardt-oauth-aauth-protocol-10`, the latest
 *   published revision. What already-shipped implementations target.
 * - `'editor'` — the editor's draft that followed it, which introduced
 *   the person token.
 */
export type AAuthDraft = "10" | "editor";

/**
 * The default when a caller does not say.
 *
 * `'editor'`, on the reasoning that it is where the specification is
 * heading and where this package's own behaviour was first defined —
 * so an unqualified call keeps doing what it did. Interoperating with a
 * deployment built against the published draft is an explicit `'10'`.
 */
export const DEFAULT_DRAFT: AAuthDraft = "editor";

/**
 * Whether `draft` requires a verified person token before a resource
 * may issue a resource token (difference 3).
 *
 * Under `-10` a resource token is issued straight off an agent token,
 * so the whole person-token leg of the exchange is absent. Under the
 * editor's draft the same request must be answered with
 * `requirement=person-token` first.
 */
export function requiresPersonToken(draft: AAuthDraft): boolean {
  return draft === "editor";
}

/**
 * Whether `draft` places the agent's identifier in the tokens a
 * resource issues and receives (differences 5 and 9).
 *
 * `-10` names the agent in both the resource token (`agent`) and the
 * auth token (`agent`, plus `act` for delegation). The editor's draft
 * removed it from every token a resource reads, leaving `agent_jkt` and
 * `cnf` as the only binding to a key.
 */
export function namesAgentInTokens(draft: AAuthDraft): boolean {
  return draft === "10";
}
