/**
 * AAuth identifier validation.
 *
 * AAuth has two identifier namespaces, and both are compared by exact
 * string equality rather than by URL or address normalization. That is
 * deliberate: every one of these values ends up in a JWT claim that
 * decides which key verifies a token, and normalization is where
 * impersonation lives. `https://Agent.Example` and
 * `https://agent.example` differ, and a verifier that folds them has
 * already lost — so this module rejects the non-canonical form instead
 * of repairing it.
 *
 * - **Server identifiers** (§Server Identifiers) name agent providers,
 *   resources, person servers, and access servers. They appear as `iss`
 *   and `aud`, and as the base of the `{iss}/.well-known/{dwk}`
 *   discovery URL.
 * - **Agent identifiers** (§Agent Identifiers) name agents, in the
 *   `aauth:local@domain` form, and appear as the `sub` of an agent
 *   token.
 */

/**
 * Tests whether `value` is a well-formed AAuth server identifier.
 *
 * Per §Server Identifiers, a server identifier:
 * - MUST use the `https` scheme
 * - MUST contain only scheme and host — no port, path, query, or fragment
 * - MUST NOT include a trailing slash
 * - MUST be lowercase
 * - MUST use the ASCII-Compatible Encoding (A-label) form for
 *   internationalized domain names
 *
 * The implementation works on the raw string rather than parsing with
 * `URL` first. `new URL()` normalizes exactly the things this check
 * exists to catch — it lowercases the host, appends the trailing slash
 * that the spec forbids, and strips a default `:443` port — so parsing
 * first would make several of these rules unenforceable.
 *
 * The A-label rule is enforced by the ASCII-only host pattern: a
 * U-label (`https://日本.example`) carries non-ASCII characters and
 * fails, while its A-label form (`https://xn--wgv71a.example`) is
 * ordinary ASCII and passes.
 */
export function isServerIdentifier(value: string): boolean {
  return SERVER_IDENTIFIER_PATTERN.test(value);
}

/**
 * `https://` followed by a dot-separated ASCII host, anchored at both
 * ends so nothing may follow the host — no port, path, query, fragment,
 * or trailing slash. Lowercase-only in the character class, so an
 * uppercase host fails rather than being folded.
 *
 * Labels may contain hyphens internally but not at either edge
 * (RFC 5890's LDH-label rule), which is what the
 * `[a-z0-9](?:[a-z0-9-]*[a-z0-9])?` shape encodes. At least two labels
 * are required: a bare `https://localhost` is not a domain name, and
 * the spec's examples are all multi-label.
 */
const SERVER_IDENTIFIER_PATTERN =
  /^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;

/**
 * Tests whether `value` is a well-formed AAuth agent identifier.
 *
 * Per §Agent Identifiers, an agent identifier is a URI in the `aauth`
 * scheme of the form `aauth:local@domain`, where:
 * - `local` consists of ASCII letters (either case — identifiers are
 *   case-sensitive and MUST NOT be case-folded, so `aauth:Agent@x` and
 *   `aauth:agent@x` are different agents, both well-formed), digits,
 *   `-`, `_`, `+`, and `.`
 * - `local` MUST NOT be empty and MUST NOT exceed 255 characters
 * - `domain` is a valid domain name meeting the server identifier
 *   requirements, without the scheme
 *
 * `+` is reserved as the sub-agent delimiter. This function accepts it
 * anywhere in `local` — distinguishing a top-level agent from a
 * sub-agent is {@link isSubAgentIdentifier}'s job, and the spec is
 * explicit that the authoritative sub-agent marker is the
 * `parent_agent` claim, not the shape of the name. Parties MUST NOT
 * parse `local` for protocol decisions.
 */
export function isAgentIdentifier(value: string): boolean {
  const match = AGENT_IDENTIFIER_PATTERN.exec(value);
  if (!match) return false;
  // The `local` length cap is checked here rather than as a bounded
  // repetition in the pattern, so that an over-long local part is
  // rejected for the reason it actually failed.
  return (match[1] ?? "").length <= MAX_LOCAL_LENGTH;
}

const MAX_LOCAL_LENGTH = 255;

/**
 * `aauth:` then a non-empty `local` from the permitted character set,
 * `@`, then a domain matching the host production used for server
 * identifiers. The `local` part is captured so its length can be
 * checked separately.
 */
const AGENT_IDENTIFIER_PATTERN =
  /^aauth:([A-Za-z0-9\-_+.]+)@([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)$/;

/**
 * Tests whether `value` names a sub-agent by its shape — a valid agent
 * identifier whose `local` part contains the `+` delimiter, as in
 * `aauth:planner.7f3c+search1@vendor.example`.
 *
 * This is for logs and diagnostics only. §Agent Identifiers is explicit
 * that the naming convention exists for operational readability and
 * that the `parent_agent` claim is the authoritative marker — so do not
 * gate authorization on this.
 */
export function isSubAgentIdentifier(value: string): boolean {
  return isAgentIdentifier(value) && localPart(value).includes("+");
}

/**
 * Returns the `local` portion of an agent identifier — everything
 * between `aauth:` and the final `@`. Returns `""` for a string that is
 * not an agent identifier.
 *
 * Split on the LAST `@` because, while the permitted `local` character
 * set excludes `@`, this helper also runs on unvalidated input.
 */
function localPart(value: string): string {
  const at = value.lastIndexOf("@");
  if (at === -1 || !value.startsWith("aauth:")) return "";
  return value.slice("aauth:".length, at);
}
