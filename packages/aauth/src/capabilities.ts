/**
 * The `AAuth-Capabilities` request header (§AAuth-Capabilities Request
 * Header).
 *
 * Agents declare what protocol flows they can actually complete, so a
 * server can tailor its response instead of guessing. A resource that
 * sees `interaction` knows it may answer with a `202` pointing at a
 * consent page; one that does not see it knows that path is a dead end
 * and must take another — issuing a resource token for three-party
 * mode, or refusing.
 *
 * The field is an RFC 8941 List of Tokens:
 *
 * ```http
 * AAuth-Capabilities: interaction, clarification, payment
 * ```
 *
 * The absence rule is the one to get right. §AAuth-Capabilities: when
 * the header is absent, recipients MUST NOT assume any capabilities.
 * Absent means "assume nothing", not "assume the defaults" — so
 * {@link parseCapabilities} returns an empty set for a missing header,
 * and {@link hasCapability} answers `false` for everything.
 */

import { parseList, bareItemToString } from "@hellocoop/httpsig/structured-fields";

/**
 * Capability values defined by this specification.
 *
 * - `interaction` — the agent can get a user to a URL, either directly
 *   because a user is present, or via its person server's interaction
 *   endpoint.
 * - `clarification` — the agent can hold a back-and-forth clarification
 *   chat during consent.
 * - `payment` — the agent can handle `402` payment flows.
 */
export type KnownCapability = "interaction" | "clarification" | "payment";

/**
 * Parse an `AAuth-Capabilities` header value into a set of capability
 * tokens.
 *
 * Unrecognized values are preserved rather than dropped: recipients
 * MUST ignore what they do not recognize, and a future capability
 * should reach application code that may know about it even though
 * this package does not.
 *
 * A malformed header yields an empty set — the same answer as an
 * absent one. That is the conservative reading: a header we cannot
 * parse is not evidence the agent can do anything.
 *
 * Capability values currently carry no parameters. A future value may
 * define some; per the spec, parameters on a capability item are
 * ignored rather than causing the header to be rejected.
 */
export function parseCapabilities(header: string | null | undefined): Set<string> {
  const capabilities = new Set<string>();
  if (!header) return capabilities;

  let list: ReturnType<typeof parseList>;
  try {
    list = parseList(header);
  } catch {
    return capabilities;
  }

  for (const member of list) {
    const [bare] = member;
    // An Inner List is not a capability. The member is specified as a
    // Token, and an Inner List's first element is an array of Items.
    if (Array.isArray(bare)) continue;
    try {
      capabilities.add(bareItemToString(bare));
    } catch {
      // A non-textual value cannot name a capability. Skip it and keep
      // reading — one bad member must not discard the rest.
    }
  }

  return capabilities;
}

/**
 * Whether the agent declared `capability`.
 *
 * Answers `false` for a request that sent no `AAuth-Capabilities`
 * header at all, which is the required behaviour: no declaration means
 * no assumed capability, so a server must not send a flow the agent
 * never claimed it could finish.
 */
export function hasCapability(
  capabilities: ReadonlySet<string>,
  capability: KnownCapability | (string & {}),
): boolean {
  return capabilities.has(capability);
}
