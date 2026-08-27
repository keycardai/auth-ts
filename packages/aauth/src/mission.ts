/**
 * The `AAuth-Mission` request header — **`draft-10` only**.
 *
 * In `-10` an agent operating under a mission announces it on the
 * request, and a mission-aware resource copies the reference into the
 * resource token it issues. The editor's draft removed the header
 * entirely: the mission travels in the person token's `mission_s256`
 * claim, so the resource learns it from a party that verified it rather
 * than from the agent's own say-so (difference 10).
 *
 * That is the substantive change, not the spelling. Under `-10` the
 * mission reference is **agent-asserted** — an agent can send any
 * `{approver, s256}` it likes, and a resource copying it into a
 * resource token is relaying an unverified claim. Under the editor's
 * draft it is **PS-asserted**, and `presented_jti` lets the person
 * server detect a resource token whose mission does not match the
 * person token it was derived from. Nothing in `-10` makes mission
 * stripping or mission *forging* detectable the same way.
 *
 * ```http
 * AAuth-Mission: approver="https://ps.example";
 *     s256="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
 * ```
 *
 * The header carries a *reference*, not the mission body. A resource
 * MUST NOT dereference it to fetch the mission blob.
 */

import { bareItemToString, parseDictionary } from "@hellocoop/httpsig/structured-fields";
import type { Item } from "@hellocoop/httpsig/structured-fields";

/**
 * A mission reference: who approved it, and the hash of what they
 * approved.
 */
export type MissionReference = {
  /** HTTPS URL of the entity that approved the mission. */
  approver: string;
  /** Base64url SHA-256 of the approved mission JSON. */
  s256: string;
};

/**
 * Parse an `AAuth-Mission` header value.
 *
 * Returns `undefined` when absent, unparseable, or missing either
 * member — a partial reference identifies nothing, and a resource that
 * does not support missions ignores the header regardless.
 *
 * ## Two accepted forms
 *
 * `-10` registers the field as a Dictionary, which makes the canonical
 * form `approver="…", s256="…"` — members separated by a comma. But
 * every example in the draft separates them with a semicolon:
 *
 * ```http
 * AAuth-Mission: approver="https://ps.example"; s256="dBj…"
 * ```
 *
 * Under RFC 8941 a semicolon introduces a *parameter*, so that parses
 * as a single member `approver` carrying a parameter named `s256` —
 * a different structure from the registration, not a formatting
 * variant. Since implementations will copy the examples, both are
 * accepted here: `s256` is read from a sibling member if present, and
 * from a parameter on `approver` otherwise.
 *
 * (This looks like an editorial defect in `-10` worth reporting rather
 * than a deliberate design; the registration and the examples cannot
 * both be right.)
 */
export function parseMission(header: string | null | undefined): MissionReference | undefined {
  if (!header) return undefined;

  let dictionary: ReturnType<typeof parseDictionary>;
  try {
    dictionary = parseDictionary(header);
  } catch {
    return undefined;
  }

  const approverMember = dictionary.get("approver");
  if (approverMember === undefined) return undefined;
  const [approverBare, approverParams] = approverMember as Item;
  if (Array.isArray(approverBare)) return undefined;

  let approver: string;
  try {
    approver = bareItemToString(approverBare);
  } catch {
    return undefined;
  }

  // Registered form first, example form second.
  let s256: string | undefined;
  const s256Member = dictionary.get("s256");
  if (s256Member !== undefined) {
    const [bare] = s256Member as Item;
    if (!Array.isArray(bare)) {
      try {
        s256 = bareItemToString(bare);
      } catch {
        s256 = undefined;
      }
    }
  }
  if (s256 === undefined) {
    const param = approverParams.get("s256");
    if (param !== undefined) {
      try {
        s256 = bareItemToString(param);
      } catch {
        s256 = undefined;
      }
    }
  }

  if (!approver || !s256) return undefined;
  if (!approver.startsWith("https://")) return undefined;
  return { approver, s256 };
}
