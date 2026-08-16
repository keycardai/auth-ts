/**
 * The `AAuth-Requirement` response header (§Requirement Responses).
 *
 * This is how an AAuth server tells an agent what it needs in order to
 * proceed. It is a deliberate departure from `WWW-Authenticate`, and
 * the spec is explicit about it: *"AAuth never conveys its own
 * requirements via `WWW-Authenticate`."* The two are independent
 * header fields and a response MAY carry both — an AAuth-aware client
 * reads `AAuth-Requirement`, a legacy client reads `WWW-Authenticate`,
 * and a resource keeps its existing Bearer challenges fully available
 * alongside its AAuth ones.
 *
 * The field is an RFC 8941 Dictionary with one required member,
 * `requirement`, whose value is a Token. Requirement-specific data
 * rides as parameters on that member:
 *
 * ```http
 * AAuth-Requirement: requirement=auth-token; resource-token="eyJ..."
 * ```
 *
 * Both directions go through `@hellocoop/httpsig`'s structured-field
 * implementation rather than string concatenation. That is not
 * fastidiousness — a resource token is a JWT and an interaction `url`
 * is a URL, and either can contain characters that a naive `split(';')`
 * mis-parses. Getting the quoting right by hand is the classic way
 * this header breaks.
 */

import {
  parseDictionary,
  serializeDictionary,
  Token,
  bareItemToString,
} from "@hellocoop/httpsig/structured-fields";
import type { Dictionary, Item, Parameters } from "@hellocoop/httpsig/structured-fields";

/**
 * Requirement values defined by the specification.
 *
 * `requirement` is an extension point, so {@link AAuthRequirement}
 * accepts any token — but naming the defined set gives editor
 * completion on the values that exist today, and the status code each
 * belongs with:
 *
 * | Value | Status | Meaning |
 * |---|---|---|
 * | `agent-token` | 401 | An AAuth agent token is required for identity-only access |
 * | `person-token` | 401 | A person token is required to identify the person |
 * | `auth-token` | 401 | An auth token is required; the enclosed resource token obtains one |
 * | `interaction` | 202 | User action is required at an interaction endpoint |
 * | `approval` | 202 | Approval pending; poll for the result |
 * | `clarification` | 202 | A question has been posed to the recipient |
 * | `claims` | 202 | Identity claims are required |
 */
export type KnownRequirement =
  | "agent-token"
  | "person-token"
  | "auth-token"
  | "interaction"
  | "approval"
  | "clarification"
  | "claims";

/**
 * A parsed or to-be-serialized `AAuth-Requirement`.
 *
 * `requirement` is typed as the known set unioned with `string` so
 * that the defined values autocomplete while an unrecognized one from
 * a future extension still round-trips. Recipients MUST ignore
 * parameters they do not recognize, so `params` is left open rather
 * than modelled per requirement value.
 */
export type AAuthRequirement = {
  requirement: KnownRequirement | (string & {});
  params?: Record<string, string>;
};

/**
 * `requirement=agent-token` — the resource needs the agent's own
 * identity token and nothing more (§Agent Token Required).
 *
 * Carries no parameters: the agent already holds its agent token and
 * need only present it. This is narrower than an
 * `Accept-Signature-Scheme` challenge, which would name schemes and so
 * accept any key those schemes can convey; this says an AAuth agent
 * token in particular.
 */
export function agentTokenRequired(): AAuthRequirement {
  return { requirement: "agent-token" };
}

/**
 * `requirement=person-token` — the resource needs to know which person
 * the agent acts for before it will serve this request
 * (§Person Token Required).
 *
 * Carries no parameters. An agent with no person server cannot satisfy
 * this and surfaces it to its caller as an error.
 */
export function personTokenRequired(): AAuthRequirement {
  return { requirement: "person-token" };
}

/**
 * `requirement=auth-token` — the agent must obtain an auth token from
 * its person server (§Auth Token Required).
 *
 * The `resource-token` parameter is REQUIRED by the specification and
 * carries the resource token the agent presents to its PS. This
 * package does not mint resource tokens, so the caller supplies one;
 * the parameter is optional here only so that a resource which has not
 * yet adopted issuance can still name the requirement rather than
 * emitting a bare 401 that tells the agent nothing.
 */
export function authTokenRequired(resourceToken?: string): AAuthRequirement {
  return resourceToken === undefined
    ? { requirement: "auth-token" }
    : { requirement: "auth-token", params: { "resource-token": resourceToken } };
}

/**
 * `requirement=interaction` — a person must complete an action at
 * `url`, identifying their pending request with `code`
 * (§Interaction Required).
 *
 * Sent with `202 Accepted`, alongside `Location` (the URL the agent
 * polls) and `Retry-After`. The `code` is a correlation identifier the
 * user compares by eye, not an authorization credential.
 */
export function interactionRequired(url: string, code: string): AAuthRequirement {
  return { requirement: "interaction", params: { url, code } };
}

/**
 * Serialize an {@link AAuthRequirement} to its `AAuth-Requirement`
 * header value.
 *
 * The requirement value is emitted as a Token and the parameters as
 * quoted Strings, matching the specification's examples. The
 * distinction is load-bearing: `requirement=interaction` and
 * `requirement="interaction"` are different structured-field values.
 */
export function formatRequirement(requirement: AAuthRequirement): string {
  const params: Parameters = new Map();
  for (const [key, value] of Object.entries(requirement.params ?? {})) {
    params.set(key, value);
  }
  const item: Item = [new Token(requirement.requirement), params];
  const dictionary: Dictionary = new Map([["requirement", item]]);
  return serializeDictionary(dictionary);
}

/**
 * Parse an `AAuth-Requirement` header value.
 *
 * Returns `undefined` for a value that is absent, unparseable, or
 * missing the required `requirement` member — a malformed requirement
 * is not actionable, and a caller reading one should behave as though
 * none was sent rather than fail.
 *
 * Parameter values are read leniently via `bareItemToString`, which
 * accepts both a quoted String and a bare Token. Senders that omit the
 * quotes on a value the spec types as a String produce something a
 * human reads identically and that parses unambiguously.
 */
export function parseRequirement(header: string | null | undefined): AAuthRequirement | undefined {
  if (!header) return undefined;

  let dictionary: Dictionary;
  try {
    dictionary = parseDictionary(header);
  } catch {
    return undefined;
  }

  const member = dictionary.get("requirement");
  if (member === undefined) return undefined;
  // An Inner List cannot be a requirement value — the member is
  // specified as a Token. `isInnerList` would work; checking for the
  // array-of-Items shape directly keeps the import surface smaller.
  const [bare, parameters] = member as Item;
  if (Array.isArray(bare)) return undefined;

  let value: string;
  try {
    value = bareItemToString(bare);
  } catch {
    return undefined;
  }

  const params: Record<string, string> = {};
  for (const [key, raw] of parameters) {
    try {
      params[key] = bareItemToString(raw);
    } catch {
      // Ignore a parameter whose value is not text. Recipients MUST
      // ignore what they do not recognize, and a requirement is still
      // actionable without an uninterpretable extra.
    }
  }

  return Object.keys(params).length > 0 ? { requirement: value, params } : { requirement: value };
}
