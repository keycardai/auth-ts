import {
  AuthError,
  BadRequestError,
  ForbiddenError,
  UnauthorizedError,
} from "@keycardai/auth-core";
import { describe, expect, it, vi } from "vitest";
import { bearer } from "../src/bearer.js";

type User = { id: string; name: string };
const alice: User = { id: "248289761001", name: "Jane Doe" };

function bearerReq(headerValue?: string): Request {
  const headers: Record<string, string> = {};
  if (headerValue !== undefined) headers.authorization = headerValue;
  return new Request("https://example.test/resource", { headers });
}

async function catchThrown<T>(promise: Promise<T>): Promise<unknown> {
  try {
    await promise;
    throw new Error("expected promise to throw");
  } catch (err) {
    return err;
  }
}

describe("bearer — request parsing", () => {
  it("returns undefined (fast path) when Authorization header is missing", async () => {
    const scheme = bearer<User>({
      realm: "example",
      verify: async () => ({ subject: alice }),
    });
    const result = await scheme.authenticate(bearerReq());
    expect(result).toBeUndefined();
  });

  it("returns undefined when Authorization uses a different scheme", async () => {
    const scheme = bearer<User>({
      realm: "example",
      verify: async () => ({ subject: alice }),
    });
    const result = await scheme.authenticate(bearerReq("Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ=="));
    expect(result).toBeUndefined();
  });

  it("rejects a header-unsafe realm at construction", () => {
    // A newline or non-Latin-1 realm would make every challenge
    // Response throw at request time — each 401 a 500. Fail at startup,
    // where the misconfiguration is.
    const verify = async () => ({ subject: alice });
    expect(() => bearer<User>({ realm: "line\nbreak", verify })).toThrow(TypeError);
    expect(() => bearer<User>({ realm: "管理", verify })).toThrow(TypeError);
    expect(() => bearer<User>({ realm: "café", verify })).not.toThrow();
  });

  it("sanitizes dynamic params to valid field content", () => {
    // error_description carries a thrower's message; a newline in it
    // must not cost the client its challenge.
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new UnauthorizedError("token\nexpired", { code: "invalid_token" }),
    );
    expect(response?.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="api", error="invalid_token", error_description="tokenexpired"',
    );
  });

  it("narrows error and error_description to RFC 6750's character set", () => {
    // §3: %x20-21 / %x23-5B / %x5D-7E — no HTAB, no obs-text, and no
    // `"` or `\` even escaped, though all are valid field content.
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new UnauthorizedError('the "token"\tis \\ expiré', { code: 'invalid_"token"' }),
    );
    expect(response?.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="api", error="invalid_token", error_description="the tokenis  expir"',
    );
  });

  it("omits error and error_description that sanitize to nothing", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(new UnauthorizedError("令牌过期", { code: "\n" }));
    expect(response?.headers.get("WWW-Authenticate")).toBe('Bearer realm="api"');
  });

  it("narrows scope tokens to NQCHAR, splitting on whitespace", () => {
    // A JS thrower's "admin write" meant two tokens; `"` and `\` are
    // outside NQCHAR; a token left empty, or duplicated, by
    // sanitizing is dropped.
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new ForbiddenError(undefined, { scope: ["admin write", '"read"', "read", "\\", "café"] }),
    );
    expect(response?.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin write read caf"',
    );
  });

  it("throws 400 with code=invalid_request when token is empty", async () => {
    const scheme = bearer<User>({
      realm: "example",
      verify: async () => ({ subject: alice }),
    });
    const err = await catchThrown(scheme.authenticate(bearerReq("Bearer ")));
    expect(err).toBeInstanceOf(BadRequestError);
    expect((err as BadRequestError).status).toBe(400);
    expect((err as BadRequestError).code).toBe("invalid_request");
  });
});

describe("bearer — verify integration", () => {
  it("invokes verify with the token", async () => {
    const verify = vi.fn(async () => alice);
    const scheme = bearer<User>({ verify });
    const request = bearerReq("Bearer abc123");
    await scheme.authenticate(request);
    expect(verify).toHaveBeenCalledWith("abc123");
  });

  it("trims surrounding whitespace from the token before passing to verify", async () => {
    const verify = vi.fn(async () => alice);
    const scheme = bearer<User>({ verify });
    await scheme.authenticate(bearerReq("Bearer   xyz  "));
    expect(verify).toHaveBeenCalledWith("xyz");
  });

  it("succeeds when verify accepts the credential", async () => {
    const scheme = bearer<User>({ verify: async () => ({ subject: alice }) });
    const result = await scheme.authenticate(bearerReq("Bearer good"));
    expect(result).toEqual({ subject: alice });
  });

  it("succeeds with context when verify returns the rich shape", async () => {
    type Meta = { scope: string[] };
    const scheme = bearer<User, Meta>({
      verify: async () => ({
        subject: alice,
        context: { scope: ["read"] },
      }),
    });
    const result = await scheme.authenticate(bearerReq("Bearer good"));
    expect(result).toEqual({
      subject: alice,
      context: { scope: ["read"] },
    });
  });

  it("throws with code=invalid_token when verify returns null", async () => {
    const scheme = bearer<User>({
      realm: "api",
      verify: async () => null,
    });
    const err = await catchThrown(scheme.authenticate(bearerReq("Bearer bad")));
    expect(err).toBeInstanceOf(UnauthorizedError);
    expect((err as UnauthorizedError).code).toBe("invalid_token");
  });

  it("throws with code=invalid_token when verify returns undefined", async () => {
    const scheme = bearer<User>({
      realm: "api",
      verify: async () => undefined,
    });
    const err = await catchThrown(scheme.authenticate(bearerReq("Bearer bad")));
    expect(err).toBeInstanceOf(UnauthorizedError);
    expect((err as UnauthorizedError).code).toBe("invalid_token");
  });
});

describe("bearer — verify throws", () => {
  it("lets unexpected thrown errors propagate to the middleware", async () => {
    const scheme = bearer<User>({
      verify: async () => {
        throw new Error("db down");
      },
    });
    await expect(scheme.authenticate(bearerReq("Bearer x"))).rejects.toThrow("db down");
  });

  it("lets a user-thrown UnauthorizedError propagate to the middleware", async () => {
    const scheme = bearer<User>({
      verify: async () => {
        throw new UnauthorizedError("token expired");
      },
    });
    const err = await catchThrown(scheme.authenticate(bearerReq("Bearer x")));
    expect(err).toBeInstanceOf(UnauthorizedError);
    expect((err as UnauthorizedError).message).toBe("token expired");
  });
});

function wwwAuth(response: Response | undefined): string | null {
  return response?.headers.get("WWW-Authenticate") ?? null;
}

describe("bearer — challenge", () => {
  it("renders a scheme-neutral scope requirement as insufficient_scope", () => {
    // The throw site states the fact (`scope`); this scheme chooses
    // the RFC 6750 §3 rendering. A declared requirement is what
    // justifies the error param — contrast the bare-403 case.
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new ForbiddenError("insufficient scope: admin write", {
        scope: ["admin", "write"],
      }),
    );
    expect(response?.status).toBe(403);
    expect(wwwAuth(response)).toBe(
      'Bearer realm="api", error="insufficient_scope", ' +
        'error_description="insufficient scope: admin write", scope="admin write"',
    );
  });

  it("lets an explicit code win over the requirement inference", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new ForbiddenError(undefined, {
        code: "custom_refusal",
        scope: ["admin"],
      }),
    );
    expect(wwwAuth(response)).toBe('Bearer realm="api", error="custom_refusal", scope="admin"');
  });

  it("emits insufficient_scope with scope when caller sets both", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new ForbiddenError(undefined, {
        code: "insufficient_scope",
        scope: ["admin", "write"],
      }),
    );
    expect(response?.status).toBe(403);
    expect(wwwAuth(response)).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin write"',
    );
  });

  it("emits bare Bearer challenge for 403 with no code (no default)", () => {
    // 403 does NOT default to insufficient_scope — RFC 6750 §3 makes
    // the error param optional, and a Bearer 403 isn't always a scope
    // issue (IP/tenant restrictions, feature flags, etc.). Caller opts
    // in explicitly with `code: 'insufficient_scope'`.
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(new ForbiddenError());
    expect(response?.status).toBe(403);
    expect(wwwAuth(response)).toBe('Bearer realm="api"');
  });

  it("reads scope structurally — no AuthError class required", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const foreign = { status: 403, scope: ["admin"] } as unknown as ForbiddenError;
    const response = scheme.challenge!(foreign);
    expect(wwwAuth(response)).toBe('Bearer realm="api", error="insufficient_scope", scope="admin"');
  });

  it("ignores a malformed scope rather than rendering it", () => {
    // A foreign error whose `scope` is shaped differently is someone
    // else's field, not a requirement — no param, no inference.
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const foreign = { status: 403, scope: "admin write" } as unknown as ForbiddenError;
    const response = scheme.challenge!(foreign);
    expect(wwwAuth(response)).toBe('Bearer realm="api"');
  });

  it("omits scope param when scope is an empty array", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new ForbiddenError(undefined, {
        code: "insufficient_scope",
        scope: [],
      }),
    );
    expect(wwwAuth(response)).not.toContain("scope=");
  });

  it("omits realm param when realm is not configured", () => {
    const scheme = bearer<User>({ verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new ForbiddenError(undefined, {
        code: "insufficient_scope",
        scope: ["admin"],
      }),
    );
    expect(wwwAuth(response)).not.toContain("realm=");
  });

  it("emits bare Bearer challenge (no error param) for 401 with no code", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(new UnauthorizedError());
    expect(response?.status).toBe(401);
    expect(wwwAuth(response)).toBe('Bearer realm="api"');
  });

  it("emits invalid_token for 401 with a code", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(new UnauthorizedError(undefined, { code: "invalid_token" }));
    expect(response?.status).toBe(401);
    expect(wwwAuth(response)).toBe('Bearer realm="api", error="invalid_token"');
  });

  it("surfaces Error.message as error_description", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new UnauthorizedError("token expired", { code: "invalid_token" }),
    );
    expect(wwwAuth(response)).toBe(
      'Bearer realm="api", error="invalid_token", error_description="token expired"',
    );
  });

  it("passes through any RFC 6750 error code the caller sets", () => {
    // e.g. invalid_request would be legal in a 401 challenge though
    // Bearer's own throws reserve it for the 400 malformed-header case.
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new UnauthorizedError(undefined, { code: "invalid_request" }),
    );
    expect(response?.status).toBe(401);
    expect(wwwAuth(response)).toBe('Bearer realm="api", error="invalid_request"');
  });

  it("emits invalid_request challenge at 400 for a malformed header", () => {
    // RFC 6750 §3.1 — invalid_request renders at 400, and the
    // challenge still rides the response (§3 expects one on any
    // failed protected-resource request; RFC 9110 permits it).
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(
      new BadRequestError("Missing access token", { code: "invalid_request" }),
    );
    expect(response?.status).toBe(400);
    expect(wwwAuth(response)).toBe(
      'Bearer realm="api", error="invalid_request", error_description="Missing access token"',
    );
  });

  it("returns undefined for AuthError statuses it does not recognize", () => {
    const scheme = bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    // 402 (Payment Required) — not a Bearer challenge status
    const response = scheme.challenge!(new AuthError(undefined, { status: 402 }));
    expect(response).toBeUndefined();
  });
});

describe("bearer — mount scope advertisement", () => {
  const scheme = () => bearer<User>({ realm: "api", verify: async () => ({ subject: alice }) });

  it("names the mount's scope on an otherwise-bare challenge", () => {
    // RFC 6750 §3: the scope attribute tells the client what to ask
    // for. No error param — nothing was presented, nothing fell short.
    const response = scheme().challenge!(undefined, { scope: ["roll"] });
    expect(response?.status).toBe(401);
    expect(wwwAuth(response)).toBe('Bearer realm="api", scope="roll"');
  });

  it("rides alongside an error-coded 401", () => {
    const response = scheme().challenge!(
      new UnauthorizedError("token expired", { code: "invalid_token" }),
      { scope: ["roll"] },
    );
    expect(wwwAuth(response)).toBe(
      'Bearer realm="api", error="invalid_token", error_description="token expired", scope="roll"',
    );
  });

  it("emits the union of the error's scope and the mount's", () => {
    // The mount's tokens are necessary by definition — a client
    // retrying with only the ungranted tokens would bounce off the
    // mount's gate. The mount's lead as the stable prefix the bare
    // challenge already advertises; the ungranted tokens follow.
    const response = scheme().challenge!(
      new ForbiddenError(undefined, { scope: ["admin.write"] }),
      { scope: ["roll"] },
    );
    expect(wwwAuth(response)).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="roll admin.write"',
    );
  });

  it("dedupes scope tokens shared by the error and the mount", () => {
    const response = scheme().challenge!(
      new ForbiddenError(undefined, { scope: ["admin.write", "roll"] }),
      { scope: ["roll"] },
    );
    expect(wwwAuth(response)).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="roll admin.write"',
    );
  });

  it("does not infer insufficient_scope from the mount's scope alone", () => {
    // The mount's scope says what the route needs, not that this
    // request fell short of it — a custom 403 stays error-free.
    const response = scheme().challenge!(new ForbiddenError("not for you"), {
      scope: ["roll"],
    });
    expect(wwwAuth(response)).toBe(
      'Bearer realm="api", error_description="not for you", scope="roll"',
    );
  });
});
