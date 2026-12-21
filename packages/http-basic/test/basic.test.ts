import {
  AuthError,
  BadRequestError,
  ForbiddenError,
  UnauthorizedError,
} from "@keycardai/auth-core";
import { describe, expect, it, vi } from "vitest";
import { basic } from "../src/basic.js";

type User = { id: string; name: string };
const alice: User = { id: "a1", name: "Alice" };

function basicReq(headerValue?: string): Request {
  const headers: Record<string, string> = {};
  if (headerValue !== undefined) headers.authorization = headerValue;
  return new Request("https://example.test/resource", { headers });
}

function encode(userPass: string): string {
  const bytes = new TextEncoder().encode(userPass);
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

async function catchThrown<T>(promise: Promise<T>): Promise<unknown> {
  try {
    await promise;
    throw new Error("expected promise to throw");
  } catch (err) {
    return err;
  }
}

describe("basic — request parsing", () => {
  it("returns undefined (fast path) when Authorization header is missing", async () => {
    const scheme = basic<User>({
      realm: "api",
      verify: async () => ({ subject: alice }),
    });
    const result = await scheme.authenticate(basicReq());
    expect(result).toBeUndefined();
  });

  it("returns undefined when Authorization uses a different scheme", async () => {
    const scheme = basic<User>({ verify: async () => ({ subject: alice }) });
    const result = await scheme.authenticate(basicReq("Bearer token"));
    expect(result).toBeUndefined();
  });

  it("rejects a header-unsafe realm at construction", () => {
    // A newline or non-Latin-1 realm would make every challenge
    // Response throw at request time — each 401 a 500. Fail at startup,
    // where the misconfiguration is.
    const verify = async () => ({ subject: alice });
    expect(() => basic<User>({ realm: "line\nbreak", verify })).toThrow(TypeError);
    expect(() => basic<User>({ realm: "管理", verify })).toThrow(TypeError);
    // Latin-1 beyond ASCII is fine — the quoted-string grammar covers it.
    expect(() => basic<User>({ realm: "café", verify })).not.toThrow();
  });

  it("throws BadRequestError when encoded payload is empty", async () => {
    const scheme = basic<User>({ verify: async () => ({ subject: alice }) });
    const err = await catchThrown(scheme.authenticate(basicReq("Basic ")));
    expect(err).toBeInstanceOf(BadRequestError);
    expect((err as BadRequestError).message).toBe("Missing credentials");
  });

  it("throws BadRequestError when payload is not valid base64", async () => {
    const scheme = basic<User>({ verify: async () => ({ subject: alice }) });
    const err = await catchThrown(scheme.authenticate(basicReq("Basic !!!not-base64!!!")));
    expect(err).toBeInstanceOf(BadRequestError);
  });

  it("throws BadRequestError when decoded payload has no colon", async () => {
    // Per RFC 7617 the credentials are base64(user-id ":" password);
    // a payload without the mandatory separator is a malformed
    // request, not rejected credentials.
    const scheme = basic<User>({ verify: async () => ({ subject: alice }) });
    const err = await catchThrown(scheme.authenticate(basicReq(`Basic ${encode("nocolon")}`)));
    expect(err).toBeInstanceOf(BadRequestError);
  });
});

describe("basic — verify integration", () => {
  it("invokes verify with username and password", async () => {
    const verify = vi.fn(async () => ({ subject: alice }));
    const scheme = basic<User>({ verify });
    const request = basicReq(`Basic ${encode("alice:hunter2")}`);
    await scheme.authenticate(request);
    expect(verify).toHaveBeenCalledWith("alice", "hunter2");
  });

  it("splits on the first colon so password may contain colons", async () => {
    const verify = vi.fn(async () => ({ subject: alice }));
    const scheme = basic<User>({ verify });
    await scheme.authenticate(basicReq(`Basic ${encode("alice:a:b:c")}`));
    expect(verify).toHaveBeenCalledWith("alice", "a:b:c");
  });

  it("decodes UTF-8 credentials when charset opts in", async () => {
    const verify = vi.fn(async () => ({ subject: alice }));
    const scheme = basic<User>({ charset: "UTF-8", verify });
    await scheme.authenticate(basicReq(`Basic ${encode("ålice:pässwörd")}`));
    expect(verify).toHaveBeenCalledWith("ålice", "pässwörd");
  });

  it("decodes as Latin-1 by default", async () => {
    // The historical default; RFC 7617 leaves the encoding unspecified
    // absent charset, and the server answers on the wire rather than
    // by sniffing. A lone 0xE4 is a credential, not a malformed
    // request — verify decides whether it matches.
    const verify = vi.fn(async () => ({ subject: alice }));
    const scheme = basic<User>({ verify });
    await scheme.authenticate(basicReq(`Basic ${btoa("alice:p\xe4ss")}`));
    expect(verify).toHaveBeenCalledWith("alice", "päss");
  });

  it("reads UTF-8 bytes as Latin-1 when charset is not declared", async () => {
    // Pins the contract's sharp edge: a browser sending UTF-8 against
    // an undeclared charset yields the Latin-1 reading (mojibake) into
    // verify — the deployment's cue to set charset, which also fixes
    // its advertisement.
    const verify = vi.fn(async () => ({ subject: alice }));
    const scheme = basic<User>({ verify });
    await scheme.authenticate(basicReq(`Basic ${encode("alice:päss")}`));
    expect(verify).toHaveBeenCalledWith("alice", "pÃ¤ss");
  });

  it("falls back to Latin-1 for non-UTF-8 bytes under a declared charset", async () => {
    // Even an advertised charset cannot make a client comply; the
    // bytes are still a credential for verify to reject.
    const verify = vi.fn(async () => ({ subject: alice }));
    const scheme = basic<User>({ charset: "UTF-8", verify });
    await scheme.authenticate(basicReq(`Basic ${btoa("alice:p\xe4ss")}`));
    expect(verify).toHaveBeenCalledWith("alice", "päss");
  });

  it("succeeds when verify accepts the credential", async () => {
    const scheme = basic<User>({ verify: async () => ({ subject: alice }) });
    const result = await scheme.authenticate(basicReq(`Basic ${encode("alice:pw")}`));
    expect(result).toEqual({ subject: alice });
  });

  it("succeeds with context when verify returns the rich shape", async () => {
    type Meta = { roles: string[] };
    const scheme = basic<User, Meta>({
      verify: async () => ({
        subject: alice,
        context: { roles: ["admin"] },
      }),
    });
    const result = await scheme.authenticate(basicReq(`Basic ${encode("alice:pw")}`));
    expect(result).toEqual({
      subject: alice,
      context: { roles: ["admin"] },
    });
  });

  it("throws UnauthorizedError when verify returns null", async () => {
    const scheme = basic<User>({
      realm: "api",
      verify: async () => null,
    });
    const err = await catchThrown(scheme.authenticate(basicReq(`Basic ${encode("alice:wrong")}`)));
    expect(err).toBeInstanceOf(UnauthorizedError);
  });

  it("throws UnauthorizedError when verify returns undefined", async () => {
    const scheme = basic<User>({
      realm: "api",
      verify: async () => undefined,
    });
    const err = await catchThrown(scheme.authenticate(basicReq(`Basic ${encode("alice:pw")}`)));
    expect(err).toBeInstanceOf(UnauthorizedError);
  });
});

describe("basic — verify throws", () => {
  it("lets unexpected thrown errors propagate to the middleware", async () => {
    const scheme = basic<User>({
      verify: async () => {
        throw new Error("db down");
      },
    });
    await expect(scheme.authenticate(basicReq(`Basic ${encode("alice:pw")}`))).rejects.toThrow(
      "db down",
    );
  });
});

function wwwAuth(response: Response | undefined): string | null {
  return response?.headers.get("WWW-Authenticate") ?? null;
}

describe("basic — challenge", () => {
  it("emits the default Basic challenge for 401", () => {
    const scheme = basic<User>({ realm: "admin", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(new UnauthorizedError());
    expect(response?.status).toBe(401);
    expect(wwwAuth(response)).toBe('Basic realm="admin"');
  });

  it("emits the same challenge regardless of code (RFC 7617 has no error codes)", () => {
    const scheme = basic<User>({ realm: "admin", verify: async () => ({ subject: alice }) });
    const a = wwwAuth(
      scheme.challenge!(new UnauthorizedError(undefined, { code: "invalid-credentials" })),
    );
    const b = wwwAuth(
      scheme.challenge!(new UnauthorizedError(undefined, { code: "no-credentials" })),
    );
    const c = wwwAuth(scheme.challenge!(new UnauthorizedError()));
    expect(a).toBe(b);
    expect(a).toBe(c);
  });

  it("includes charset when configured", () => {
    const scheme = basic<User>({
      realm: "api",
      charset: "UTF-8",
      verify: async () => ({ subject: alice }),
    });
    const response = scheme.challenge!(new UnauthorizedError());
    expect(wwwAuth(response)).toBe('Basic realm="api", charset="UTF-8"');
  });

  it("emits a bare Basic challenge (no params) when realm is not configured", () => {
    const scheme = basic<User>({ verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(new UnauthorizedError());
    expect(wwwAuth(response)).toBe("Basic");
  });

  it("escapes quotes and backslashes in the realm per quoted-string", () => {
    // Basic owns its own wire syntax; RFC 7235's quoted-string rules
    // are the one subtlety, exercised here since no shared serializer
    // backs them anymore.
    const scheme = basic<User>({
      realm: 'say "hi" \\ bye',
      verify: async () => ({ subject: alice }),
    });
    const response = scheme.challenge!(new UnauthorizedError());
    expect(wwwAuth(response)).toBe('Basic realm="say \\"hi\\" \\\\ bye"');
  });

  it("returns undefined for 403 (no Basic-specific challenge on forbidden)", () => {
    const scheme = basic<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(new ForbiddenError());
    expect(response).toBeUndefined();
  });

  it("returns undefined for other statuses", () => {
    const scheme = basic<User>({ realm: "api", verify: async () => ({ subject: alice }) });
    const response = scheme.challenge!(new AuthError(undefined, { status: 402 }));
    expect(response).toBeUndefined();
  });
});
