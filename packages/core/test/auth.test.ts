import { describe, expect, it, vi } from "vitest";
import { createAuth } from "../src/auth.js";
import {
  ChallengeError,
  AuthError,
  BadRequestError,
  ForbiddenError,
  UnauthorizedError,
} from "../src/errors.js";
import type { Scheme, Authenticated } from "../src/scheme.js";

type User = { id: string; name: string };
const alice: User = { id: "a1", name: "Alice" };

// Core's own tests avoid depending on @keycardai/http-auth (that would
// make the runtime graph http-auth → auth *and* the test graph
// auth-tests → http-auth). We build the WWW-Authenticate challenges
// manually here — the values are trivial enough that we don't need
// the composer's quoting logic.
function authChallenge(wwwAuthenticate: string, init?: ResponseInit): Response {
  return new Response(null, {
    status: 401,
    ...init,
    headers: {
      ...init?.headers,
      "WWW-Authenticate": wwwAuthenticate,
    },
  });
}

function schemeThatSucceeds(subject: User = alice, context?: unknown): Scheme<User, unknown> {
  return {
    authenticate: async (): Promise<Authenticated<User, unknown>> =>
      context === undefined ? { subject } : { subject, context },
  };
}

function schemeThatFails(wwwAuthenticate: string): Scheme<User, unknown> {
  // Fast-path: return undefined (no credentials attempted) and let
  // challenge() supply the Response the test expects on the aggregate.
  return {
    authenticate: async () => undefined,
    challenge: () => authChallenge(wwwAuthenticate),
  };
}

function schemeThatThrows(error: unknown): Scheme<User, unknown> {
  return {
    authenticate: async () => {
      throw error;
    },
  };
}

function bearerLike(realm: string): Scheme<User, unknown> {
  return {
    authenticate: async () => ({ subject: alice }),
    challenge: (err) => {
      if (err?.status === 401) {
        return authChallenge(`Bearer realm="${realm}", error="invalid_token"`);
      }
      if (err?.status === 403) {
        const scope = (err as { scope?: string[] }).scope;
        const scopePart = scope?.length ? `, scope="${scope.join(" ")}"` : "";
        return authChallenge(`Bearer realm="${realm}", error="insufficient_scope"${scopePart}`, {
          status: 403,
        });
      }
      return undefined;
    },
  };
}

const req = () => new Request("https://example.test/resource");

describe("createAuth — happy path", () => {
  it("invokes handler when scheme succeeds and returns handler response", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [schemeThatSucceeds()],
      async () => new Response("ok", { status: 200 }),
    );
    const res = await handler(req());
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("ok");
  });

  it("does not try later schemes once one succeeds", async () => {
    const laterSpy = vi.fn(async () => undefined) as Scheme<User, unknown>["authenticate"];

    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [schemeThatSucceeds(), { authenticate: laterSpy }],
      async () => new Response("ok"),
    );
    await handler(req());
    expect(laterSpy).not.toHaveBeenCalled();
  });
});

describe("createAuth — 401 emission", () => {
  it("returns 401 with WWW-Authenticate when all schemes fail", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [schemeThatFails('Bearer realm="api"'), schemeThatFails('Basic realm="admin"')],
      async () => new Response("should not reach"),
    );
    const res = await handler(req());
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", Basic realm="admin"');
  });

  it("preserves caller order in the WWW-Authenticate header", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [schemeThatFails('Basic realm="a"'), schemeThatFails('Bearer realm="b"')],
      async () => new Response("x"),
    );
    const res = await handler(req());
    expect(res.headers.get("WWW-Authenticate")).toBe('Basic realm="a", Bearer realm="b"');
  });

  it("emits a single WWW-Authenticate header, not multiple", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [schemeThatFails("Bearer"), schemeThatFails("Basic")],
      async () => new Response("x"),
    );
    const res = await handler(req());
    const collected: string[] = [];
    res.headers.forEach((v, k) => {
      if (k.toLowerCase() === "www-authenticate") collected.push(v);
    });
    expect(collected).toHaveLength(1);
  });
});

describe("createAuth — merging non-WWW-Authenticate challenge headers", () => {
  // A scheme whose challenge lives in its own header rather than in
  // WWW-Authenticate. AAuth is the motivating case: it never conveys
  // requirements via WWW-Authenticate, and its spec states that the
  // two fields are independent and may both appear on one response.
  function aauthLike(requirement: string): Scheme<User, unknown> {
    return {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 401,
          headers: {
            "AAuth-Requirement": `requirement=${requirement}`,
            "Signature-Error": "error=invalid_request",
          },
        }),
    };
  }

  it("carries AAuth-Requirement from a scheme that is not listed first", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [schemeThatFails('Bearer realm="api"'), aauthLike("agent-token")],
      async () => new Response("x"),
    );
    const res = await handler(req());
    expect(res.status).toBe(401);
    // Both challenges survive — neither scheme's is dropped because of
    // where the caller listed it.
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api"');
    expect(res.headers.get("AAuth-Requirement")).toBe("requirement=agent-token");
    expect(res.headers.get("Signature-Error")).toBe("error=invalid_request");
  });

  it("carries WWW-Authenticate from a scheme listed after an AAuth-style one", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [aauthLike("auth-token"), schemeThatFails('Bearer realm="api"')],
      async () => new Response("x"),
    );
    const res = await handler(req());
    expect(res.headers.get("AAuth-Requirement")).toBe("requirement=auth-token");
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api"');
  });

  it("does not merge headers outside the challenge allowlist", async () => {
    // Only list-valued challenge fields may be appended; comma-joining
    // a singleton field like Content-Type would produce nonsense.
    const auth = createAuth<User>();
    const withBody = (type: string): Scheme<User, unknown> => ({
      authenticate: async () => undefined,
      challenge: () => new Response("{}", { status: 401, headers: { "Content-Type": type } }),
    });
    const handler = auth.authenticate(
      [withBody("application/json"), withBody("application/problem+json")],
      async () => new Response("x"),
    );
    const res = await handler(req());
    expect(res.headers.get("Content-Type")).toBe("application/json");
  });
});

describe("createAuth — error-status challenges", () => {
  // Only a redirect opts out of the aggregate-challenge model. An
  // error-status challenge — a scheme profiled to the HTTP Signature Keys
  // spec's typically-400, say — is still a failure: aggregated here, thrown
  // in throw mode (tested with that mode's suite).
  const badRequest: Scheme<User, unknown> = {
    authenticate: async () => undefined,
    challenge: () =>
      new Response(null, {
        status: 400,
        headers: { "Signature-Error": "error=invalid_signature" },
      }),
  };

  it("returns a lone 400 challenge with its own status", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate([badRequest], async () => new Response("ok"));

    const res = await handler(req());

    expect(res.status).toBe(400);
    expect(res.headers.get("Signature-Error")).toBe("error=invalid_signature");
  });

  it("merges mixed-status challenges under the first's status", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [badRequest, schemeThatFails('Bearer realm="r"')],
      async () => new Response("ok"),
    );

    const res = await handler(req());

    // The first challenge's status carries; schemes profiled to
    // different failure statuses are reconciled by caller order. The later
    // scheme's challenge header still rides along.
    expect(res.status).toBe(400);
    expect(res.headers.get("Signature-Error")).toBe("error=invalid_signature");
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="r"');
  });

  it("does not let an abstaining scheme's redirect mask a presented failure", async () => {
    // [session-style redirect abstainer, bearer-style thrower]: a
    // machine client with an expired token needs the 401 and its error
    // code, not a 302 to an interactive login — whatever the order.
    const redirectingAbstainer: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/login" },
        }),
    };
    const expired: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("expired");
      },
      challenge: () => authChallenge('Bearer realm="api", error="invalid_token"'),
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [redirectingAbstainer, expired],
      async () => new Response("never"),
    );

    const res = await handler(req());

    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", error="invalid_token"');
    expect(res.headers.get("Location")).toBeNull();
  });

  it("throws the failure rather than returning an abstainer's redirect", async () => {
    const redirectingAbstainer: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/login" },
        }),
    };
    const expired: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("expired");
      },
      challenge: () => authChallenge('Bearer error="invalid_token"'),
    };
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate(
      [redirectingAbstainer, expired],
      async () => new Response("never"),
    );

    const err = await handler(req()).then(
      () => {
        throw new Error("expected a throw");
      },
      (e) => e as ChallengeError,
    );

    expect(err).toBeInstanceOf(ChallengeError);
    expect(err.status).toBe(401);
    expect(err.headers.get("WWW-Authenticate")).toBe('Bearer error="invalid_token"');
    expect(err.headers.get("Location")).toBeNull();
  });

  it("lets the leading failure outrank a later failing scheme's redirect", async () => {
    // [bearer, session], both failing (expired token plus a stale
    // cookie the browser attached): the first failure leads, so the
    // client gets invalid_token, not a bounce a fetch cannot follow.
    // Scheme order is the policy: flipped, the session's bounce leads.
    const expired: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("expired");
      },
      challenge: () => authChallenge('Bearer realm="api", error="invalid_token"'),
    };
    const staleSession: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("session expired");
      },
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/login" },
        }),
    };
    const auth = createAuth<User>();

    const bearerFirst = auth.authenticate(
      [expired, staleSession],
      async () => new Response("never"),
    );
    const res = await bearerFirst(req());
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", error="invalid_token"');
    expect(res.headers.get("Location")).toBeNull();

    const sessionFirst = auth.authenticate(
      [staleSession, expired],
      async () => new Response("never"),
    );
    const flipped = await sessionFirst(req());
    expect(flipped.status).toBe(302);
    expect(flipped.headers.get("Location")).toBe("https://idp.example/login");
  });

  it("falls back to an abstainer's redirect when no scheme renders a challenge", async () => {
    // [cookie scheme that throws with no translator, login scheme that
    // abstains with a 302]: a browser resending its stale cookie must
    // reach login, not sit on a bare 401 it can never escape.
    const cookieNoTranslator: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("session expired");
      },
    };
    const login: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/login" },
        }),
    };

    const respond = createAuth<User>().authenticate(
      [cookieNoTranslator, login],
      async () => new Response("never"),
    );
    const res = await respond(req());
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("https://idp.example/login");

    // Throw mode agrees: the redirect carve-out returns a Response in
    // either mode rather than throwing an empty-headed ChallengeError.
    const throwing = createAuth<User>({ throwOnFailure: true }).authenticate(
      [cookieNoTranslator, login],
      async () => new Response("never"),
    );
    const thrown = await throwing(req());
    expect(thrown.status).toBe(302);
    expect(thrown.headers.get("Location")).toBe("https://idp.example/login");
  });

  it("falls back to the redirect past an abstainer's bare advertisement", async () => {
    // Three schemes: [cookie (fails, no translator), login (abstains,
    // 302), bearer (abstains, bare challenge)]. Bearer's advertisement
    // is for credentials the browser never presented — not an answer
    // it can act on — so the unanswered failure still falls back to
    // the login redirect.
    const cookieNoTranslator: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("session expired");
      },
    };
    const login: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/login" },
        }),
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [cookieNoTranslator, login, schemeThatFails('Bearer realm="api"')],
      async () => new Response("never"),
    );

    const res = await handler(req());

    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("https://idp.example/login");
  });

  it("lets a later failure's rendered challenge suppress the fallback", async () => {
    // [cookie (fails, mute), bearer (fails, renders invalid_token),
    // login (abstains, 302)]: the client presented two credentials and
    // one failure was challenged — that vocabulary, not a bounce, is
    // the actionable answer.
    const cookieNoTranslator: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("session expired");
      },
    };
    const expired: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("expired");
      },
      challenge: () => authChallenge('Bearer realm="api", error="invalid_token"'),
    };
    const login: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/login" },
        }),
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [cookieNoTranslator, expired, login],
      async () => new Response("never"),
    );

    const res = await handler(req());

    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", error="invalid_token"');
    expect(res.headers.get("Location")).toBeNull();
  });

  it("still returns a redirect from the scheme whose credentials failed", async () => {
    // A session scheme bouncing on its own expired session is answering
    // the request's actual disposition — the redirect wins.
    const session: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("session expired");
      },
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/reauthorize" },
        }),
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate([session], async () => new Response("never"));

    const res = await handler(req());

    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("https://idp.example/reauthorize");
  });

  it("prefers the failure's status over an abstaining scheme's challenge", async () => {
    // [a abstains with a 401 challenge, b fails with a 400]: the
    // response is the failure's 400 wearing a's challenge — an
    // abstaining scheme must not relabel the failure as its own 401.
    // Throw mode agrees: the ChallengeError copies the failure's
    // status.
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [schemeThatFails('Basic realm="a"'), schemeThatThrows(new BadRequestError("malformed"))],
      async () => new Response("never"),
    );

    const res = await handler(req());

    expect(res.status).toBe(400);
    expect(res.headers.get("WWW-Authenticate")).toBe('Basic realm="a"');
  });
});

describe("createAuth — undefined-return fast path (no credentials)", () => {
  it("passes undefined to scheme.challenge() for the fast-path signal", async () => {
    let receivedErr: unknown = "not-called";
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: (err) => {
        receivedErr = err;
        return authChallenge('Bearer realm="api"');
      },
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate([scheme], async () => new Response("never"));
    const res = await handler(req());
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api"');
    // Middleware passes `undefined` directly — schemes interpret that
    // as "no credentials attempted."
    expect(receivedErr).toBeUndefined();
  });

  it("does not stop iteration — later schemes still run", async () => {
    const auth = createAuth<User>();
    const passing: Scheme<User, unknown> = {
      authenticate: async () => undefined,
    };
    const handler = auth.authenticate(
      [passing, schemeThatSucceeds()],
      async () => new Response("ok"),
    );
    const res = await handler(req());
    expect(res.status).toBe(200);
  });
});

describe("createAuth — deferred challenge rendering", () => {
  // challenge() may do I/O (an OAuth scheme persists PKCE state before
  // its redirect), so a request a later scheme authenticates must
  // neither pay for an earlier scheme's translator nor fail on it.

  it("never runs an abstaining scheme's challenge when a later scheme succeeds", async () => {
    const challenge = vi.fn(() => authChallenge('Bearer realm="api"'));
    const abstaining: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge,
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [abstaining, schemeThatSucceeds()],
      async () => new Response("ok"),
    );

    const res = await handler(req());

    expect(res.status).toBe(200);
    expect(challenge).not.toHaveBeenCalled();
  });

  it("never runs a failing scheme's challenge when a later scheme succeeds", async () => {
    const challenge = vi.fn(() => authChallenge('Bearer error="invalid_token"'));
    const failing: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("expired");
      },
      challenge,
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [failing, schemeThatSucceeds()],
      async () => new Response("ok"),
    );

    const res = await handler(req());

    expect(res.status).toBe(200);
    expect(challenge).not.toHaveBeenCalled();
  });

  it("a translator's own failure cannot sink a request a later scheme carries", async () => {
    const broken: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () => {
        throw new Error("challenge store down");
      },
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [broken, schemeThatSucceeds()],
      async () => new Response("ok"),
    );

    const res = await handler(req());

    expect(res.status).toBe(200);
  });

  it("renders challenges in preference order once no scheme succeeds", async () => {
    const order: string[] = [];
    const recordingScheme = (name: string, header: string): Scheme<User, unknown> => ({
      authenticate: async () => undefined,
      challenge: () => {
        order.push(name);
        return authChallenge(header);
      },
    });
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [recordingScheme("first", 'Basic realm="a"'), recordingScheme("second", 'Bearer realm="b"')],
      async () => new Response("never"),
    );

    const res = await handler(req());

    expect(order).toEqual(["first", "second"]);
    expect(res.headers.get("WWW-Authenticate")).toBe('Basic realm="a", Bearer realm="b"');
  });

  it("stops rendering once a redirect challenge wins", async () => {
    // A later scheme's challenge could never reach the wire past the
    // redirect, so its translator's side effects must not run.
    const later = vi.fn(() => authChallenge('Bearer realm="never"'));
    const redirecting: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/authorize" },
        }),
    };
    const abstaining: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: later,
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate([redirecting, abstaining], async () => new Response("never"));

    const res = await handler(req());

    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("https://idp.example/authorize");
    expect(later).not.toHaveBeenCalled();
  });
});

describe("createAuth — unexpected scheme throw propagates", () => {
  it("propagates instead of consulting later schemes", async () => {
    // A server-side failure must not be papered over as a 401 — a
    // challenge tells the client its credentials are bad, and clients
    // act on that (purge the token, re-login) when the truth was
    // "retry later." The deployment's error boundary reports it like
    // any other route error.
    const auth = createAuth<User>();
    const handler = auth.authenticate(
      [schemeThatThrows(new Error("db is down")), schemeThatSucceeds()],
      async () => new Response("never"),
    );
    await expect(handler(req())).rejects.toThrow("db is down");
  });

  it("propagates a scheme's non-4xx throw — an outage is not an auth fact", async () => {
    // The contract says outages throw ordinary Errors; this pins the
    // defensive behavior for a 5xx-status error thrown anyway: it
    // propagates rather than becoming a challenge, whatever its class.
    const auth = createAuth<User>();
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new AuthError(undefined, { status: 503 });
      },
    };
    const handler = auth.authenticate(
      [scheme, schemeThatSucceeds()],
      async () => new Response("never"),
    );
    await expect(handler(req())).rejects.toMatchObject({ status: 503 });
  });
});

describe("createAuth — AuthError thrown from scheme.authenticate()", () => {
  it("treats 4xx AuthError as a failure, not a server error", async () => {
    const auth = createAuth<User>();
    const scheme = bearerLike("api");
    // Override authenticate to throw UnauthorizedError (as if verify did)
    const throwing: Scheme<User, unknown> = {
      ...scheme,
      authenticate: async () => {
        throw new UnauthorizedError();
      },
    };
    const handler = auth.authenticate([throwing], async () => new Response("never"));
    const res = await handler(req());
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", error="invalid_token"');
  });

  it("accepts other 4xx codes (e.g. 400 BadRequest)", async () => {
    // The failure's status carries even when its scheme abstains from
    // rendering a challenge — the same precedence throw mode gives it.
    const auth = createAuth<User>();
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new BadRequestError();
      },
      // no challenge translator for 400 — contributes nothing
    };
    const handler = auth.authenticate([scheme], async () => new Response("never"));
    const res = await handler(req());
    expect(res.status).toBe(400);
  });

  it("uses the successful-scheme's challenge output for the aggregate 401", async () => {
    // 4xx from one scheme, another scheme fails via normal fail result —
    // both contribute to the aggregate.
    const auth = createAuth<User>();
    const throwing: Scheme<User, unknown> = {
      ...bearerLike("bearer-realm"),
      authenticate: async () => {
        throw new UnauthorizedError();
      },
    };
    const handler = auth.authenticate(
      [throwing, schemeThatFails('Basic realm="basic"')],
      async () => new Response("never"),
    );
    const res = await handler(req());
    expect(res.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="bearer-realm", error="invalid_token", Basic realm="basic"',
    );
  });
});

describe("createAuth — duck-typed AuthError interop", () => {
  it("accepts a third-party error that has status but does not extend AuthError", async () => {
    class ThirdPartyError extends Error {
      readonly status = 401;
    }
    const auth = createAuth<User>();
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new ThirdPartyError("nope");
      },
      challenge: (err) =>
        err?.status === 401
          ? authChallenge('Bearer realm="api", error="invalid_token"')
          : undefined,
    };
    const handler = auth.authenticate([scheme], async () => new Response("never"));
    const res = await handler(req());
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", error="invalid_token"');
  });

  it("accepts a plain object thrown with a status property", async () => {
    const auth = createAuth<User>();
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        // biome-ignore lint/suspicious/noExplicitAny: intentional
        throw { status: 401 } as any;
      },
    };
    const handler = auth.authenticate([scheme], async () => new Response("never"));
    const res = await handler(req());
    expect(res.status).toBe(401);
  });
});

describe("createAuth — AuthError from downstream", () => {
  it("returns 403 when downstream throws ForbiddenError", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate([schemeThatSucceeds()], async () => {
      throw new ForbiddenError();
    });
    const res = await handler(req());
    expect(res.status).toBe(403);
  });

  it("uses the error's status for the response (e.g. 401)", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate([schemeThatSucceeds()], async () => {
      throw new UnauthorizedError();
    });
    const res = await handler(req());
    expect(res.status).toBe(401);
  });

  it("includes WWW-Authenticate when the successful scheme translates the error", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate([bearerLike("api")], async () => {
      throw new ForbiddenError("admin/write scope required", {
        scope: ["admin", "write"],
      });
    });
    const res = await handler(req());
    expect(res.status).toBe(403);
    expect(res.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin write"',
    );
  });

  it("omits WWW-Authenticate when the scheme returns undefined from the translator", async () => {
    const noTranslate: Scheme<User, unknown> = {
      authenticate: async () => ({ subject: alice }),
      challenge: () => undefined,
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate([noTranslate], async () => {
      throw new ForbiddenError();
    });
    const res = await handler(req());
    expect(res.status).toBe(403);
    expect(res.headers.get("WWW-Authenticate")).toBe(null);
  });

  it("omits WWW-Authenticate when the scheme has no translator", async () => {
    const bareSuccess: Scheme<User, unknown> = {
      authenticate: async () => ({ subject: alice }),
    };
    const auth = createAuth<User>();
    const handler = auth.authenticate([bareSuccess], async () => {
      throw new ForbiddenError();
    });
    const res = await handler(req());
    expect(res.status).toBe(403);
    expect(res.headers.get("WWW-Authenticate")).toBe(null);
  });

  it("rethrows non-AuthError from downstream handler", async () => {
    const auth = createAuth<User>();
    const handler = auth.authenticate([schemeThatSucceeds()], async () => {
      throw new Error("unrelated crash");
    });
    await expect(handler(req())).rejects.toThrow("unrelated crash");
  });

  it("does not read headers riding the thrown error — the challenge is the wire output", async () => {
    // A thrown error is a request for scheme translation; code,
    // message, and scope are how a thrower influences it. A handler
    // that wants bespoke failure output returns a Response instead of
    // throwing. (AuthError has no headers field — this simulates a
    // structural attach by something upstream of the throw.)
    const auth = createAuth<User>();
    const handler = auth.authenticate([bearerLike("api")], async () => {
      throw Object.assign(new ForbiddenError("slow down"), {
        headers: { "Retry-After": "120", "WWW-Authenticate": "Custom deliberate" },
      });
    });
    const res = await handler(req());
    expect(res.status).toBe(403);
    expect(res.headers.get("Retry-After")).toBeNull();
    expect(res.headers.get("WWW-Authenticate")).toContain('Bearer realm="api"');
  });
});

describe("createAuth — ALS context", () => {
  it("exposes subject, scheme, and context inside the handler", async () => {
    const scheme = schemeThatSucceeds(alice, { scope: ["read"] });
    const auth = createAuth<User>();
    let observed: {
      subject: User;
      scheme: unknown;
      context: unknown;
    } | null = null;
    const handler = auth.authenticate([scheme], async () => {
      observed = {
        subject: auth.subject(),
        scheme: auth.scheme(),
        context: auth.context(),
      };
      return new Response("ok");
    });
    await handler(req());
    expect(observed).not.toBeNull();
    expect(observed!.subject).toBe(alice);
    expect(observed!.scheme).toBe(scheme);
    expect(observed!.context).toEqual({ scope: ["read"] });
  });

  it("preserves context across await boundaries", async () => {
    const auth = createAuth<User>();
    let observed: User | null = null;
    const handler = auth.authenticate([schemeThatSucceeds()], async () => {
      await new Promise((r) => setTimeout(r, 5));
      await new Promise((r) => setImmediate(r));
      observed = auth.subject();
      return new Response("ok");
    });
    await handler(req());
    expect(observed).toBe(alice);
  });

  it("isolates contexts between concurrent requests", async () => {
    const auth = createAuth<User>();
    const bob: User = { id: "b1", name: "Bob" };
    function schemeFor(user: User): Scheme<User, unknown> {
      return {
        authenticate: async () => ({ subject: user }),
      };
    }
    const handlerA = auth.authenticate([schemeFor(alice)], async () => {
      await new Promise((r) => setTimeout(r, 10));
      return new Response(auth.subject().id);
    });
    const handlerB = auth.authenticate([schemeFor(bob)], async () => {
      await new Promise((r) => setTimeout(r, 5));
      return new Response(auth.subject().id);
    });
    const [ra, rb] = await Promise.all([handlerA(req()), handlerB(req())]);
    expect(await ra.text()).toBe("a1");
    expect(await rb.text()).toBe("b1");
  });

  it("throws when accessors are called outside an authenticated handler", () => {
    const auth = createAuth<User>();
    expect(() => auth.subject()).toThrow(/no auth context/);
    expect(() => auth.scheme()).toThrow(/no auth context/);
    expect(() => auth.context()).toThrow(/no auth context/);
  });
});

describe("createAuth — downstream status handling", () => {
  it("translates any branded 4xx from downstream", async () => {
    // Throwing this package's classes is a deliberate request for auth
    // handling, whatever the 4xx — a handler with a domain 400 throws a
    // domain error instead, which propagates unbranded.
    const auth = createAuth<User>();
    const handler = auth.authenticate([bearerLike("r")], async () => {
      throw new BadRequestError("malformed credential material");
    });

    const res = await handler(req());

    expect(res.status).toBe(400);
  });

  it("lets a branded non-4xx propagate — auth errors are 4xx by definition", async () => {
    const auth = createAuth<User>();
    const outage = new AuthError("backing store down", { status: 503 });
    const handler = auth.authenticate([bearerLike("r")], async () => {
      throw outage;
    });

    await expect(handler(req())).rejects.toBe(outage);
  });

  it("lets a status-bearing domain error propagate, unbranded", async () => {
    const auth = createAuth<User>();
    const domain = Object.assign(new Error("upstream dependency failed"), {
      status: 502,
    });
    const handler = auth.authenticate([bearerLike("r")], async () => {
      throw domain;
    });

    await expect(handler(req())).rejects.toBe(domain);
  });
});

describe("createAuth — downstream brand requirement", () => {
  it("lets an unbranded upstream 401 propagate instead of claiming it", async () => {
    // The ofetch scenario: the handler calls a third-party API whose
    // own credential expired, and the client error escapes with
    // status: 401. That error is not about this request's credentials
    // — translating it would tell the client its valid token is bad.
    const upstream = Object.assign(new Error("upstream 401"), { status: 401 });
    const auth = createAuth<User>();
    const handler = auth.authenticate([bearerLike("api")], async () => {
      throw upstream;
    });

    await expect(handler(req())).rejects.toBe(upstream);
  });

  it("translates a third-party error that opts in via the brand", async () => {
    class ThirdPartyAuthError extends Error {
      readonly status = 403;
      readonly scope = ["admin"];
    }
    Object.defineProperty(ThirdPartyAuthError.prototype, Symbol.for("keycard.auth.error"), {
      value: true,
    });
    const auth = createAuth<User>();
    const handler = auth.authenticate([bearerLike("api")], async () => {
      throw new ThirdPartyAuthError("not yours");
    });

    const res = await handler(req());

    expect(res.status).toBe(403);
    expect(res.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin"',
    );
  });

  it("still translates AuthError across module copies (brand is registry-global)", async () => {
    // Simulate a duplicate module copy: not instanceof this realm's
    // AuthError, but branded with the same Symbol.for key and shaped
    // like one — exactly what a second copy of this package constructs.
    const foreign = Object.assign(new Error("expired"), {
      status: 401,
      code: "invalid_token",
      [Symbol.for("keycard.auth.error")]: true,
    });
    const auth = createAuth<User>();
    const handler = auth.authenticate([bearerLike("api")], async () => {
      throw foreign;
    });

    const res = await handler(req());

    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", error="invalid_token"');
  });
});

describe("createAuth — nested mounts", () => {
  // An inner mount's ChallengeError is a finished wire answer; the
  // outer mount must pass it through rather than translate it again —
  // rendering the outer scheme's challenge over it would replace the
  // inner mount's headers with the wrong scheme's story.

  const nested = (outerThrows: boolean) => {
    const outerChallenge = vi.fn(() => authChallenge('Bearer realm="outer"'));
    const outerScheme: Scheme<User, unknown> = {
      authenticate: async () => ({ subject: alice }),
      challenge: outerChallenge,
    };
    const inner = createAuth<User>({ throwOnFailure: true });
    const innerHandler = inner.authenticate(
      [schemeThatFails('Basic realm="inner"')],
      async () => new Response("never"),
    );
    const outer = createAuth<User>({ throwOnFailure: outerThrows });
    const handler = outer.authenticate([outerScheme], (r) => innerHandler(r));
    return { handler, outerChallenge };
  };

  it("materializes an inner mount's ChallengeError in respond mode", async () => {
    const { handler, outerChallenge } = nested(false);

    const res = await handler(req());

    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Basic realm="inner"');
    expect(outerChallenge).not.toHaveBeenCalled();
  });

  it("rethrows an inner mount's ChallengeError as-is in throw mode", async () => {
    const { handler, outerChallenge } = nested(true);

    const err = await handler(req()).then(
      () => {
        throw new Error("expected a throw");
      },
      (e) => e as ChallengeError,
    );

    expect(err).toBeInstanceOf(ChallengeError);
    expect(err.message).toBe("Authentication required.");
    expect(err.headers.get("WWW-Authenticate")).toBe('Basic realm="inner"');
    expect(outerChallenge).not.toHaveBeenCalled();
  });
});

describe("createAuth — throwOnFailure, authentication failures", () => {
  const caught = async (promise: Promise<unknown>): Promise<ChallengeError> =>
    promise.then(
      () => {
        throw new Error("expected a throw");
      },
      (e) => e as ChallengeError,
    );

  it("throws the aggregate failure for the boundary to represent", async () => {
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate(
      [schemeThatFails('Basic realm="r"')],
      async () => new Response("ok"),
    );

    const err = await caught(handler(req()));

    expect(err).toBeInstanceOf(ChallengeError);
    expect(err.status).toBe(401);
    expect(err.headers.get("www-authenticate")).toBe('Basic realm="r"');
  });

  it("merges every scheme's challenge onto the thrown error", async () => {
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate(
      [schemeThatFails('Basic realm="r"'), schemeThatFails('Bearer realm="r"')],
      async () => new Response("ok"),
    );

    const err = await caught(handler(req()));

    // The same header set respond mode would emit: first challenge's
    // headers, later challenges' headers appended.
    expect(err.headers?.get("www-authenticate")).toBe('Basic realm="r", Bearer realm="r"');
  });

  it("excludes content headers — the boundary authors the body", async () => {
    const bodied: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response("challenge body", {
          status: 401,
          headers: {
            "WWW-Authenticate": 'Basic realm="r"',
            "Content-Type": "text/plain",
          },
        }),
    };
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate([bodied], async () => new Response("ok"));

    const err = await caught(handler(req()));

    expect(err.headers?.get("www-authenticate")).toBe('Basic realm="r"');
    expect(err.headers?.get("content-type")).toBeNull();
  });

  it("still returns a redirect challenge as a Response", async () => {
    // A redirect-based scheme's answer is not an error, and only a
    // Response can carry it.
    const redirecting: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/authorize" },
        }),
    };
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate([redirecting], async () => new Response("ok"));

    const res = await handler(req());

    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("https://idp.example/authorize");
  });

  it("throws rather than returning an error-status challenge", async () => {
    // Only a redirect is an answer. A scheme profiled to 400 — the HTTP
    // Signature Keys spec's default for signature failures — is still a
    // failure: the thrown challenge error wears the failure's status and
    // the challenge's headers, and the boundary owns the body.
    const failing: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new BadRequestError("bad signature");
      },
      challenge: () =>
        new Response(null, {
          status: 400,
          headers: { "Signature-Error": "error=invalid_signature" },
        }),
    };
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate([failing], async () => new Response("ok"));

    const err = await caught(handler(req()));

    expect(err).toBeInstanceOf(ChallengeError);
    expect(err.status).toBe(400);
    expect(err.cause).toBeInstanceOf(BadRequestError);
    expect(err.headers.get("signature-error")).toBe("error=invalid_signature");
  });

  it("throws a bare 401 when no scheme contributes", async () => {
    const silent: Scheme<User, unknown> = { authenticate: async () => undefined };
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate([silent], async () => new Response("ok"));

    const err = await caught(handler(req()));

    expect(err).toBeInstanceOf(ChallengeError);
    expect(err.message).toBe("Authentication required.");
    expect(err.cause).toBeUndefined();
    expect([...err.headers]).toEqual([]);
  });

  it("keeps Set-Cookie a list on the thrown error", async () => {
    // Set-Cookie cannot be comma-joined — a comma is legal inside a
    // single cookie's value (Expires dates) — which is why the thrown
    // channel is a Headers, read back with getSetCookie(), rather than
    // a string record.
    const cookieScheme = (cookie: string): Scheme<User, unknown> => ({
      authenticate: async () => undefined,
      challenge: () =>
        new Response(null, {
          status: 401,
          headers: { "Set-Cookie": cookie, "WWW-Authenticate": 'Cookie realm="r"' },
        }),
    });
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate(
      [cookieScheme("session=; Max-Age=0; Path=/"), cookieScheme("csrf=abc; Path=/")],
      async () => new Response("never"),
    );

    const err = await caught(handler(req()));

    expect(err.headers.getSetCookie()).toEqual(["session=; Max-Age=0; Path=/", "csrf=abc; Path=/"]);
  });

  it("describes a scheme's own failure on presented credentials", async () => {
    // The scheme examined what the caller sent and named what was wrong;
    // that story — not a generic "authentication required" — is what the
    // boundary gets: vocabulary copied onto the challenge error, the
    // scheme's error chained as cause.
    const refused = new UnauthorizedError("The proof's signature did not verify.", {
      code: "invalid_dpop_proof",
    });
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate([schemeThatThrows(refused)], async () => new Response("ok"));

    const err = await caught(handler(req()));

    expect(err).toBeInstanceOf(ChallengeError);
    expect(err.message).toBe("The proof's signature did not verify.");
    expect(err.status).toBe(401);
    // code (and any other detail) lives on the cause alone — the
    // challenge headers already carry it in wire form.
    expect(err.code).toBeUndefined();
    expect(err.cause).toBe(refused);
    expect((err.cause as AuthError).code).toBe("invalid_dpop_proof");
  });

  it("decorates the rethrown failure with the merged challenge", async () => {
    const refusing: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("Token expired.");
      },
      challenge: () => authChallenge('Bearer error="invalid_token"'),
    };
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate(
      [refusing, schemeThatFails('Basic realm="r"')],
      async () => new Response("ok"),
    );

    const err = await caught(handler(req()));

    expect(err.message).toBe("Token expired.");
    expect(err.headers?.get("www-authenticate")).toBe(
      'Bearer error="invalid_token", Basic realm="r"',
    );
  });

  it("carries the challenge even when the failure has its own headers", async () => {
    // A third-party scheme's error shape (h3-style HTTPError, say) may
    // carry its own headers property. The middleware throws its own
    // challenge error, so the challenge always rides — and the original,
    // headers and all, is untouched on cause.
    const own = new Headers({ "Retry-After": "120" });
    const original = Object.assign(new Error("No."), { status: 401, headers: own });
    const refusing: Scheme<User, unknown> = {
      authenticate: async () => {
        throw original;
      },
      challenge: () => authChallenge("Lifted"),
    };
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate([refusing], async () => new Response("ok"));

    const err = await caught(handler(req()));

    expect(err.headers.get("WWW-Authenticate")).toBe("Lifted");
    expect(err.cause).toBe(original);
    expect((err.cause as { headers: Headers }).headers).toBe(own);
  });

  it("prefers the first failure in scheme order", async () => {
    const first = new UnauthorizedError("First scheme's failure.");
    const second = new UnauthorizedError("Second scheme's failure.");
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate(
      [schemeThatThrows(first), schemeThatThrows(second)],
      async () => new Response("ok"),
    );

    const err = await caught(handler(req()));

    expect(err.cause).toBe(first);
    expect(err.message).toBe("First scheme's failure.");
  });

  it("does not throw a failure when a later scheme succeeds", async () => {
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate(
      [schemeThatThrows(new UnauthorizedError("No.")), schemeThatSucceeds()],
      async () => new Response("ok"),
    );

    const res = await handler(req());

    expect(res.status).toBe(200);
  });
});

describe("createAuth — throwOnFailure, AuthError from downstream", () => {
  const caught = async (promise: Promise<unknown>): Promise<ChallengeError> =>
    promise.then(
      () => {
        throw new Error("expected a throw");
      },
      (e) => e as ChallengeError,
    );

  it("throws a challenge error describing the downstream failure", async () => {
    const auth = createAuth<User>({ throwOnFailure: true });
    const thrown = new ForbiddenError("not yours", {
      code: "insufficient_scope",
      scope: ["admin"],
    });
    const handler = auth.authenticate([bearerLike("r")], async () => {
      throw thrown;
    });

    const err = await caught(handler(req()));

    // The boundary sees the thrower's status and message on the
    // challenge error, the scheme's translation as headers, and the
    // thrown error itself as cause — code and scope live there.
    expect(err).toBeInstanceOf(ChallengeError);
    expect(err.cause).toBe(thrown);
    expect(err.status).toBe(403);
    expect(err.code).toBeUndefined();
    expect((err.cause as AuthError).code).toBe("insufficient_scope");
    expect(err.message).toBe("not yours");
    expect(err.headers.get("www-authenticate")).toBe(
      'Bearer realm="r", error="insufficient_scope", scope="admin"',
    );
  });

  it("ignores headers riding the downstream error — the challenge is the wire output", async () => {
    // AuthError has no headers field; a structural headers property on
    // the thrown error is someone else's, never read. The challenge
    // error carries the scheme's translation; the original — its
    // headers untouched — is the cause.
    const auth = createAuth<User>({ throwOnFailure: true });
    const own = new Headers({ "WWW-Authenticate": "Custom deliberate" });
    const thrown = Object.assign(new UnauthorizedError("expired", { code: "invalid_token" }), {
      headers: own,
    });
    const handler = auth.authenticate([bearerLike("r")], async () => {
      throw thrown;
    });

    const err = await caught(handler(req()));

    expect(err.headers.get("WWW-Authenticate")).toBe('Bearer realm="r", error="invalid_token"');
    expect(err.cause).toBe(thrown);
    expect((err.cause as { headers: Headers }).headers).toBe(own);
  });

  it("throws with empty headers when the scheme abstains from a challenge", async () => {
    const abstaining: Scheme<User, unknown> = {
      authenticate: async () => ({ subject: alice }),
    };
    const auth = createAuth<User>({ throwOnFailure: true });
    const thrown = new ForbiddenError("not yours");
    const handler = auth.authenticate([abstaining], async () => {
      throw thrown;
    });

    const err = await caught(handler(req()));

    expect(err).toBeInstanceOf(ChallengeError);
    expect(err.cause).toBe(thrown);
    expect(err.message).toBe("not yours");
    expect([...err.headers]).toEqual([]);
  });

  it("returns a redirect challenge as a Response instead of throwing", async () => {
    // A redirect is an answer, not an error — the same carve-out as the
    // no-scheme-succeeded path. Throwing would strand the bounce (and
    // any state the scheme persisted for it) as a Location header on a
    // 4xx, which no client follows.
    const redirecting: Scheme<User, unknown> = {
      authenticate: async () => ({ subject: alice }),
      challenge: () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://idp.example/step-up" },
        }),
    };
    const auth = createAuth<User>({ throwOnFailure: true });
    const handler = auth.authenticate([redirecting], async () => {
      throw new ForbiddenError("step-up required");
    });

    const res = await handler(req());

    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("https://idp.example/step-up");
  });
});

describe("createAuth — mount options reach challenges", () => {
  // The mount's declared requirements are advertisement data: core
  // threads them to challenge() on every path a challenge is built —
  // nothing attempted, credentials refused, and a downstream
  // AuthError — so a scheme can name them in its own vocabulary.
  it("passes options alongside the no-credentials sentinel", async () => {
    const seen: unknown[] = [];
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => undefined,
      challenge: (_err, options) => {
        seen.push(options);
        return undefined;
      },
    };
    const auth = createAuth<User>();
    await auth.authenticate([scheme], async () => new Response("x"), { scope: ["a"] })(req());
    expect(seen).toEqual([{ scope: ["a"] }]);
  });

  it("passes options alongside a refused credential's error", async () => {
    const seen: unknown[] = [];
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => {
        throw new UnauthorizedError("expired");
      },
      challenge: (_err, options) => {
        seen.push(options);
        return undefined;
      },
    };
    const auth = createAuth<User>();
    await auth.authenticate([scheme], async () => new Response("x"), { scope: ["a"] })(req());
    expect(seen).toEqual([{ scope: ["a"] }]);
  });

  it("passes options when translating a downstream AuthError", async () => {
    const seen: unknown[] = [];
    const scheme: Scheme<User, unknown> = {
      authenticate: async () => ({ subject: alice }),
      challenge: (_err, options) => {
        seen.push(options);
        return undefined;
      },
    };
    const auth = createAuth<User>();
    await auth.authenticate(
      [scheme],
      async () => {
        throw new ForbiddenError("nope");
      },
      { scope: ["a"] },
    )(req());
    expect(seen).toEqual([{ scope: ["a"] }]);
  });
});
