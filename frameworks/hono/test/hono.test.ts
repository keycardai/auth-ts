import type { Auth } from "@keycardai/auth";
import { createAuth, ForbiddenError } from "@keycardai/auth-core";
import type {
  Auth as CoreAuth,
  Handler,
  Scheme,
  Authenticated,
} from "@keycardai/auth-core";
import type { AuthContext } from "@keycardai/auth-via";
import { Hono } from "hono";
import { describe, expect, it } from "vitest";
import { createAuth as createHonoAuth } from "../src/auth.js";
import { authenticate } from "../src/hono.js";

type User = { id: string; name: string };
const alice: User = { id: "a1", name: "Alice" };

// The hono adapter now takes a bundle-shaped `Auth` — schemes pre-wired.
// Tests still want to exercise the adapter with hand-rolled schemes,
// so `bind()` curries a raw core `Auth` + schemes into the same shape
// `@keycardai/auth`'s `createAuth` produces.
function bind<T, C>(
  raw: CoreAuth<T, C>,
  schemes: readonly Scheme<T, C>[],
): Auth<T, C> {
  return {
    authenticate: (handler: Handler) => raw.authenticate(schemes, handler),
    subject: () => raw.subject(),
    context: () => raw.context(),
    scheme: () => raw.scheme(),
    requireScope: (required) => {
      // The bundle's `requireScope` is defined over `AuthContext`;
      // these schemes carry an unconstrained context, so the narrowing
      // is written here rather than smuggled into the type.
      const granted = new Set((raw.context() as AuthContext | undefined)?.scope ?? []);
      const missing = required.filter((s) => !granted.has(s));
      if (missing.length === 0) return;
      throw new ForbiddenError(`insufficient scope: ${missing.join(" ")}`, {
        code: "insufficient_scope",
        scope: [...missing],
      });
    },
  };
}

function schemeThatSucceeds(subject: User = alice): Scheme<User, unknown> {
  return {
    authenticate: async (): Promise<Authenticated<User, unknown>> => ({
      subject,
    }),
  };
}

/**
 * Builds a WWW-Authenticate challenge Response locally — schemes own
 * their wire syntax, and nothing here depends on a serializer package.
 */
function authChallenge(wwwAuthenticate: string, init?: ResponseInit): Response {
  return new Response(null, {
    status: 401,
    ...init,
    headers: { "WWW-Authenticate": wwwAuthenticate },
  });
}

function schemeThatFails(realm: string): Scheme<User, unknown> {
  return {
    authenticate: async () => undefined,
    challenge: () => authChallenge(`Bearer realm="${realm}"`),
  };
}

function bearerLike(realm: string): Scheme<User, unknown> {
  return {
    authenticate: async () => ({ subject: alice }),
    challenge: (err) => {
      const scope = (err as { scope?: string[] }).scope;
      const scopePart = scope ? `, scope="${scope.join(" ")}"` : "";
      return authChallenge(`Bearer realm="${realm}", error="insufficient_scope"${scopePart}`, {
        status: 403,
      });
    },
  };
}

describe("hono adapter — happy path", () => {
  it("runs downstream Hono handlers when a scheme succeeds", async () => {
    const auth = createAuth<User>();
    const app = new Hono();
    app.use(authenticate(bind(auth, [schemeThatSucceeds()])));
    app.get("/me", (c) => c.json({ id: auth.subject().id, name: auth.subject().name }));
    const res = await app.request("/me");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ id: "a1", name: "Alice" });
  });

  it("preserves ALS context inside async Hono handlers", async () => {
    const auth = createAuth<User>();
    const app = new Hono();
    app.use(authenticate(bind(auth, [schemeThatSucceeds()])));
    app.get("/me", async (c) => {
      await new Promise((r) => setTimeout(r, 5));
      return c.text(auth.subject().id);
    });
    const res = await app.request("/me");
    expect(await res.text()).toBe("a1");
  });
});

describe("hono adapter — 401 short-circuit", () => {
  it("returns 401 with WWW-Authenticate and does not run downstream", async () => {
    const auth = createAuth<User>();
    const app = new Hono();
    let ranHandler = false;
    app.use(authenticate(bind(auth, [schemeThatFails("api"), schemeThatFails("admin")])));
    app.get("/me", (c) => {
      ranHandler = true;
      return c.text("nope");
    });
    const res = await app.request("/me");
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", Bearer realm="admin"');
    expect(ranHandler).toBe(false);
  });
});

describe("hono adapter — 403 translation", () => {
  it("translates ForbiddenError from Hono handler into 403 with challenge", async () => {
    const auth = createAuth<User>();
    const app = new Hono();
    app.use(authenticate(bind(auth, [bearerLike("api")])));
    app.get("/admin", () => {
      throw new ForbiddenError("admin scope required", { scope: ["admin"] });
    });
    const res = await app.request("/admin");
    expect(res.status).toBe(403);
    expect(res.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin"',
    );
  });

  it("lets non-AuthError throws propagate to Hono", async () => {
    const auth = createAuth<User>();
    const app = new Hono();
    app.use(authenticate(bind(auth, [schemeThatSucceeds()])));
    app.onError((err, c) => c.text(`caught: ${err.message}`, 500));
    app.get("/boom", () => {
      throw new Error("handler crashed");
    });
    const res = await app.request("/boom");
    expect(res.status).toBe(500);
    expect(await res.text()).toBe("caught: handler crashed");
  });
});

describe("hono adapter — augmented createAuth", () => {
  // No-credential requests exercise the full mount path — construct,
  // middleware(), challenge — without touching the network: Bearer
  // only consults JWKS once a token is actually presented.
  it("middleware() mounts app-wide and challenges per RFC 6750", async () => {
    const auth = createHonoAuth({
      issuer: "https://issuer.example",
      resource: "https://api.example",
    });
    const app = new Hono();
    app.use(auth.middleware());
    let ranHandler = false;
    app.get("/me", (c) => {
      ranHandler = true;
      return c.text("nope");
    });
    const res = await app.request("/me");
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toContain("Bearer");
    expect(ranHandler).toBe(false);
  });

  it("middleware() mounts per-route, leaving others public", async () => {
    const auth = createHonoAuth({
      issuer: "https://issuer.example",
      resource: "https://api.example",
    });
    const app = new Hono();
    app.get("/public", (c) => c.text("public"));
    app.get("/private", auth.middleware(), (c) => c.text("never"));
    expect((await app.request("/public")).status).toBe(200);
    expect((await app.request("/private")).status).toBe(401);
  });

  it("forwards the bundle surface — resource is the constructed identifier", () => {
    const auth = createHonoAuth({
      issuer: "https://issuer.example",
      resource: "https://api.example",
    });
    expect(auth.resource).toBe("https://api.example");
  });

  it("propagates the bundle's construction-time errors", () => {
    // `resource` is required by the bundle; the augmented factory
    // adds no checks of its own, so the same configuration fails the
    // same way.
    const resource = process.env.KEYCARD_RESOURCE;
    delete process.env.KEYCARD_RESOURCE;
    try {
      expect(() => createHonoAuth()).toThrow(/resource is required/);
    } finally {
      if (resource !== undefined) process.env.KEYCARD_RESOURCE = resource;
    }
  });
});

describe("hono adapter — route-level middleware", () => {
  it("works when applied to a single route rather than app-wide", async () => {
    const auth = createAuth<User>();
    const app = new Hono();
    app.get("/public", (c) => c.text("public"));
    app.get("/private", authenticate(bind(auth, [schemeThatSucceeds()])), (c) =>
      c.text(auth.subject().id),
    );
    const pub = await app.request("/public");
    const priv = await app.request("/private");
    expect(await pub.text()).toBe("public");
    expect(await priv.text()).toBe("a1");
  });

  it("leaves other routes uneffected when scheme fails on a protected one", async () => {
    const auth = createAuth<User>();
    const app = new Hono();
    app.get("/public", (c) => c.text("public"));
    app.get("/private", authenticate(bind(auth, [schemeThatFails("api")])), (c) =>
      c.text("private"),
    );
    const pub = await app.request("/public");
    const priv = await app.request("/private");
    expect(pub.status).toBe(200);
    expect(priv.status).toBe(401);
  });
});

describe("hono adapter — per-mount options", () => {
  it("forwards options to the bundle's authenticate", async () => {
    let seen: unknown = "unset";
    const base = bind(createAuth<User>(), [schemeThatSucceeds()]);
    const recording: Auth<User, unknown> = {
      ...base,
      authenticate: (handler, options) => {
        seen = options;
        return base.authenticate(handler);
      },
    };
    const app = new Hono();
    app.use(authenticate(recording, { scope: ["admin:write"] }));
    app.get("/x", (c) => c.text("ok"));
    await app.request("/x");
    expect(seen).toEqual({ scope: ["admin:write"] });
  });
});
