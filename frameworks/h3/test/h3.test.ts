import type { Auth } from "@keycardai/auth";
import { createAuth, ForbiddenError } from "@keycardai/auth-core";
import type {
  Auth as CoreAuth,
  Handler,
  Scheme,
  Authenticated,
} from "@keycardai/auth-core";
import type { AuthContext } from "@keycardai/auth-via";
import { H3 } from "h3";
import { describe, expect, it } from "vitest";
import { createAuth as createH3Auth } from "../src/auth.js";
import { authenticate } from "../src/h3.js";

type User = { id: string; name: string };
const alice: User = { id: "a1", name: "Alice" };

// The h3 adapter now takes a bundle-shaped `Auth` — schemes pre-wired.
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

describe("h3 adapter — happy path", () => {
  it("runs downstream handlers when a scheme succeeds", async () => {
    const auth = createAuth<User>();
    const app = new H3();
    app.use(authenticate(bind(auth, [schemeThatSucceeds()])));
    app.on("GET", "/me", () => ({
      id: auth.subject().id,
      name: auth.subject().name,
    }));
    const res = await app.request("/me");
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ id: "a1", name: "Alice" });
  });

  it("preserves ALS context across async in handlers", async () => {
    const auth = createAuth<User>();
    const app = new H3();
    app.use(authenticate(bind(auth, [schemeThatSucceeds()])));
    app.on("GET", "/me", async () => {
      await new Promise((r) => setTimeout(r, 5));
      return auth.subject().id;
    });
    const res = await app.request("/me");
    expect(await res.text()).toBe("a1");
  });
});

describe("h3 adapter — 401 short-circuit", () => {
  it("returns 401 with WWW-Authenticate and skips the handler", async () => {
    const auth = createAuth<User>();
    const app = new H3();
    let ranHandler = false;
    app.use(authenticate(bind(auth, [schemeThatFails("api"), schemeThatFails("admin")])));
    app.on("GET", "/me", () => {
      ranHandler = true;
      return "nope";
    });
    const res = await app.request("/me");
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", Bearer realm="admin"');
    expect(ranHandler).toBe(false);
  });
});

describe("h3 adapter — 403 translation", () => {
  it("translates ForbiddenError from a handler into 403 with challenge", async () => {
    const auth = createAuth<User>();
    const app = new H3();
    app.use(authenticate(bind(auth, [bearerLike("api")])));
    app.on("GET", "/admin", () => {
      throw new ForbiddenError("admin scope required", { scope: ["admin"] });
    });
    const res = await app.request("/admin");
    expect(res.status).toBe(403);
    expect(res.headers.get("WWW-Authenticate")).toBe(
      'Bearer realm="api", error="insufficient_scope", scope="admin"',
    );
  });

  it("lets non-AuthError throws propagate to H3 (500)", async () => {
    const auth = createAuth<User>();
    const app = new H3({ silent: true });
    app.use(authenticate(bind(auth, [schemeThatSucceeds()])));
    app.on("GET", "/boom", () => {
      throw new Error("handler crashed");
    });
    const res = await app.request("/boom");
    expect(res.status).toBe(500);
  });
});

describe("h3 adapter — augmented createAuth", () => {
  // No-credential requests exercise the full mount path — construct,
  // middleware(), challenge — without touching the network: Bearer
  // only consults JWKS once a token is actually presented.
  it("middleware() mounts app-wide and challenges per RFC 6750", async () => {
    const auth = createH3Auth({
      issuer: "https://issuer.example",
      resource: "https://api.example",
    });
    const app = new H3();
    app.use(auth.middleware());
    let ranHandler = false;
    app.on("GET", "/me", () => {
      ranHandler = true;
      return "nope";
    });
    const res = await app.request("/me");
    expect(res.status).toBe(401);
    expect(res.headers.get("WWW-Authenticate")).toContain("Bearer");
    expect(ranHandler).toBe(false);
  });

  it("middleware() mounts per-route, leaving others public", async () => {
    const auth = createH3Auth({
      issuer: "https://issuer.example",
      resource: "https://api.example",
    });
    const app = new H3();
    app.on("GET", "/public", () => "public");
    app.on("GET", "/private", () => "never", {
      middleware: [auth.middleware()],
    });
    expect((await app.request("/public")).status).toBe(200);
    expect((await app.request("/private")).status).toBe(401);
  });

  it("forwards the bundle surface — resource is the constructed identifier", () => {
    const auth = createH3Auth({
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
      expect(() => createH3Auth()).toThrow(/resource is required/);
    } finally {
      if (resource !== undefined) process.env.KEYCARD_RESOURCE = resource;
    }
  });
});

describe("h3 adapter — route-level middleware", () => {
  it("protects one route while leaving others public", async () => {
    const auth = createAuth<User>();
    const app = new H3();
    app.on("GET", "/public", () => "public");
    app.on("GET", "/private", () => auth.subject().id, {
      middleware: [authenticate(bind(auth, [schemeThatSucceeds()]))],
    });
    const pub = await app.request("/public");
    const priv = await app.request("/private");
    expect(await pub.text()).toBe("public");
    expect(await priv.text()).toBe("a1");
  });

  it("leaves public routes untouched when scheme fails on a protected one", async () => {
    const auth = createAuth<User>();
    const app = new H3();
    app.on("GET", "/public", () => "public");
    app.on("GET", "/private", () => "never", {
      middleware: [authenticate(bind(auth, [schemeThatFails("api")]))],
    });
    const pub = await app.request("/public");
    const priv = await app.request("/private");
    expect(pub.status).toBe(200);
    expect(priv.status).toBe(401);
  });
});

describe("h3 adapter — per-mount options", () => {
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
    const app = new H3();
    app.use(authenticate(recording, { scope: ["admin:write"] }));
    app.on("GET", "/x", () => "ok");
    await app.request("/x");
    expect(seen).toEqual({ scope: ["admin:write"] });
  });
});
