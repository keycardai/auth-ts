import type { Auth } from "@keycardai/auth";
import { createAuth, ForbiddenError } from "@keycardai/auth-core";
import type {
  Auth as CoreAuth,
  Handler,
  Scheme,
  Authenticated,
} from "@keycardai/auth-core";
import type { AuthContext } from "@keycardai/auth-via";
import express from "express";
import type { Express } from "express";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { createAuth as createExpressAuth } from "../src/auth.js";
import { authenticate, authErrorHandler } from "../src/express.js";

type User = { id: string; name: string };
const alice: User = { id: "a1", name: "Alice" };

// The express adapter now takes a bundle-shaped `Auth` — schemes
// pre-wired. Tests still want to exercise the adapter with hand-rolled
// schemes, so `bind()` curries a raw core `Auth` + schemes into the
// same shape `@keycardai/auth`'s `createAuth` produces. The returned
// instance can be handed to BOTH `authenticate` and `authErrorHandler`
// — they share the same underlying ALS-backed core `Auth`.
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

async function withServer<T>(app: Express, fn: (baseUrl: string) => Promise<T>): Promise<T> {
  const server = app.listen(0);
  await new Promise<void>((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  try {
    const { port } = server.address() as AddressInfo;
    return await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

describe("express adapter — happy path", () => {
  it("runs downstream when a scheme succeeds and exposes subject via ALS", async () => {
    const auth = createAuth<User>();
    const bound = bind(auth, [schemeThatSucceeds()]);
    const app = express();
    app.use(authenticate(bound));
    app.get("/me", (_req, res) => {
      res.json(auth.subject());
    });
    app.use(authErrorHandler(bound));

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/me`);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual(alice);
    });
  });

  it("preserves ALS context across async work inside handlers", async () => {
    const auth = createAuth<User>();
    const bound = bind(auth, [schemeThatSucceeds()]);
    const app = express();
    app.use(authenticate(bound));
    app.get("/me", async (_req, res) => {
      await new Promise((r) => setTimeout(r, 5));
      res.type("text/plain").send(auth.subject().id);
    });

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/me`);
      expect(await res.text()).toBe("a1");
    });
  });

  it("isolates ALS contexts across concurrent requests", async () => {
    const auth = createAuth<User>();
    const bob: User = { id: "b1", name: "Bob" };
    const app = express();
    app.get("/alice", authenticate(bind(auth, [schemeThatSucceeds(alice)])), async (_req, res) => {
      await new Promise((r) => setTimeout(r, 15));
      res.type("text/plain").send(auth.subject().id);
    });
    app.get("/bob", authenticate(bind(auth, [schemeThatSucceeds(bob)])), async (_req, res) => {
      await new Promise((r) => setTimeout(r, 5));
      res.type("text/plain").send(auth.subject().id);
    });

    await withServer(app, async (baseUrl) => {
      const [a, b] = await Promise.all([
        fetch(`${baseUrl}/alice`).then((r) => r.text()),
        fetch(`${baseUrl}/bob`).then((r) => r.text()),
      ]);
      expect(a).toBe("a1");
      expect(b).toBe("b1");
    });
  });
});

describe("express adapter — 401 short-circuit", () => {
  it("returns 401 with WWW-Authenticate and does not invoke the handler", async () => {
    const auth = createAuth<User>();
    const bound = bind(auth, [schemeThatFails("api"), schemeThatFails("admin")]);
    const app = express();
    let ranHandler = false;
    app.use(authenticate(bound));
    app.get("/me", (_req, res) => {
      ranHandler = true;
      res.send("nope");
    });

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/me`);
      expect(res.status).toBe(401);
      expect(res.headers.get("WWW-Authenticate")).toBe('Bearer realm="api", Bearer realm="admin"');
    });
    expect(ranHandler).toBe(false);
  });
});

describe("express adapter — 403 translation", () => {
  it("translates ForbiddenError into 403 with insufficient_scope", async () => {
    const auth = createAuth<User>();
    const bound = bind(auth, [bearerLike("api")]);
    const app = express();
    app.use(authenticate(bound));
    app.get("/admin", () => {
      throw new ForbiddenError("admin scope required", { scope: ["admin"] });
    });
    app.use(authErrorHandler(bound));

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/admin`);
      expect(res.status).toBe(403);
      expect(res.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="api", error="insufficient_scope", scope="admin"',
      );
    });
  });

  it("translates ForbiddenError thrown from an async handler", async () => {
    const auth = createAuth<User>();
    const bound = bind(auth, [bearerLike("api")]);
    const app = express();
    app.use(authenticate(bound));
    app.get("/admin", async () => {
      await new Promise((r) => setTimeout(r, 5));
      throw new ForbiddenError("admin/write scope required", {
        scope: ["admin", "write"],
      });
    });
    app.use(authErrorHandler(bound));

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/admin`);
      expect(res.status).toBe(403);
      expect(res.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="api", error="insufficient_scope", scope="admin write"',
      );
    });
  });

  it("emits 403 without WWW-Authenticate when the scheme has no translator", async () => {
    const bare: Scheme<User, unknown> = {
      authenticate: async () => ({ subject: alice }),
    };
    const auth = createAuth<User>();
    const bound = bind(auth, [bare]);
    const app = express();
    app.use(authenticate(bound));
    app.get("/x", () => {
      throw new ForbiddenError();
    });
    app.use(authErrorHandler(bound));

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/x`);
      expect(res.status).toBe(403);
      expect(res.headers.get("WWW-Authenticate")).toBe(null);
    });
  });
});

describe("express adapter — error handler passthrough", () => {
  it("lets non-AuthError errors flow to subsequent error middleware", async () => {
    const auth = createAuth<User>();
    const bound = bind(auth, [schemeThatSucceeds()]);
    const app = express();
    app.use(authenticate(bound));
    app.get("/boom", () => {
      throw new Error("handler crashed");
    });
    app.use(authErrorHandler(bound));
    app.use(
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      (err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
        res.status(500).type("text/plain").send(`caught: ${err.message}`);
      },
    );

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/boom`);
      expect(res.status).toBe(500);
      expect(await res.text()).toBe("caught: handler crashed");
    });
  });

  it("lets a domain error carrying a non-auth status flow past untouched", async () => {
    // The http-errors idiom: a plain Error with a numeric `status`.
    // Only 401–403 belong to authentication; a 404 is the app's to
    // render, not ours to translate into a challenge.
    const auth = createAuth<User>();
    const bound = bind(auth, [schemeThatSucceeds()]);
    const app = express();
    app.use(authenticate(bound));
    app.get("/missing", () => {
      throw Object.assign(new Error("no such widget"), { status: 404 });
    });
    app.use(authErrorHandler(bound));
    app.use(
      // eslint-disable-next-line @typescript-eslint/no-unused-vars
      (err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
        res.status(404).type("text/plain").send(`caught: ${err.message}`);
      },
    );

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/missing`);
      expect(res.status).toBe(404);
      expect(await res.text()).toBe("caught: no such widget");
      expect(res.headers.get("WWW-Authenticate")).toBeNull();
    });
  });
});

describe("express adapter — augmented createAuth", () => {
  // No-credential requests exercise the full mount path — construct,
  // middleware(), challenge — without touching the network: Bearer
  // only consults JWKS once a token is actually presented.
  it("middleware() mounts app-wide and challenges per RFC 6750", async () => {
    const auth = createExpressAuth({
      issuer: "https://issuer.example",
      resource: "https://api.example",
    });
    const app = express();
    app.use(auth.middleware());
    let ranHandler = false;
    app.get("/me", (_req, res) => {
      ranHandler = true;
      res.send("nope");
    });
    app.use(auth.errorHandler());

    await withServer(app, async (baseUrl) => {
      const res = await fetch(`${baseUrl}/me`);
      expect(res.status).toBe(401);
      expect(res.headers.get("WWW-Authenticate")).toContain("Bearer");
      expect(ranHandler).toBe(false);
    });
  });

  it("middleware() mounts per-route, leaving others public", async () => {
    const auth = createExpressAuth({
      issuer: "https://issuer.example",
      resource: "https://api.example",
    });
    const app = express();
    app.get("/public", (_req, res) => {
      res.send("public");
    });
    app.get("/private", auth.middleware(), (_req, res) => {
      res.send("never");
    });
    app.use(auth.errorHandler());

    await withServer(app, async (baseUrl) => {
      expect((await fetch(`${baseUrl}/public`)).status).toBe(200);
      expect((await fetch(`${baseUrl}/private`)).status).toBe(401);
    });
  });

  it("forwards the bundle surface — resource is the constructed identifier", () => {
    const auth = createExpressAuth({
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
      expect(() => createExpressAuth()).toThrow(/resource is required/);
    } finally {
      if (resource !== undefined) process.env.KEYCARD_RESOURCE = resource;
    }
  });
});

describe("express adapter — route-level middleware", () => {
  it("protects one route while leaving others public", async () => {
    const auth = createAuth<User>();
    const app = express();
    app.get("/public", (_req, res) => {
      res.type("text/plain").send("public");
    });
    app.get("/private", authenticate(bind(auth, [schemeThatSucceeds()])), (_req, res) => {
      res.type("text/plain").send(auth.subject().id);
    });

    await withServer(app, async (baseUrl) => {
      const [pub, priv] = await Promise.all([
        fetch(`${baseUrl}/public`).then((r) => r.text()),
        fetch(`${baseUrl}/private`).then((r) => r.text()),
      ]);
      expect(pub).toBe("public");
      expect(priv).toBe("a1");
    });
  });

  it("leaves public routes untouched when scheme fails on a protected one", async () => {
    const auth = createAuth<User>();
    const app = express();
    app.get("/public", (_req, res) => {
      res.type("text/plain").send("public");
    });
    app.get("/private", authenticate(bind(auth, [schemeThatFails("api")])), (_req, res) => {
      res.send("never");
    });

    await withServer(app, async (baseUrl) => {
      const pub = await fetch(`${baseUrl}/public`);
      const priv = await fetch(`${baseUrl}/private`);
      expect(pub.status).toBe(200);
      expect(priv.status).toBe(401);
    });
  });
});

describe("express adapter — per-mount options", () => {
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
    const app = express();
    app.use(authenticate(recording, { scope: ["admin:write"] }));
    app.get("/x", (_req, res) => {
      res.send("ok");
    });
    await withServer(app, async (baseUrl) => {
      await fetch(`${baseUrl}/x`);
    });
    expect(seen).toEqual({ scope: ["admin:write"] });
  });
});
