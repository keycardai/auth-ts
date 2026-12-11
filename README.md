# Keycard Auth

> Seamless authentication and authorization for TypeScript.

Keycard Auth is an HTTP authentication framework built on top of web standards
for flexibility and composability.  It is designed around a simple
challenge-response model that supports an ecosystem of authentication schemes
implemented as plugins.

Keycard Auth can be used for everything from:

  - Traditional user-based login flows, authenticating people using passwords,
    passkeys, social login, and enterprise SSO.
  - API authentication using access tokens issued via standard protocols such
    as OAuth 2.0 and AAuth, including proof-of-possession for high-security
    environments.
  - AI agent authentication and run-time authorization, ensuring agents have
    only the permissions needed to perform their task and revert to zero
    standing privileges upon completion.

## Getting Started

Install the main [`@keycardai/auth`](https://github.com/keycardai/auth-ts/tree/main/packages/auth)
package:

```sh
npm install @keycardai/auth
```

Protect your API or MCP with [Keycard](https://www.keycard.ai/):

```js
import { createAuth } from '@keycardai/auth';

const auth = createAuth({
  issuer: process.env["KEYCARD_ISSUER"],
  resource: process.env["KEYCARD_RESOURCE"],
});

export default auth.authenticate((req) => {
  const subject = auth.subject();
  return new Response(`Hello, ${subject.name || subject.id}!`);
});
```

## Frameworks

Keycard Auth is built around the [WHATWG](https://whatwg.org/) [Fetch](https://fetch.spec.whatwg.org/)
standard, a low-level API that relies on a `fetch` handler which takes a
`Request` argument and returns a `Response`.  This API works across many
JavaScript runtimes, including [Node.js](https://nodejs.org/), [Bun](https://bun.com/),
and [Cloudflare Workers](https://www.cloudflare.com/products/workers/).

Framework-specific packages take this composable primitive and adapt it to
handler and middleware conventions used when building apps.

- [@keycardai/h3-auth](https://github.com/keycardai/auth-ts/tree/main/frameworks/h3) - Adapter for use with [H3](https://h3.dev/).

## Schemes

- [@keycardai/auth-http-bearer](https://github.com/keycardai/auth-ts/tree/main/packages/http-bearer) - HTTP Bearer scheme.

## Development

Use pnpm 9.15.0 (pinned in `package.json`) from the repository root:

```sh
pnpm install
pnpm build
pnpm typecheck
pnpm run test --run
pnpm lint
```

Use `workspace:^` for dependencies and peer dependencies on sibling
`@keycardai/*` packages. pnpm rewrites those ranges to caret ranges on publish.
