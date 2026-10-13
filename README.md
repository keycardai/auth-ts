# Keycard Auth

> Seamless authentication for TypeScript.

Keycard Auth is an HTTP authentication framework built on top of web standards
for flexibility and composability.  It is designed around a simple
challenge-response model that supports an ecosystem of authentication schemes
implemented as plugins.

Keycard Auth can be used for for everything from:

  - Traditional user-based login flows, authenticating people using passwords,
    passkeys, social login, and enterprise SSO.
  - API authentication using access tokens issued via standard protocols such
    as OAuth 2.0 and AAuth, including proof-of-possession for high-security
    environments.
  - AI agent authentication and run-time authorization, ensuring agents have
    only the permissions needed to perform their task and revert to zero
    standing privileges upon completion.

## Getting Started

Install the main [`@keycardai/auth`](./packages/auth) package:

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

Bun.serve({
  port: 3000,
  fetch: auth.authenticate((req) => {
    const subject = auth.subject();
    return new Response(`Hello, ${subject.name || subject.id}!`);
  })
});
```

## Frameworks

- [@keycardai/h3-auth](./frameworks/h3) - Adapter for use with [H3](https://h3.dev/).

## Schemes

- [@keycardai/auth-http-bearer](./packages/http-bearer) - HTTP Bearer scheme.
