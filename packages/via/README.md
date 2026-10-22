# @keycardai/auth-via

[`@keycardai/auth-via`](.) composes token-based authentication schemes against a
single identity provider (IdP) or authorization server (AS).

This has the effect of delegating authentication and authorization from your
APIs and MCPs (also known as resources) to the configured AS.  The AS prompts
the user to sign in, obtains consent, and issues an access token.  The access
token is presented by an agent to your API or MCP, verified by this package, and
authorized as needed by resource-specific policy.

## Getting Started

> [!TIP]
> Most applications should use [`@keycardai/auth`](https://github.com/keycardai/auth-ts/tree/main/packages/auth),
> which is a higher-level wrapper around this package.

Install the package:

```sh
npm install @keycardai/auth-via
```

Protect your API or MCP with the configured AS and schemes.

```ts
import { createAuth } from '@keycardai/auth-core';
import { via } from '@keycardai/auth-via';
import type {
  AuthContext,
  Entity,
} from '@keycardai/auth-via';

const auth = createAuth<Entity, AuthContext>();

Bun.serve({
  port: 3000,
  fetch: auth.authenticate(
    via({
      issuer: 'https://id.example.com',
      resource: 'https://api.example.com',
      schemes: ['bearer', 'dpop', 'aauth'],
    }), (req) => {
      const subject = auth.subject();
      return new Response(`Hello, ${subject.name || subject.id}!`);
    }
  )
});
```
