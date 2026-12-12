# @keycardai/auth-http-bearer

[`@keycardai/auth-http-bearer`](https://github.com/keycardai/auth-ts/tree/main/packages/http-bearer)
provides a scheme that authenticates bearer tokens ([RFC 6750](https://www.rfc-editor.org/info/rfc6750/)) in HTTP requests.

Bearer tokens are issued to agents by an OAuth 2.0 authorization server, such as
[Keycard](https://www.keycard.ai/). The agent uses the token to access a
protected API or MCP.

## Getting Started

> [!TIP]
> Most applications should use [`@keycardai/auth`](https://github.com/keycardai/auth-ts/tree/main/packages/auth),
> which is a higher-level wrapper around this package.

```sh
npm install @keycardai/auth-http-bearer
```

Protect your API using the bearer scheme.

```ts
import { createAuth } from '@keycardai/auth-core';
import { bearer } from '@keycardai/auth-http-bearer';

type User = { id: string; name: string };

const auth = createAuth<User>();
const scheme = bearer({
  verify: async (token) => {
    const user = await db.userByToken(token); // User | null
    return user ? { subject: user } : null;
  },
});

export default auth.authenticate([scheme], async (req) => {
  const subject = auth.subject();
  return new Response(`Hello, ${subject.name || subject.id}!`);
});
```
