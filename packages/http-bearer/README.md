# @keycardai/auth-http-bearer

## Getting Started

> [!TIP]
> Most applications should use [`@keycardai/auth`](https://github.com/keycardai/auth-ts/tree/main/packages/auth),
> which is a higher-level wrapper around this package.

```sh
npm install @keycardai/auth-http-bearer
```

Protect your API using the bearer scheme.

```js
import { createAuth } from '@keycardai/auth-core';
import { bearer } from '@keycardai/auth-http-bearer';

const auth = createAuth<User>();
const scheme = bearer({
  verify: async (token) => db.userByToken(token),  // returns User | null
});

export default auth.authenticate([scheme], async (req) => {
  const subject = auth.subject();
  return new Response(`Hello, ${subject.name || subject.id}!`);
});
```
