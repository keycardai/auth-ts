# @keycardai/auth-http-basic

[`@keycardai/auth-http-basic`](https://github.com/keycardai/auth-ts/tree/main/packages/http-basic)
implements the Basic HTTP authentication scheme (RFC 7617) for the Keycard
Auth framework.

The client sends `Authorization: Basic <base64(username:password)>`; the
scheme decodes the credentials and resolves them to a subject through a
user-supplied `verify` callback. Basic is useful for local development,
internal tooling, and legacy integrations — in production, prefer Bearer
(RFC 6750) over the network.

## Getting Started

```ts
import { createAuth } from "@keycardai/auth-core";
import { basic } from "@keycardai/auth-http-basic";

type User = { id: string; username: string };

const auth = createAuth<User>();

const scheme = basic<User>({
  realm: "example",
  charset: "UTF-8", // decode (and advertise) UTF-8 credentials; default is Latin-1
  verify: async (username, password) => {
    const user = await db.verifyPassword(username, password); // User | null
    return user ? { subject: user } : null;
  },
});

export default auth.authenticate([scheme], async (req) => {
  return Response.json(auth.subject());
});
```

Failed requests are answered with a `WWW-Authenticate: Basic realm="..."`
challenge; syntactically malformed credentials are a 400, rejected
credentials a 401.
