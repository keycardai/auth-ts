# @keycardai/auth

`@keycardai/auth` protects your APIs and MCPs using token-based authentication,
powered by [Keycard](https://www.keycard.ai/).

Token-based authentication allows your API or MCP to verify which person or
agent is making a request and what permissions they have, without having to
implement authentication and authorization flows.  Those flows are delegated to
Keycard, which authenticates the person (using a password or passkey, for
example) and the agent (using a secret or public-key cryptography), evaluates
policy, and obtains approval as needed.  Once authorized, Keycard issues an
access token, which is presented by the agent when making API requests or tool
calls.

Access tokens are short-lived, and scoped only to the permissions necessary.
This follows the principle of least privilege, reducing the risk posed by
credential theft when using passwords and API keys, which are broadly scoped
and long-lived.

This package automatically adds support to your API or MCP for authenticating
bearer tokens and high-security proof-of-possession tokens, which are issued
using OAuth 2.0.  It also adds support for emerging AI-native protocols such as
AAuth.  This broad support for any token-based mechanism ensures your app is
compatible with both current and future standards.

## Getting Started

Install the package:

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
