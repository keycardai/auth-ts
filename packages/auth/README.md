# @keycardai/auth

[`@keycardai/auth`](.) is used to authenticate and authorize access to APIs
and MCPs.

[Keycard](https://www.keycard.ai/) provides a security token service (STS) that
authenticates people and agents - acting autonomously or on behalf of a person -
and authorizes access to APIs and MCPs (collectively known as resources).  This
package is used to build APIs and MCPs that are protected by Keycard.

Keycard issues access tokens that are ephemeral and scoped only to the
permissions necessary.  This follows the principle of least privilege, reducing
the risk posed by stolen over-scoped, long-lived credentials.  When elevated
permissions are required, authorization can be challenged dynamically at
run-time, with Keycard orchestrating human-in-the-loop approval flows.  These
flows can be in-band, when a user is interacting directly with a chat bot, or
out-of-band, when agents are operating autonomously in the background.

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
