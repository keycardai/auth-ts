# @keycardai/h3-auth

> Seamless authentication and authorization for H3.

`@keycardai/h3-auth` brings the power of `@keycardai/auth` to [H3](https://h3.dev/).
It adapts the core web standard primitives for use with H3 routing and
middleware, enabling dynamic challenge-response authentication and authorization
in your H3 apps.

## Getting Started

Install the package:

```sh
npm install @keycardai/h3-auth
```

Protect your API with [Keycard](https://www.keycard.ai/):

```js
import { H3, serve } from "h3";
import { createAuth } from '@keycardai/h3-auth';

const app = new H3();
const auth = createAuth();

app.use(auth.middleware());

const PLATONIC = [4, 6, 8, 12, 20];

app.get("/roll/:sides", (event) => {
  const subject = auth.subject();

  const sides = parseInt(event.context.params.sides);
  if (!PLATONIC.includes(sides)) {
    auth.requireScope(['roll:non-platonic']);
  }

  const result = 1 + Math.floor(Math.random() * sides);
  return `Hello ${subject.name || subject.id}, 🎲 you rolled a ${result}!`;
});

serve(app, { port: 3000 });
```
