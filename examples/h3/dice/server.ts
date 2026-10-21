import { H3, serve, fromWebHandler } from "h3";
import { createAuth } from '@keycardai/h3-auth';
import { wellKnown } from '@keycardai/well-known';

const app = new H3();
const auth = createAuth();
const wk = wellKnown();

app.use("/.well-known/oauth-protected-resource/**", fromWebHandler(wk.oauthProtectedResource()));

app.use(auth.middleware({ scope: ['roll'] }));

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
