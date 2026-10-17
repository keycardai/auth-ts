import { H3, serve } from "h3";
import { createAuth } from '@keycardai/h3-auth';

process.loadEnvFile();

const app = new H3();
const auth = createAuth();

app.use("/.well-known/oauth-protected-resource/**", (event) => {
  return {
    resource: "http://localhost:3000/"
  }
});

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
