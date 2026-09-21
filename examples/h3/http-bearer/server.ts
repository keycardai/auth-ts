import { H3, serve } from "h3";
import { authenticate } from '@keycardai/h3-auth';
import { createAuth } from '@keycardai/auth';

process.loadEnvFile();

const auth = createAuth({
  issuer: process.env["KEYCARD_ISSUER"],
  audience: process.env["KEYCARD_CLIENT_ID"],
})

const app = new H3();

app.use("/.well-known/oauth-protected-resource/**", (event) => {
  return {
    resource: "http://localhost:3000/"
  }
});

app.use(authenticate(auth));

const PLATONIC = [4, 6, 8, 12, 20];

app.get("/", (event) => {
  const subject = auth.getSubject();
  const context = auth.getContext();

  const sides = 6;
  if (!PLATONIC.includes(sides) && !context.scope.includes('roll:non-platonic')) {
    auth.requireScope(['roll:non-platonic']);
  }

  const result = 1 + Math.floor(Math.random() * sides);
  return `Hello ${subject.name || subject.id}, 🎲 you rolled a ${result}!`;
});

// curl -v http://localhost:3080
// curl -v -H "Authorization: Bearer YOUR_TOKEN" http://localhost:3080
app.get("/roll/:sides", (event) => {
  const subject = auth.getSubject();
  const context = auth.getContext();

  const sides = parseInt(event.context.params.sides);
  if (!PLATONIC.includes(sides) && !context.scope.includes('roll:non-platonic')) {
    auth.requireScope(['roll:non-platonic']);
  }

  const result = 1 + Math.floor(Math.random() * sides);
  return `Hello ${subject.name || subject.id}, 🎲 you rolled a ${result}!`;
});

serve(app, { port: 3000 });
