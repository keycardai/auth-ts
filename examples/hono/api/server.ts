import { serve } from '@hono/node-server'
import { Hono } from 'hono'
import { authenticate } from '@keycardai/hono-auth';
import { createAuth } from '@keycardai/auth';

process.loadEnvFile();

const auth = createAuth({
  issuer: process.env["KEYCARD_ISSUER"],
  audience: process.env["KEYCARD_CLIENT_ID"],
})

const app = new Hono()
app.use(authenticate(auth))

const PLATONIC = [4, 6, 8, 12, 20];

app.get('/roll/:sides', (c) => {
  const subject = auth.getSubject();
  const context = auth.getContext();

  const sides = parseInt(c.req.param('sides'));
  if (!PLATONIC.includes(sides) && !context.scope.includes('roll:non-platonic')) {
    auth.requireScope(['roll:non-platonic']);
  }

  const result = 1 + Math.floor(Math.random() * sides);
  return c.text(`Hello ${subject.name || subject.id}, 🎲 you rolled a ${result}!`)
})

serve(app)
