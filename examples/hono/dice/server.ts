import { serve } from '@hono/node-server'
import { Hono } from 'hono'
import { createAuth } from '@keycardai/hono-auth';

process.loadEnvFile();

const auth = createAuth({
  issuer: process.env["KEYCARD_ISSUER"],
  resource: process.env["KEYCARD_RESOURCE"],
})

const app = new Hono()
app.use(auth.middleware())

const PLATONIC = [4, 6, 8, 12, 20];

app.get('/roll/:sides', (c) => {
  const subject = auth.subject();

  const sides = parseInt(c.req.param('sides'));
  if (!PLATONIC.includes(sides)) {
    auth.requireScope(['roll:non-platonic']);
  }

  const result = 1 + Math.floor(Math.random() * sides);
  return c.text(`Hello ${subject.name || subject.id}, 🎲 you rolled a ${result}!`)
})

serve(app)
