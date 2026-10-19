import { Hono } from 'hono'
import { createAuth } from '@keycardai/hono-auth';

const app = new Hono()
const auth = createAuth()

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

export default app
