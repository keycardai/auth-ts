import { Hono } from 'hono'
import { mount } from 'hono/mount'
import { createAuth } from '@keycardai/hono-auth';
import { wellKnown } from '@keycardai/well-known';

const app = new Hono()
const auth = createAuth()
const wk = wellKnown()

// `replaceRequest: false` passes the request through unrewritten:
// mount's default strips the mount path from the URL, which would
// defeat the handler's derivation of the resource identifier from
// the request.
app.all('/.well-known/oauth-protected-resource/*', mount(wk.oauthProtectedResource(), {
  replaceRequest: false,
}))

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
