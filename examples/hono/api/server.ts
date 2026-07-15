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

app.get('/', (c) => c.text('Hono!'))

serve(app)
