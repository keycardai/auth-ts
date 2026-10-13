import { createAuth } from '@keycardai/auth';

const PORT = Number(process.env["PORT"] ?? 3000);

const auth = createAuth({
  issuer: process.env["KEYCARD_ISSUER"],
  resource: process.env["KEYCARD_RESOURCE"],
});

// curl -v http://localhost:3000
// curl -v -H "Authorization: Bearer YOUR_TOKEN" http://localhost:3000
Bun.serve({
  port: PORT,
  fetch: auth.authenticate((req) => {
    const subject = auth.subject();
    return new Response(`Hello, ${subject.name || subject.id}!`);
  }),
});

console.log(`Listening on http://localhost:${PORT}`);
