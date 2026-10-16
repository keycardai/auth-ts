import { createAuth } from '@keycardai/auth';

const PORT = Number(process.env["PORT"] ?? 3000);

const auth = createAuth();

Bun.serve({
  port: PORT,
  fetch: auth.authenticate((req) => {
    const subject = auth.subject();
    return new Response(`Hello, ${subject.name || subject.id}!`);
  }),
});

console.log(`Listening on http://localhost:${PORT}`);
