import { createAuth } from '@keycardai/auth';

const PORT = Number(process.env["PORT"] ?? 3000);

const auth = createAuth({
  issuer: process.env["KEYCARD_ISSUER"],
  resource: process.env["KEYCARD_RESOURCE"],
});

const hello = auth.authenticate((req) => {
  const subject = auth.subject();
  return new Response(`Hello, ${subject.name || subject.id}!`);
});

// curl -v http://localhost:3000
// curl -v -H "Authorization: Bearer YOUR_TOKEN" http://localhost:3000
Bun.serve({
  port: PORT,
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/.well-known/oauth-protected-resource")) {
      return Response.json({
        resource: `http://localhost:${PORT}/`
      });
    }
    return hello(req);
  },
});

console.log(`Listening on http://localhost:${PORT}`);
