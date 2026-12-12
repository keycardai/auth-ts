import { createAuth } from '@keycardai/auth-core';
import { basic } from '@keycardai/auth-http-basic';

type User = { id: string; username: string; name: string };

// Mock user database. A real deployment would query a store here —
// and compare password *hashes*, never plaintext.
const db: Record<string, User & { password: string }> = {
  alice: { id: '1', username: 'alice', name: 'Alice', password: 'sunshine' },
  bob: { id: '2', username: 'bob', name: 'Bob', password: 'monkey' },
  carol: { id: '3', username: 'carol', name: 'Carol', password: 'dragon' },
};

const PORT = Number(process.env["PORT"] ?? 3000);

const auth = createAuth<User>();

const scheme = basic<User>({
  realm: 'example',
  verify: async (username, password) => {
    const record = db[username];
    if (!record || record.password !== password) return null;
    return { subject: { id: record.id, username: record.username, name: record.name } };
  },
});

Bun.serve({
  port: PORT,
  fetch: auth.authenticate([scheme], async () => {
    return new Response(`Hello, ${auth.subject().name}!`);
  }),
});

console.log(`Listening on http://localhost:${PORT}`);
