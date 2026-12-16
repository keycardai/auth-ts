import { createAuth } from '@keycardai/auth-core';
import { bearer } from '@keycardai/auth-http-bearer';

type User = { id: string; username: string; name: string };

// Mock API key database, keyed by the key itself. A real deployment
// would query a store here — and look up by key *hash*, never
// plaintext. (A Map, not an object literal: an object lookup would
// match prototype members like "constructor", authenticating junk.)
// These keys are issued locally by this app; for tokens issued by an
// identity provider, see the bearer example.
const db = new Map<string, User>([
  ['ak_sunshine', { id: '1', username: 'alice', name: 'Alice' }],
  ['ak_monkey', { id: '2', username: 'bob', name: 'Bob' }],
  ['ak_dragon', { id: '3', username: 'carol', name: 'Carol' }],
]);

const PORT = Number(process.env["PORT"] ?? 3000);

const auth = createAuth<User>();

const scheme = bearer<User>({
  realm: 'example',
  verify: async (token) => {
    const user = db.get(token);
    return user ? { subject: user } : null;
  },
});

Bun.serve({
  port: PORT,
  fetch: auth.authenticate([scheme], async () => {
    return new Response(`Hello, ${auth.subject().name}!`);
  }),
});

console.log(`Listening on http://localhost:${PORT}`);
