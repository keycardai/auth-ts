import { createAuth } from '@keycardai/auth-core';
import { basic } from '@keycardai/auth-http-basic';

type User = { username: string };

const auth = createAuth<User>();

const scheme = basic<User>({
  realm: 'example',
  verify: async (username, password) => {
    if (username === 'admin' && password === 'letmein') {
      return { subject: { username } };
    }
    return null;
  },
});

export default auth.authenticate([scheme], async () => {
  return new Response(`Hello, ${auth.subject().username}!`);
});
