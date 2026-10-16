import { createAuth } from '@keycardai/auth';

const auth = createAuth();

export default auth.authenticate((req) => {
  const subject = auth.subject();
  return new Response(`Hello, ${subject.name || subject.id}!`);
});
