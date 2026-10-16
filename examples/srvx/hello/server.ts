import { serve } from 'srvx';
import { createAuth } from '@keycardai/auth';

process.loadEnvFile();

const PORT = Number(process.env["PORT"] ?? 3000);

const auth = createAuth();

serve({
  port: PORT,
  fetch: auth.authenticate((req) => {
    const subject = auth.subject();
    return new Response(`Hello, ${subject.name || subject.id}!`);
  }),
});
