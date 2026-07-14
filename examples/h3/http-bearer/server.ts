import { H3, serve } from "h3";
import { authenticate } from '@keycardai/h3-auth';
import { createAuth } from '@keycardai/auth-core';
import { bearer } from '@keycardai/auth-http-bearer';

type User = { id: string; email: string; roles: string[] }
const auth = createAuth<User>();

const app = new H3();

async function verifyBearer(token) {
  console.log("verify bearer...");
  console.log(token);
};

app.use(authenticate(auth, [
  bearer({ verify: verifyBearer })
]));

// curl -v -H "Authorization: Bearer YOUR_TOKEN" http://localhost:3080
app.get("/", (event) => {
  return { message: "⚡️ Tadaa!" };
});

serve(app, { port: 3080 });
