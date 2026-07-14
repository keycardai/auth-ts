import { H3, serve } from "h3";
import { authenticate } from '@keycardai/h3-auth';
import { createAuth } from '@keycardai/auth';

process.loadEnvFile();

const auth = createAuth({
  issuer: process.env["KEYCARD_ISSUER"],
  audience: process.env["KEYCARD_CLIENT_ID"],
})

const app = new H3();

app.use(authenticate(auth));

// curl -v -H "Authorization: Bearer YOUR_TOKEN" http://localhost:3080
app.get("/", (event) => {
  return { message: "⚡️ Tadaa!" };
});

serve(app, { port: 3080 });
