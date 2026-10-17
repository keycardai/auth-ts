import express from 'express';
import { createAuth } from '@keycardai/express-auth';

process.loadEnvFile();

const auth = createAuth();

const app = express();

// RFC 9728 protected resource metadata — public by construction, so
// registered ahead of the auth middleware.
app.get('/.well-known/oauth-protected-resource{/*path}', (req, res) => {
  res.json({
    resource: 'http://localhost:3000/'
  });
});

app.use(auth.middleware());

const PLATONIC = [4, 6, 8, 12, 20];

// curl -v http://localhost:3000/roll/6
// curl -v -H "Authorization: Bearer YOUR_TOKEN" http://localhost:3000/roll/7
app.get('/roll/:sides', (req, res) => {
  const subject = auth.subject();

  const sides = parseInt(req.params.sides);
  if (!PLATONIC.includes(sides)) {
    auth.requireScope(['roll:non-platonic']);
  }

  const result = 1 + Math.floor(Math.random() * sides);
  res.send(`Hello ${subject.name || subject.id}, 🎲 you rolled a ${result}!`);
});

// Translates AuthError thrown from handlers (requireScope above) into
// the winning scheme's challenge — must come after routes.
app.use(auth.errorHandler());

app.listen(3000);
