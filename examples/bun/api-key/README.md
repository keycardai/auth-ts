# Bun / API Key Example

API key authentication with `@keycardai/auth-core` and
`@keycardai/auth-http-bearer` on `Bun.serve`: clients send locally
issued keys as Bearer tokens (RFC 6750), verified against the app's own
store. For tokens issued by an identity provider rather than the app
itself, see the bearer example.

$ pnpm install && pnpm build   # repository root — builds the linked packages
$ bun install
$ bun run server.ts

(The `overrides` entry in package.json points the scheme's
`@keycardai/auth-core` peer at the local package, so `bun install`
doesn't consult the registry for it.)

Then:

$ curl -i http://localhost:3000
→ 401 with `WWW-Authenticate: Bearer realm="example"`

$ curl -i -H "Authorization: Bearer ak_sunshine" http://localhost:3000
→ 200 "Hello, Alice!"

$ curl -i -H "Authorization: Bearer ak_wrong" http://localhost:3000
→ 401 with `WWW-Authenticate: Bearer realm="example", error="invalid_token", ...`
