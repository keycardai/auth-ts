# Deno / API Key Example

API key authentication with `@keycardai/auth-core` and
`@keycardai/auth-http-bearer` on `Deno.serve`: clients send locally
issued keys as Bearer tokens (RFC 6750), verified against the app's own
store. For tokens issued by an identity provider rather than the app
itself, see the bearer example.

The import map in deno.json resolves the packages straight from the
monorepo's built output, so build the workspace first:

$ pnpm install && pnpm build   # repository root — builds the imported packages
$ deno task start

Then:

$ curl -i http://localhost:3000
→ 401 with `WWW-Authenticate: Bearer realm="example"`

$ curl -i -H "Authorization: Bearer ak_sunshine" http://localhost:3000
→ 200 "Hello, Alice!"

$ curl -i -H "Authorization: Bearer ak_wrong" http://localhost:3000
→ 401 with `WWW-Authenticate: Bearer realm="example", error="invalid_token", ...`
