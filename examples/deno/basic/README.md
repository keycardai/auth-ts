# Deno / Basic Example

HTTP Basic authentication (RFC 7617) with `@keycardai/auth-core` and
`@keycardai/auth-http-basic` on `Deno.serve`.

The import map in deno.json resolves the packages straight from the
monorepo's built output, so build the workspace first:

$ pnpm install && pnpm build   # repository root — builds the imported packages
$ deno task start

Then:

$ curl -i http://localhost:3000
→ 401 with `WWW-Authenticate: Basic realm="example"`

$ curl -i -u alice:sunshine http://localhost:3000
→ 200 "Hello, Alice!"
