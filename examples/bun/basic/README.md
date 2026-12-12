# Bun / Basic Example

HTTP Basic authentication (RFC 7617) with `@keycardai/auth-core` and
`@keycardai/auth-http-basic` on `Bun.serve`.

$ pnpm install && pnpm build   # repository root — builds the linked packages
$ bun install
$ bun run server.ts

(The `overrides` entry in package.json points the scheme's
`@keycardai/auth-core` peer at the local package, so `bun install`
doesn't consult the registry for it.)

Then:

$ curl -i http://localhost:3000
→ 401 with `WWW-Authenticate: Basic realm="example"`

$ curl -i -u alice:sunshine http://localhost:3000
→ 200 "Hello, Alice!"
