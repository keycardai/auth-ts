# srvx / API Key Example

API key authentication with `@keycardai/auth-core` and
`@keycardai/auth-http-bearer`: clients send locally issued keys as
Bearer tokens (RFC 6750), verified against the app's own store. For
tokens issued by an identity provider rather than the app itself, see
the bearer example.

$ pnpm install && pnpm build   # repository root — builds the linked packages
$ npm install
$ npm start

Then:

$ curl -i http://localhost:3000
→ 401 with `WWW-Authenticate: Bearer realm="example"`

$ curl -i -H "Authorization: Bearer ak_sunshine" http://localhost:3000
→ 200 "Hello, Alice!"

$ curl -i -H "Authorization: Bearer ak_wrong" http://localhost:3000
→ 401 with `WWW-Authenticate: Bearer realm="example", error="invalid_token", ...`
