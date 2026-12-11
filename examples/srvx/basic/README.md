# srvx / Basic Example

HTTP Basic authentication (RFC 7617) with `@keycardai/auth-core` and
`@keycardai/auth-http-basic`.

$ npm start

Then:

$ curl -i http://localhost:3000
→ 401 with `WWW-Authenticate: Basic realm="example"`

$ curl -i -u alice:sunshine http://localhost:3000
→ 200 "Hello, Alice!"
