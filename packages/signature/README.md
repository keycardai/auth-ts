# @keycardai/auth-signature

HTTP Message Signature (RFC 9421) proof of possession as `@keycardai/auth-core`
schemes.

## Two key discoveries, two schemes

`signature` (`src/signature.ts`) is the key-first half: the sender
conveys its public key in the `Signature-Key` header
(draft-hardt-httpbis-signature-key) and proves possession by signing the
request. Nothing else need be presented, which is what makes it usable for
bootstrap — a fresh key can prove itself with no prior credential. The subject
is the proven key; what it means is the deployment's `verify` callback's
business. AAuth's presentation profile builds on this mechanism.

The token-first half is the `HTTPSig` authorization scheme of
draft-richer-oauth-signature: an access token presented in
`Authorization: HTTPSig`, the request signed with a key discovered from the
token's `cnf` confirmation rather than from a header. That is a scheme in its
own right and is what the `httpsig` export is reserved for; it shares this
package's RFC 9421 machinery but owns its coverage profile (`@method`,
`@target-uri`, and the `authorization` header itself), key discovery, and
freshness policy (a signature nonce with replay tracking). The names say which
half you are mounting.
