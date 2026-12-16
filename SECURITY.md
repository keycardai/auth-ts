# Security policy

Keycard Auth decides who is allowed through an application's front door. A flaw in these packages is a flaw in someone's authorization boundary, so we treat reports here as high priority and we would rather hear about a maybe than miss a real one.

## Reporting a vulnerability

Do not open a public issue, pull request, or discussion for a security problem.

Use either channel:

- **GitHub private vulnerability reporting (preferred).** Go to the Security tab of this repository and open a private advisory. This keeps the report and our triage in one place.
- **Email security@keycard.ai.** If you want to encrypt, say so in a first message with no details and we will send you a key.

You do not need a working exploit to report something. A clear description of the flawed logic is enough.

Before you write it up, the platform's security model, token lifetimes, encryption scheme and threat model are documented in the [security architecture reference](https://docs.keycard.ai/reference/security-architecture/). It will tell you which behaviours are deliberate.

## What to include

The more of this you have, the faster we can act:

- Which package and version (for example @keycardai/auth-core)
- Runtime and version (Node.js, Bun, Deno, Cloudflare Workers, ...) and the framework adapter and its version, if any
- What an attacker gains: which token, whose data, which scope they should not have had
- The smallest reproduction you can manage, ideally a script or a failing test
- Whether the issue needs a specific configuration or middleware order, and which

Please test against a zone you control. Do not probe other tenants' zones or use credentials that are not yours.

## What happens next

| Stage | Our commitment |
| --- | --- |
| Acknowledgement | Within 3 business days |
| Initial assessment and severity | Within 10 business days |
| Fix or documented mitigation | Target 30 days for high and critical severity |

If we conclude something is not a vulnerability we will explain the reasoning, and you are welcome to argue with it.

## Scope

### In scope for this repository

Anything that lets a caller obtain, keep, or use authority it should not have. Concretely:

- **Authentication bypass.** A request reaching a protected handler without a scheme having authenticated it, or with a subject the scheme did not establish.
- **Scheme handling.** A credential accepted by the wrong scheme, a failed or ambiguous result from one scheme treated as success, or scheme ordering that a reasonable reader would expect to be safe but is not.
- **Challenges and errors.** WWW-Authenticate challenges or error responses that leak credentials or internal state, or that point a client at the wrong issuer or resource.
- **Token validation.** Accepting an expired, unsigned, or wrong-algorithm token. Failing to check aud, iss, or the resource indicator. JWKS handling that trusts the wrong key.
- **Credential exposure.** Credentials, access tokens, or refresh tokens appearing in logs, stack traces, error responses, or a serialized request object.
- **Framework adapters.** An adapter that changes the request between authentication and the handler, or lets a handler run after authentication failed.
- **Insecure defaults.** A configuration that most users will reach for and that is weaker than it appears.

### Report to us, but not as a repository advisory

Issues in the hosted platform, the zone gateway, Keycard STS, Vault, or the Console, are not defects in this source tree. Email security@keycard.ai and say it concerns the hosted service. We will route it and keep you updated the same way.

### Out of scope

- Findings that presuppose an already-compromised host, root access, or a client secret the attacker somehow holds
- Documented design choices, unless you can show one is exploitable. Token lifetimes, refresh token reuse, and the fifteen minute data encryption key cache are described in the security architecture reference and were chosen deliberately
- Vulnerabilities in dependencies with no exploitable path through these packages. Report those upstream, and tell us so we can pin or patch
- Missing security headers or TLS configuration on documentation sites, with no demonstrated impact
- Rate limiting or resource exhaustion without a concrete, realistic attack
- Scanner output, including npm audit results, with no analysis of exploitability
- Social engineering of Keycard staff, contributors, or customers

## Supported versions

These packages are pre-1.0 (0.0.x) and their APIs can change between releases.

Security fixes land on the latest published release of each package. We do not backport to earlier releases. If you are pinned to an older release and cannot move, say so in your report and we will discuss options with you.

## Coordinated disclosure

We do not currently run a paid bug bounty.

**Safe harbour.** If you make a good-faith effort to follow this policy, we will not pursue or support legal action against you. Good faith means you do not access, modify, or exfiltrate data belonging to anyone else, you do not degrade the service for other users, you stop at the point where you have demonstrated the problem, and you give us a reasonable chance to fix it before going public.

## Regulatory reporting

Keycard Labs, Inc. may be obliged under Article 14 of Regulation (EU) 2024/2847, the EU Cyber Resilience Act, to notify ENISA and a national CSIRT within 24 hours of becoming aware that a vulnerability in one of our products is being actively exploited.

Those notifications describe the vulnerability and the affected products. They do not include your identity or contact details unless you ask us to name you. If a report you send us triggers this obligation, we will tell you that it did.

## Contact

- Security reports: security@keycard.ai
- Everything else: support@keycard.ai
