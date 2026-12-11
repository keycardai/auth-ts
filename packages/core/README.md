# @keycardai/auth-core

[`@keycardai/auth-core`](https://github.com/keycardai/auth-ts/tree/main/packages/core)
implements the core authentication logic of the Keycard Auth framework.

This package authenticates a request using one or more schemes, and is fully
generic as to the type of subject being authenticated and the context that
authentication establishes.

## Getting Started

> [!TIP]
> Most applications should use [`@keycardai/auth`](https://github.com/keycardai/auth-ts/tree/main/packages/auth),
> which is a higher-level wrapper around this package that moves authentication
> flows from your app, API, or MCP to an identity provider (IdP), such as
> [Keycard](https://www.keycard.ai/).

## Runtime Notes

The auth context accessors are backed by `AsyncLocalStorage`
(`node:async_hooks`), available natively on Node.js, Deno, and Bun. On
Cloudflare Workers, enable the
[`nodejs_compat`](https://developers.cloudflare.com/workers/runtime-apis/nodejs/asynclocalstorage/)
(or `nodejs_als`) compatibility flag.
