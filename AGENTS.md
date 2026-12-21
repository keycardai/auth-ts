# Repository conventions

Commits use scoped Conventional Commits, such as `fix(auth-core): handle empty input`. The scope is the package name without `@keycardai/` and comes from the package's `.cz.toml` bump pattern, not its directory name. The only current scope is `auth-core` in `packages/core`.

The bump pattern counts scoped `feat`, `fix`, `refactor`, `perf`, and `revert` commits. It does not count `docs`, `test`, `build`, `ci`, `chore`, or unscoped commits. For a 0.x package, `!` after the scope on a version-bumping type or a scoped `BREAKING CHANGE(<scope>):` footer bumps the minor version. An unscoped `BREAKING CHANGE:` footer does not count.

Each commit and PR changes one package at a time. By default, the squash commit subject on `main` comes from the commit subject for a single-commit PR and from the PR title for a multi-commit PR. Both the commit subject and the PR title use scoped Conventional Commit headers, with a bumping type when the change should release. Only the scoped package counts the commit. The anchored `bump_pattern` does not match the bulleted commit headers in the squash body.

Merging never publishes. A release uses a Commitizen (`cz bump`) PR and a pushed tag, as described in [RELEASING.md](RELEASING.md). Agents do not edit `version` or `CHANGELOG.md` by hand or push tags.

A new package needs `repository` in `package.json`, a `.cz.toml`, a `changelog.md.j2`, and a manual first publish, as described in [New packages](RELEASING.md#new-packages).

Sibling devDependencies use `workspace:^`.

Before pushing, agents run these checks from the repository root:

```sh
pnpm install --frozen-lockfile
pnpm run build
pnpm run typecheck
pnpm run test --run
pnpm run lint
pnpm run fmt:check
```
