# Repository conventions

Commits use scoped Conventional Commits, such as `fix(auth-core): handle empty input`. The scope is the package name without `@keycardai/`. The `bump_pattern` entries in `packages/*/.cz.toml` define the scopes: `auth-core` today, with `auth-http-basic` and `auth-http-bearer` joining when PRs #9 and #10 land, respectively.

The bump pattern counts scoped `feat`, `fix`, `refactor`, `perf`, and `revert` commits. It does not count `docs`, `test`, `build`, `ci`, `chore`, or unscoped commits. For a 0.x package, `!` after the scope on a version-bumping type or a scoped `BREAKING CHANGE(<scope>):` footer bumps the minor version. An unscoped `BREAKING CHANGE:` footer does not count.

Each commit and PR changes one package at a time. PRs squash-merge into `main`, and only the package named in the resulting commit's scope counts that commit toward its release.

Merging never publishes. A release uses a Commitizen (`cz bump`) PR and a pushed tag, as described in [RELEASING.md](RELEASING.md). Agents do not edit `version` or `CHANGELOG.md` by hand or push tags.

Sibling dependencies use `workspace:` ranges.

Before pushing, agents run these checks from the repository root:

```sh
pnpm install --frozen-lockfile
pnpm run build
pnpm run typecheck
pnpm run test --run
pnpm run lint
pnpm run fmt:check
```
