# Releasing

Each package is versioned and released on its own. Merging to `main` never
publishes. A person bumps the version in a PR, then pushes a tag, and the tag
publishes that one package to npm.

Tags are `v<version>-keycardai-<name>`, where `<name>` is the package name
without the `@keycardai/` scope: `v0.0.2-keycardai-auth-core` publishes
`@keycardai/auth-core` 0.0.2.

## Bump

Versions and changelogs are owned by [Commitizen](https://commitizen-tools.github.io/commitizen/),
configured per package in `.cz.toml`. Don't edit `version` or `CHANGELOG.md`
by hand.

From the package's directory, on a branch off `main`:

```sh
cd packages/core
uvx --from commitizen==4.19.2 cz bump --changelog --yes --files-only
```

This reads the commits since the package's last tag and writes the new version
to `package.json` and `.cz.toml`, and the release notes to `CHANGELOG.md`.
Only commits scoped to the package count, e.g. `feat(auth-core): ...` or
`fix(auth-core): ...`; see `bump_pattern` in `.cz.toml`. A breaking change is
`feat(auth-core)!: ...` or a scoped footer `BREAKING CHANGE(auth-core): ...`;
an unscoped `BREAKING CHANGE:` footer doesn't count. To pick the increment
yourself, add `--increment PATCH`, `MINOR` or `MAJOR`.

Keep the bump branch up to date with `main` before merging, so the changelog
covers every commit the release ships.

Open a PR with the result and merge it.

## Tag

Tag the bump's merge commit on `main` (by its SHA, not whatever `main` is now)
and push the tag:

```sh
git fetch origin main
git tag v0.0.2-keycardai-auth-core <bump-merge-sha>
git push origin v0.0.2-keycardai-auth-core
```

Push each tag on its own, never with `git push --tags`. GitHub doesn't fire
workflows when more than three tags are pushed at once. To retry a tag that
didn't run, delete it on the remote (`git push origin :refs/tags/<tag>`) and
push it again.

`.github/workflows/publish.yml` then checks that the tagged commit is on
`main` and that the tag's version matches `package.json` and `.cz.toml`. It
builds, typechecks, tests, lints, and packs the package without OIDC
permissions. A separate job downloads the tarball and publishes it over npm
trusted publishing (OIDC) with provenance, without checking out the repository
or installing dependencies. Prerelease versions such as `0.1.0-rc.1`
go to the `next` dist-tag; everything else goes to `latest`. A version that's
already on npm is skipped.

## New packages

npm trusted publishing can't create a package. Publish a new package's first
version by hand, then add `keycardai/auth-ts` and `publish.yml` as its trusted
publisher on npmjs.com. Pushing the tag for that first version afterwards is
harmless, because the workflow skips it.

A new package also needs:

- `repository` in `package.json`, pointing at `git+https://github.com/keycardai/auth-ts.git`
  with its `directory`. Provenance fails without it.
- A `.cz.toml` and `changelog.md.j2` copied from `packages/core`, with
  `auth-core` replaced by the package's name in the tag format, ignored tag
  formats, bump message and scope patterns, and `version` set to the version
  published by hand.
